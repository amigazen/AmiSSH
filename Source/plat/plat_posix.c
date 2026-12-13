/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * plat_posix.c - host (macOS/Unix) platform layer and main() for AmiSSH.
 *
 * This build exists to develop and test the protocol core against a local
 * sshd quickly; the Amiga front end is plat_amiga.c.
 *
 *   amissh [-v] [-n] [-p port] [-l user] [-t term] [-k known_hosts]
 *          [-i identity]... [user@]host [command ...]
 *
 * Without -i, ~/.ssh/id_ecdsa and ~/.ssh/id_rsa are tried if present.
 *
 * AMISSH_PASSWORD in the environment answers the first password prompt
 * (for automated tests only).
 */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include "core/ssh.h"
#include "core/keyfile.h"
#include "plat.h"

static struct termios saved_tio;
static volatile sig_atomic_t winch = 0;

/* ------------------------------------------------------------------ */
/* Terminal                                                            */
/* ------------------------------------------------------------------ */

static void
raw_off(void)
{
    tcsetattr(0, TCSANOW, &saved_tio);
    plat_set_raw_log(0);
}

static void
raw_enable(void)
{
    struct termios t;

    if (tcgetattr(0, &saved_tio) != 0)
        return;
    t = saved_tio;
    cfmakeraw(&t);
    tcsetattr(0, TCSANOW, &t);
    plat_set_raw_log(1);
    atexit(raw_off);
}

static void
on_winch(int sig)
{
    (void)sig;
    winch = 1;
}

static void
term_size(unsigned long *cols, unsigned long *rows)
{
    struct winsize ws;

    *cols = 80;
    *rows = 24;
    if (ioctl(0, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        *cols = ws.ws_col;
        *rows = ws.ws_row;
    }
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static int
tcp_connect(const char *host, unsigned long port)
{
    struct addrinfo hints, *res, *ai;
    char ps[16];
    int fd, e;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof(ps), "%lu", port);
    e = getaddrinfo(host, ps, &hints, &res);
    if (e != 0) {
        fprintf(stderr, "ssh: %s: %s\n", host, gai_strerror(e));
        return -1;
    }
    fd = -1;
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0)
        fprintf(stderr, "ssh: connect to %s port %lu: %s\n", host, port,
            strerror(errno));
    return fd;
}

static void
usage(void)
{
    fprintf(stderr, "usage: amissh [-v] [-n] [-p port] [-l user] [-t term] "
        "[-k known_hosts] [-i identity] [user@]host [command ...]\n");
    exit(255);
}

int
main(int argc, char **argv)
{
    char userbuf[64], cmd[4096], *dest, *at;
    const char *user, *term, *home;
    unsigned long port, cols, rows;
    unsigned char in[512];
    struct pollfd pfd[2];
    struct ssh_key *keys[8];
    const char *idfiles[8];
    char defkey[2][1024];
    int nkeys, nid;
    struct ssh *s;
    int verbose, nostdin, fd, i, rc, stdin_open, interactive, at_bol, tilde;
    ssize_t n;

    verbose = 0;
    nostdin = 0;
    port = 22;
    user = NULL;
    term = NULL;
    home = getenv("HOME");
    {
        char khbuf[1024];
        snprintf(khbuf, sizeof(khbuf), "%s/.ssh/amissh_known_hosts",
            home ? home : ".");
        plat_set_known_hosts(khbuf);
    }
    nid = 0;
    nkeys = 0;
    for (i = 1; i < argc && argv[i][0] == '-'; i++) {
        if (strcmp(argv[i], "-v") == 0)
            verbose = 1;
        else if (strcmp(argv[i], "-n") == 0)
            nostdin = 1;
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
            port = strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc)
            user = argv[++i];
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
            term = argv[++i];
        else if (strcmp(argv[i], "-i") == 0 && i + 1 < argc && nid < 8)
            idfiles[nid++] = argv[++i];
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            plat_set_known_hosts(argv[++i]);
        else
            usage();
    }
    if (i >= argc)
        usage();
    dest = argv[i++];
    at = strrchr(dest, '@');
    if (at != NULL) {
        *at = 0;
        user = dest;
        dest = at + 1;
    }
    if (user == NULL) {
        user = getenv("USER");
        if (user == NULL) {
            snprintf(userbuf, sizeof(userbuf), "user");
            user = userbuf;
        }
    }
    cmd[0] = 0;
    for (; i < argc; i++) {
        if (cmd[0])
            strncat(cmd, " ", sizeof(cmd) - strlen(cmd) - 1);
        strncat(cmd, argv[i], sizeof(cmd) - strlen(cmd) - 1);
    }
    interactive = cmd[0] == 0 && isatty(0);
    if (term == NULL && interactive) {
        term = getenv("TERM");
        if (term == NULL)
            term = "xterm";
    }

    if (sc_init() != 0) {
        fprintf(stderr, "ssh: crypto initialisation failed\n");
        return 255;
    }
    if (nid > 0) {
        for (i = 0; i < nid; i++) {
            keys[nkeys] = key_load(idfiles[i], 0);
            if (keys[nkeys] != NULL)
                nkeys++;
        }
    } else {
        snprintf(defkey[0], sizeof(defkey[0]), "%s/.ssh/id_ecdsa", home ? home : ".");
        snprintf(defkey[1], sizeof(defkey[1]), "%s/.ssh/id_rsa", home ? home : ".");
        for (i = 0; i < 2; i++) {
            keys[nkeys] = key_load(defkey[i], 1);
            if (keys[nkeys] != NULL)
                nkeys++;
        }
    }
    fd = tcp_connect(dest, port);
    if (fd < 0)
        return 255;
    s = ssh_new((void *)(intptr_t)fd, dest, port);
    if (s == NULL)
        return 255;
    s->verbose = verbose;

    rc = ssh_handshake(s);
    if (rc == SSH_OK)
        rc = ssh_auth(s, user, NULL, keys, nkeys);
    term_size(&cols, &rows);
    if (rc == SSH_OK)
        rc = ssh_session_open(s, interactive ? term : NULL, cols, rows,
            cmd[0] ? cmd : NULL);
    if (rc != SSH_OK) {
        ssh_free(s);
        close(fd);
        return 255;
    }

    if (interactive) {
        raw_enable();
        signal(SIGWINCH, on_winch);
    }
    stdin_open = !nostdin;
    if (!stdin_open)
        ssh_channel_eof(s);
    at_bol = 1;
    tilde = 0;
    for (;;) {
        pfd[0].fd = fd;
        pfd[0].events = POLLIN;
        pfd[1].fd = 0;
        pfd[1].events = POLLIN;
        if (poll(pfd, stdin_open ? 2 : 1, -1) < 0) {
            if (errno != EINTR)
                break;
        }
        if (winch) {
            winch = 0;
            term_size(&cols, &rows);
            if (ssh_window_change(s, cols, rows) != SSH_OK)
                break;
        }
        if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            rc = ssh_pump(s, 0);
            if (rc != SSH_OK)
                break;
        }
        if (stdin_open && (pfd[1].revents & (POLLIN | POLLHUP))) {
            n = read(0, in, sizeof(in));
            if (n <= 0) {
                stdin_open = 0;
                ssh_channel_eof(s);
                continue;
            }
            if (interactive) {
                /* ~. after a line end disconnects, like OpenSSH */
                ssize_t k, o = 0;
                unsigned char out[sizeof(in) + 1];

                for (k = 0; k < n; k++) {
                    unsigned char c = in[k];

                    if (tilde) {
                        tilde = 0;
                        if (c == '.') {
                            plat_log("\nConnection closed.\n");
                            goto done;
                        }
                        if (c != '~')
                            out[o++] = '~';
                    } else if (at_bol && c == '~') {
                        tilde = 1;
                        continue;
                    }
                    out[o++] = c;
                    at_bol = (c == '\r' || c == '\n');
                }
                if (o > 0 && ssh_channel_send(s, out, (unsigned long)o) != SSH_OK)
                    break;
            } else if (ssh_channel_send(s, in, (unsigned long)n) != SSH_OK) {
                break;
            }
        }
    }
done:
    raw_off();
    rc = s->chans[0].exit_status >= 0 ? (int)s->chans[0].exit_status : 255;
    ssh_free(s);
    close(fd);
    sc_done();
    return rc;
}
