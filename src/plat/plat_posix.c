/*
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

#include "../core/ssh.h"
#include "../core/keyfile.h"
#include "plat.h"

static int raw_on = 0;
static struct termios saved_tio;
static volatile sig_atomic_t winch = 0;
static char kh_path[1024];

long
sc_stack_call(long (*fn)(void *), void *arg)
{
    return fn(arg);
}

int
plat_send(void *conn, const unsigned char *p, unsigned long n)
{
    int fd = (int)(intptr_t)conn;
    ssize_t w;

    while (n > 0) {
        w = send(fd, p, n, 0);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (unsigned long)w;
    }
    return 0;
}

long
plat_recv(void *conn, unsigned char *p, unsigned long n)
{
    int fd = (int)(intptr_t)conn;
    ssize_t r;

    do {
        r = recv(fd, p, n, 0);
    } while (r < 0 && errno == EINTR);
    return (long)r;
}

void
plat_log(const char *msg)
{
    size_t n = strlen(msg);
    size_t i;

    /* in raw mode a bare LF does not return the carriage */
    for (i = 0; i < n; i++) {
        if (msg[i] == '\n' && raw_on)
            fputc('\r', stderr);
        fputc(msg[i], stderr);
    }
    fflush(stderr);
}

void
plat_output(int ext, const unsigned char *p, unsigned long n)
{
    int fd = ext ? 2 : 1;
    ssize_t w;

    while (n > 0) {
        w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        p += w;
        n -= (unsigned long)w;
    }
}

static int pw_used = 0;

long
plat_prompt(const char *prompt, char *buf, unsigned long len, int echo)
{
    struct termios t, old;
    const char *env;
    FILE *tty;
    size_t n;
    int fd;

    env = getenv("AMISSH_PASSWORD");
    if (!echo && env != NULL && !pw_used) {
        pw_used = 1;
        snprintf(buf, len, "%s", env);
        return (long)strlen(buf);
    }
    tty = fopen("/dev/tty", "r+");
    if (tty == NULL)
        return -1;
    fd = fileno(tty);
    fputs(prompt, tty);
    fflush(tty);
    if (!echo) {
        tcgetattr(fd, &old);
        t = old;
        t.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(fd, TCSANOW, &t);
    }
    if (fgets(buf, (int)len, tty) == NULL)
        buf[0] = 0;
    if (!echo) {
        tcsetattr(fd, TCSANOW, &old);
        fputs("\n", tty);
    }
    fclose(tty);
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = 0;
    return (long)n;
}

unsigned char *
plat_readfile(const char *name, unsigned long *len)
{
    unsigned char *b;
    FILE *f;
    long n;

    f = fopen(name, "rb");
    if (f == NULL)
        return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0 || (b = (unsigned char *)malloc((size_t)n + 1)) == NULL) {
        fclose(f);
        return NULL;
    }
    if (fread(b, 1, (size_t)n, f) != (size_t)n) {
        fclose(f);
        free(b);
        return NULL;
    }
    fclose(f);
    b[n] = 0;
    *len = (unsigned long)n;
    return b;
}

int
plat_appendfile(const char *name, const char *data, unsigned long len)
{
    FILE *f;
    int r;

    f = fopen(name, "ab");
    if (f == NULL)
        return -1;
    r = fwrite(data, 1, len, f) == len ? 0 : -1;
    if (fclose(f) != 0)
        r = -1;
    return r;
}

const char *
plat_known_hosts(void)
{
    return kh_path;
}

/* ------------------------------------------------------------------ */
/* Terminal                                                            */
/* ------------------------------------------------------------------ */

static void
raw_off(void)
{
    if (raw_on) {
        tcsetattr(0, TCSANOW, &saved_tio);
        raw_on = 0;
    }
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
    raw_on = 1;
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
    snprintf(kh_path, sizeof(kh_path), "%s/.ssh/amissh_known_hosts",
        home ? home : ".");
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
            snprintf(kh_path, sizeof(kh_path), "%s", argv[++i]);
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
    rc = s->exit_status >= 0 ? (int)s->exit_status : 255;
    ssh_free(s);
    close(fd);
    sc_done();
    return rc;
}
