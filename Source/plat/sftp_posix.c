/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * sftp_posix.c - Host SFTP interactive / batch client (static SSH core).
 *
 *   make -C Source -f Makefile.host sftp
 *   Source/obj-host/sftp [-v] [-p port] [-l user] [-i id] [user@]host
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <stdint.h>

#include "core/sys.h"
#include "core/ssh.h"
#include "core/sftp.h"
#include "core/keyfile.h"
#include "crypto/ssh_crypto.h"
#include "plat/plat.h"

static char remote_cwd[SFTP_PATH_MAX];
static int verbose;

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
        fprintf(stderr, "sftp: %s: %s\n", host, gai_strerror(e));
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
        fprintf(stderr, "sftp: connect %s:%lu failed\n", host, port);
    return fd;
}

static struct ssh_channel *
primary_chan(struct ssh *s)
{
    int i;

    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        if (s->chans[i].in_use && s->chans[i].open)
            return &s->chans[i];
    }
    return NULL;
}

static void
join_remote(char *out, unsigned long olen, const char *path)
{
    if (path[0] == '/') {
        snprintf(out, olen, "%s", path);
        return;
    }
    if (remote_cwd[0] == 0 || strcmp(remote_cwd, "/") == 0)
        snprintf(out, olen, "/%s", path);
    else
        snprintf(out, olen, "%s/%s", remote_cwd, path);
}

struct file_sink {
    int fd;
};

static int
sink_file(void *ctx, const unsigned char *p, unsigned long n)
{
    struct file_sink *f = (struct file_sink *)ctx;
    ssize_t w;

    while (n > 0) {
        w = write(f->fd, p, n);
        if (w < 0)
            return -1;
        p += (unsigned long)w;
        n -= (unsigned long)w;
    }
    return 0;
}

struct file_src {
    int fd;
};

static int
source_file(void *ctx, unsigned char *p, unsigned long n, unsigned long *got)
{
    struct file_src *f = (struct file_src *)ctx;
    ssize_t r;

    r = read(f->fd, p, n);
    if (r < 0)
        return -1;
    *got = (unsigned long)r;
    return 0;
}

static int
cmd_ls(struct sftp *sf, const char *path)
{
    char full[SFTP_PATH_MAX], handle[SFTP_HANDLE_MAX];
    unsigned long hlen;
    struct sftp_name names[32];
    int got, i, rc;

    join_remote(full, sizeof(full), path && path[0] ? path : ".");
    rc = sftp_opendir(sf, full, handle, &hlen);
    if (rc != SSH_OK) {
        fprintf(stderr, "sftp: ls: failed\n");
        return -1;
    }
    for (;;) {
        rc = sftp_readdir(sf, handle, hlen, names, 32, &got);
        if (rc == SSH_FX_EOF)
            break;
        if (rc != SSH_OK) {
            sftp_closedir(sf, handle, hlen);
            return -1;
        }
        for (i = 0; i < got; i++)
            printf("%s\n", names[i].longname[0] ? names[i].longname
                : names[i].filename);
    }
    return sftp_closedir(sf, handle, hlen) == SSH_OK ? 0 : -1;
}

static int
cmd_get(struct sftp *sf, const char *remote, const char *local)
{
    char full[SFTP_PATH_MAX];
    struct file_sink sink;
    struct sftp_attrs a;
    int rc;

    join_remote(full, sizeof(full), remote);
    if (local == NULL || local[0] == 0)
        local = remote;
    sink.fd = open(local, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (sink.fd < 0) {
        perror(local);
        return -1;
    }
    rc = sftp_get(sf, full, sink_file, &sink, &a);
    close(sink.fd);
    if (rc != SSH_OK) {
        fprintf(stderr, "sftp: get %s failed\n", full);
        unlink(local);
        return -1;
    }
    if (verbose)
        fprintf(stderr, "sftp: got %s -> %s\n", full, local);
    return 0;
}

static int
cmd_put(struct sftp *sf, const char *local, const char *remote)
{
    char full[SFTP_PATH_MAX];
    struct file_src src;
    struct sftp_attrs a;
    struct stat st;
    int rc;

    if (remote == NULL || remote[0] == 0)
        remote = local;
    join_remote(full, sizeof(full), remote);
    if (stat(local, &st) != 0) {
        perror(local);
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.flags = SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_SIZE
        | SSH_FILEXFER_ATTR_ACMODTIME;
    sftp_u64_from_ulong(&a.size, (unsigned long)st.st_size);
    a.permissions = (unsigned long)(st.st_mode & 0777);
    a.atime = (unsigned long)st.st_atime;
    a.mtime = (unsigned long)st.st_mtime;
    src.fd = open(local, O_RDONLY);
    if (src.fd < 0) {
        perror(local);
        return -1;
    }
    rc = sftp_put(sf, full, source_file, &src, &a);
    close(src.fd);
    if (rc != SSH_OK) {
        fprintf(stderr, "sftp: put %s failed\n", full);
        return -1;
    }
    if (verbose)
        fprintf(stderr, "sftp: put %s -> %s\n", local, full);
    return 0;
}

static int
run_line(struct sftp *sf, char *line)
{
    char *cmd, *a1, *a2;

    while (*line == ' ' || *line == '\t')
        line++;
    if (*line == 0 || *line == '#')
        return 0;
    cmd = strtok(line, " \t\r\n");
    if (cmd == NULL)
        return 0;
    a1 = strtok(NULL, " \t\r\n");
    a2 = strtok(NULL, " \t\r\n");
    if (strcmp(cmd, "bye") == 0 || strcmp(cmd, "quit") == 0
            || strcmp(cmd, "exit") == 0)
        return 1;
    if (strcmp(cmd, "pwd") == 0) {
        printf("Remote working directory: %s\n", remote_cwd);
        return 0;
    }
    if (strcmp(cmd, "lpwd") == 0) {
        char buf[1024];
        if (getcwd(buf, sizeof(buf)) != NULL)
            printf("Local working directory: %s\n", buf);
        return 0;
    }
    if (strcmp(cmd, "cd") == 0) {
        char full[SFTP_PATH_MAX], real[SFTP_PATH_MAX];
        join_remote(full, sizeof(full), a1 ? a1 : ".");
        if (sftp_realpath(sf, full, real, sizeof(real)) != SSH_OK) {
            fprintf(stderr, "sftp: cd failed\n");
            return 0;
        }
        snprintf(remote_cwd, sizeof(remote_cwd), "%s", real);
        return 0;
    }
    if (strcmp(cmd, "lcd") == 0) {
        if (a1 == NULL || chdir(a1) != 0)
            perror("lcd");
        return 0;
    }
    if (strcmp(cmd, "ls") == 0 || strcmp(cmd, "dir") == 0)
        return cmd_ls(sf, a1) == 0 ? 0 : 0;
    if (strcmp(cmd, "get") == 0) {
        if (a1 == NULL) {
            fprintf(stderr, "usage: get remote [local]\n");
            return 0;
        }
        cmd_get(sf, a1, a2);
        return 0;
    }
    if (strcmp(cmd, "put") == 0) {
        if (a1 == NULL) {
            fprintf(stderr, "usage: put local [remote]\n");
            return 0;
        }
        cmd_put(sf, a1, a2);
        return 0;
    }
    if (strcmp(cmd, "mkdir") == 0) {
        char full[SFTP_PATH_MAX];
        if (a1 == NULL)
            return 0;
        join_remote(full, sizeof(full), a1);
        if (sftp_mkdir(sf, full, 0755) != SSH_OK)
            fprintf(stderr, "sftp: mkdir failed\n");
        return 0;
    }
    if (strcmp(cmd, "rm") == 0 || strcmp(cmd, "rmdir") == 0) {
        char full[SFTP_PATH_MAX];
        if (a1 == NULL)
            return 0;
        join_remote(full, sizeof(full), a1);
        if (strcmp(cmd, "rmdir") == 0) {
            if (sftp_rmdir(sf, full) != SSH_OK)
                fprintf(stderr, "sftp: rmdir failed\n");
        } else if (sftp_remove(sf, full) != SSH_OK) {
            fprintf(stderr, "sftp: rm failed\n");
        }
        return 0;
    }
    if (strcmp(cmd, "rename") == 0 || strcmp(cmd, "mv") == 0) {
        char f1[SFTP_PATH_MAX], f2[SFTP_PATH_MAX];
        if (a1 == NULL || a2 == NULL) {
            fprintf(stderr, "usage: rename old new\n");
            return 0;
        }
        join_remote(f1, sizeof(f1), a1);
        join_remote(f2, sizeof(f2), a2);
        if (sftp_rename(sf, f1, f2) != SSH_OK)
            fprintf(stderr, "sftp: rename failed\n");
        return 0;
    }
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        printf("commands: ls cd lcd pwd lpwd get put mkdir rm rmdir "
            "rename bye\n");
        return 0;
    }
    fprintf(stderr, "sftp: unknown command '%s'\n", cmd);
    return 0;
}

static void
usage(void)
{
    fprintf(stderr, "usage: sftp [-v] [-p port] [-l user] [-i identity] "
        "[-b batch] [user@]host\n");
    exit(255);
}

int
main(int argc, char **argv)
{
    const char *user, *home, *batch;
    char userbuf[64], *dest, *at, line[512];
    unsigned long port;
    struct ssh_key *keys[8];
    const char *idfiles[8];
    char defkey[2][1024];
    int nkeys, nid, i, fd, rc;
    struct ssh *s;
    struct ssh_channel *ch;
    struct sftp_transport xf;
    struct sftp *sf;
    FILE *bf;

    verbose = 0;
    port = 22;
    user = NULL;
    batch = NULL;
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
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc)
            port = strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc)
            user = argv[++i];
        else if (strcmp(argv[i], "-i") == 0 && i + 1 < argc && nid < 8)
            idfiles[nid++] = argv[++i];
        else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc)
            batch = argv[++i];
        else
            usage();
    }
    if (i >= argc)
        usage();
    dest = argv[i];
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

    if (sc_init() != 0) {
        fprintf(stderr, "sftp: crypto init failed\n");
        return 255;
    }
    if (nid > 0) {
        for (i = 0; i < nid; i++) {
            keys[nkeys] = key_load(idfiles[i], 0);
            if (keys[nkeys] != NULL)
                nkeys++;
        }
    } else {
        snprintf(defkey[0], sizeof(defkey[0]), "%s/.ssh/id_ecdsa",
            home ? home : ".");
        snprintf(defkey[1], sizeof(defkey[1]), "%s/.ssh/id_rsa",
            home ? home : ".");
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
    if (rc == SSH_OK)
        rc = ssh_subsystem_open(s, "sftp");
    if (rc != SSH_OK) {
        fprintf(stderr, "sftp: session failed\n");
        ssh_free(s);
        close(fd);
        return 255;
    }
    ch = primary_chan(s);
    if (ch == NULL) {
        ssh_free(s);
        close(fd);
        return 255;
    }
    sftp_bind_ssh(&xf, s, ch);
    sf = sftp_new(&xf);
    if (sf == NULL || sftp_init(sf) != SSH_OK) {
        fprintf(stderr, "sftp: protocol init failed\n");
        sftp_free(sf);
        ssh_free(s);
        close(fd);
        return 255;
    }
    if (sftp_realpath(sf, ".", remote_cwd, sizeof(remote_cwd)) != SSH_OK)
        snprintf(remote_cwd, sizeof(remote_cwd), ".");

    if (batch != NULL) {
        bf = fopen(batch, "r");
        if (bf == NULL) {
            perror(batch);
            rc = 255;
            goto done;
        }
        while (fgets(line, sizeof(line), bf) != NULL) {
            if (run_line(sf, line))
                break;
        }
        fclose(bf);
        rc = 0;
    } else {
        printf("Connected to %s.\n", dest);
        for (;;) {
            printf("sftp> ");
            fflush(stdout);
            if (fgets(line, sizeof(line), stdin) == NULL)
                break;
            if (run_line(sf, line))
                break;
        }
        rc = 0;
    }

done:
    sftp_free(sf);
    ssh_free(s);
    close(fd);
    return rc;
}
