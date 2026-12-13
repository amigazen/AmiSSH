/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * scp_posix.c - Host SCP client using SFTP (OpenSSH-style default).
 *
 *   make -C Source -f Makefile.host scp
 *   Source/obj-host/scp [-v] [-r] [-p] [-P port] [-i id] src... dest
 *
 * Operands are local paths or host:path.  No remote-to-remote yet.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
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

static int verbose, recursive, preserve;
static char kh_path_set;

struct endpoint {
    int remote;
    char host[256];
    char user[64];
    char path[SFTP_PATH_MAX];
    unsigned long port;
};

static int
parse_endpoint(const char *arg, struct endpoint *ep, unsigned long defport)
{
    const char *colon, *at, *path;
    size_t n;

    memset(ep, 0, sizeof(*ep));
    ep->port = defport;
    colon = strrchr(arg, ':');
    /* Ambiguous on Windows; on Unix a single colon after host means remote. */
    if (colon == NULL || colon == arg) {
        ep->remote = 0;
        snprintf(ep->path, sizeof(ep->path), "%s", arg);
        return 0;
    }
    /* Ignore IPv6 literals for now (contain multiple colons). */
    if (strchr(arg, ':') != colon) {
        ep->remote = 0;
        snprintf(ep->path, sizeof(ep->path), "%s", arg);
        return 0;
    }
    ep->remote = 1;
    path = colon + 1;
    n = (size_t)(colon - arg);
    at = memchr(arg, '@', n);
    if (at != NULL) {
        size_t un = (size_t)(at - arg);
        if (un >= sizeof(ep->user))
            un = sizeof(ep->user) - 1;
        memcpy(ep->user, arg, un);
        ep->user[un] = 0;
        arg = at + 1;
        n = (size_t)(colon - arg);
    }
    if (n >= sizeof(ep->host))
        n = sizeof(ep->host) - 1;
    memcpy(ep->host, arg, n);
    ep->host[n] = 0;
    snprintf(ep->path, sizeof(ep->path), "%s", path[0] ? path : ".");
    return 0;
}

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
        fprintf(stderr, "scp: %s: %s\n", host, gai_strerror(e));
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

struct file_sink { int fd; };
struct file_src { int fd; };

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

static const char *
base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void
join_path(char *out, unsigned long olen, const char *dir, const char *name)
{
    size_t n = strlen(dir);
    if (n > 0 && dir[n - 1] == '/')
        snprintf(out, olen, "%s%s", dir, name);
    else if (dir[0] == 0 || strcmp(dir, ".") == 0)
        snprintf(out, olen, "%s", name);
    else
        snprintf(out, olen, "%s/%s", dir, name);
}

static int
attrs_from_stat(struct sftp_attrs *a, const struct stat *st)
{
    memset(a, 0, sizeof(*a));
    a->flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS;
    sftp_u64_from_ulong(&a->size, (unsigned long)st->st_size);
    a->permissions = (unsigned long)(st->st_mode & 0777);
    if (preserve) {
        a->flags |= SSH_FILEXFER_ATTR_ACMODTIME;
        a->atime = (unsigned long)st->st_atime;
        a->mtime = (unsigned long)st->st_mtime;
    }
    return 0;
}

static int copy_path(struct sftp *sf, int to_remote, const char *local,
                     const char *remote);

static int
put_file(struct sftp *sf, const char *local, const char *remote)
{
    struct file_src src;
    struct sftp_attrs a;
    struct stat st;
    int rc;

    if (stat(local, &st) != 0) {
        perror(local);
        return -1;
    }
    attrs_from_stat(&a, &st);
    src.fd = open(local, O_RDONLY);
    if (src.fd < 0) {
        perror(local);
        return -1;
    }
    rc = sftp_put(sf, remote, source_file, &src, &a);
    close(src.fd);
    if (rc != SSH_OK) {
        fprintf(stderr, "scp: failed to upload %s\n", local);
        return -1;
    }
    if (verbose)
        fprintf(stderr, "%s -> %s\n", local, remote);
    return 0;
}

static int
get_file(struct sftp *sf, const char *remote, const char *local)
{
    struct file_sink sink;
    struct sftp_attrs a;
    int rc;

    sink.fd = open(local, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (sink.fd < 0) {
        perror(local);
        return -1;
    }
    rc = sftp_get(sf, remote, sink_file, &sink, &a);
    close(sink.fd);
    if (rc != SSH_OK) {
        fprintf(stderr, "scp: failed to download %s\n", remote);
        unlink(local);
        return -1;
    }
    if (preserve && (a.flags & SSH_FILEXFER_ATTR_PERMISSIONS))
        chmod(local, (mode_t)(a.permissions & 0777));
    if (verbose)
        fprintf(stderr, "%s <- %s\n", local, remote);
    return 0;
}

static int
put_dir(struct sftp *sf, const char *local, const char *remote)
{
    DIR *d;
    struct dirent *de;
    struct stat st;
    char lpath[SFTP_PATH_MAX], rpath[SFTP_PATH_MAX];
    int rc;

    if (sftp_mkdir(sf, remote, 0755) != SSH_OK) {
        /* may already exist */
    }
    d = opendir(local);
    if (d == NULL) {
        perror(local);
        return -1;
    }
    rc = 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        join_path(lpath, sizeof(lpath), local, de->d_name);
        join_path(rpath, sizeof(rpath), remote, de->d_name);
        if (stat(lpath, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (!recursive) {
                fprintf(stderr, "scp: omitting directory %s\n", lpath);
                continue;
            }
            if (put_dir(sf, lpath, rpath) != 0)
                rc = -1;
        } else if (S_ISREG(st.st_mode)) {
            if (put_file(sf, lpath, rpath) != 0)
                rc = -1;
        }
    }
    closedir(d);
    return rc;
}

static int
get_dir(struct sftp *sf, const char *remote, const char *local)
{
    char handle[SFTP_HANDLE_MAX];
    unsigned long hlen;
    struct sftp_name names[32];
    char lpath[SFTP_PATH_MAX], rpath[SFTP_PATH_MAX];
    int got, i, rc, r;

    if (mkdir(local, 0755) != 0 && errno != EEXIST) {
        perror(local);
        return -1;
    }
    rc = sftp_opendir(sf, remote, handle, &hlen);
    if (rc != SSH_OK) {
        fprintf(stderr, "scp: cannot open remote dir %s\n", remote);
        return -1;
    }
    r = 0;
    for (;;) {
        rc = sftp_readdir(sf, handle, hlen, names, 32, &got);
        if (rc == SSH_FX_EOF)
            break;
        if (rc != SSH_OK) {
            r = -1;
            break;
        }
        for (i = 0; i < got; i++) {
            if (strcmp(names[i].filename, ".") == 0
                    || strcmp(names[i].filename, "..") == 0)
                continue;
            join_path(lpath, sizeof(lpath), local, names[i].filename);
            join_path(rpath, sizeof(rpath), remote, names[i].filename);
            if (names[i].attrs.permissions & 0040000) {
                if (!recursive) {
                    fprintf(stderr, "scp: omitting directory %s\n", rpath);
                    continue;
                }
                if (get_dir(sf, rpath, lpath) != 0)
                    r = -1;
            } else {
                if (get_file(sf, rpath, lpath) != 0)
                    r = -1;
            }
        }
    }
    sftp_closedir(sf, handle, hlen);
    return r;
}

static int
copy_path(struct sftp *sf, int to_remote, const char *local, const char *remote)
{
    struct stat st;
    struct sftp_attrs a;

    if (to_remote) {
        if (stat(local, &st) != 0) {
            perror(local);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!recursive) {
                fprintf(stderr, "scp: -r required for directory %s\n", local);
                return -1;
            }
            return put_dir(sf, local, remote);
        }
        return put_file(sf, local, remote);
    }
    if (sftp_stat(sf, remote, &a) != SSH_OK) {
        fprintf(stderr, "scp: remote %s: %s\n", remote,
            sftp_status_string(0));
        return -1;
    }
    if (a.permissions & 0040000) {
        if (!recursive) {
            fprintf(stderr, "scp: -r required for directory %s\n", remote);
            return -1;
        }
        return get_dir(sf, remote, local);
    }
    return get_file(sf, remote, local);
}

static void
usage(void)
{
    fprintf(stderr, "usage: scp [-v] [-r] [-p] [-P port] [-i identity] "
        "source... target\n");
    exit(255);
}

int
main(int argc, char **argv)
{
    struct endpoint src[32], dst;
    int nsrc, i, fd, rc, nremote, nlocal;
    unsigned long port;
    const char *user, *home;
    char userbuf[64], defkey[2][1024], khbuf[1024];
    struct ssh_key *keys[8];
    const char *idfiles[8];
    int nkeys, nid;
    struct ssh *s;
    struct ssh_channel *ch;
    struct sftp_transport xf;
    struct sftp *sf;
    char destpath[SFTP_PATH_MAX];

    verbose = recursive = preserve = 0;
    port = 22;
    user = NULL;
    nid = nkeys = nsrc = 0;
    home = getenv("HOME");
    snprintf(khbuf, sizeof(khbuf), "%s/.ssh/amissh_known_hosts",
        home ? home : ".");
    plat_set_known_hosts(khbuf);
    kh_path_set = 1;

    for (i = 1; i < argc; i++) {
        if (argv[i][0] != '-')
            break;
        if (strcmp(argv[i], "-v") == 0)
            verbose = 1;
        else if (strcmp(argv[i], "-r") == 0)
            recursive = 1;
        else if (strcmp(argv[i], "-p") == 0)
            preserve = 1;
        else if (strcmp(argv[i], "-P") == 0 && i + 1 < argc)
            port = strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "-i") == 0 && i + 1 < argc && nid < 8)
            idfiles[nid++] = argv[++i];
        else
            usage();
    }
    if (argc - i < 2)
        usage();
    while (i < argc - 1 && nsrc < 32) {
        parse_endpoint(argv[i++], &src[nsrc], port);
        nsrc++;
    }
    parse_endpoint(argv[i], &dst, port);

    nremote = nlocal = 0;
    for (i = 0; i < nsrc; i++) {
        if (src[i].remote)
            nremote++;
        else
            nlocal++;
    }
    if (dst.remote)
        nremote++;
    else
        nlocal++;
    if (nremote == 0) {
        fprintf(stderr, "scp: no remote host in operands\n");
        return 255;
    }
    if (nremote > 1 && nlocal > 0) {
        /* local+remote mix with multiple remotes not supported */
    }
    if (src[0].remote && dst.remote) {
        fprintf(stderr, "scp: remote-to-remote not supported yet\n");
        return 255;
    }

    /* Pick session host from the remote side. */
    {
        struct endpoint *rep = dst.remote ? &dst : &src[0];
        if (rep->user[0])
            user = rep->user;
        if (user == NULL) {
            user = getenv("USER");
            if (user == NULL) {
                snprintf(userbuf, sizeof(userbuf), "user");
                user = userbuf;
            }
        }
        if (sc_init() != 0)
            return 255;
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
        fd = tcp_connect(rep->host, rep->port);
        if (fd < 0)
            return 255;
        s = ssh_new((void *)(intptr_t)fd, rep->host, rep->port);
        if (s == NULL)
            return 255;
        s->verbose = verbose;
        rc = ssh_handshake(s);
        if (rc == SSH_OK)
            rc = ssh_auth(s, user, NULL, keys, nkeys);
        if (rc == SSH_OK)
            rc = ssh_subsystem_open(s, "sftp");
        if (rc != SSH_OK) {
            fprintf(stderr, "scp: session failed\n");
            return 255;
        }
        ch = primary_chan(s);
        sftp_bind_ssh(&xf, s, ch);
        sf = sftp_new(&xf);
        if (sf == NULL || sftp_init(sf) != SSH_OK) {
            fprintf(stderr, "scp: sftp init failed\n");
            return 255;
        }
    }

    rc = 0;
    if (!dst.remote) {
        /* download: all sources remote, dest local */
        for (i = 0; i < nsrc; i++) {
            const char *local = dst.path;
            char localbuf[SFTP_PATH_MAX];
            struct stat st;
            if (nsrc > 1 || (stat(dst.path, &st) == 0 && S_ISDIR(st.st_mode))) {
                join_path(localbuf, sizeof(localbuf), dst.path,
                    base_name(src[i].path));
                local = localbuf;
            }
            if (copy_path(sf, 0, local, src[i].path) != 0)
                rc = 1;
        }
    } else {
        /* upload */
        for (i = 0; i < nsrc; i++) {
            snprintf(destpath, sizeof(destpath), "%s", dst.path);
            if (nsrc > 1 || dst.path[strlen(dst.path) - 1] == '/'
                    || strcmp(base_name(dst.path), ".") == 0) {
                join_path(destpath, sizeof(destpath), dst.path,
                    base_name(src[i].path));
            } else {
                struct sftp_attrs a;
                if (sftp_stat(sf, dst.path, &a) == SSH_OK
                        && (a.permissions & 0040000)) {
                    join_path(destpath, sizeof(destpath), dst.path,
                        base_name(src[i].path));
                }
            }
            if (copy_path(sf, 1, src[i].path, destpath) != 0)
                rc = 1;
        }
    }

    sftp_free(sf);
    ssh_free(s);
    close(fd);
    (void)kh_path_set;
    return rc;
}
