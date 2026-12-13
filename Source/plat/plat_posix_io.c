/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * plat_posix_io.c - POSIX plat_* for host SSH / SFTP / SCP tools.
 * Shared so each tool can supply its own main().
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include "plat.h"

static char kh_path[1024];
static int raw_on;

long
sc_stack_call(long (*fn)(void *), void *arg)
{
    return fn(arg);
}

void
plat_set_known_hosts(const char *path)
{
    if (path == NULL)
        path = "";
    snprintf(kh_path, sizeof(kh_path), "%s", path);
}

long
plat_send_nb(void *conn, const unsigned char *p, unsigned long n)
{
    int fd = (int)(intptr_t)conn;
    ssize_t w;

    do {
        w = send(fd, p, n, 0);
    } while (w < 0 && errno == EINTR);
    if (w > 0)
        return (long)w;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return PLAT_EAGAIN;
    return -1;
}

long
plat_recv_nb(void *conn, unsigned char *p, unsigned long n)
{
    int fd = (int)(intptr_t)conn;
    ssize_t r;

    do {
        r = recv(fd, p, n, 0);
    } while (r < 0 && errno == EINTR);
    if (r >= 0)
        return (long)r;
    if (errno == EAGAIN || errno == EWOULDBLOCK)
        return PLAT_EAGAIN;
    return -1;
}

int
plat_send(void *conn, const unsigned char *p, unsigned long n)
{
    long w;

    while (n > 0) {
        w = plat_send_nb(conn, p, n);
        if (w == PLAT_EAGAIN)
            continue;
        if (w <= 0)
            return -1;
        p += (unsigned long)w;
        n -= (unsigned long)w;
    }
    return 0;
}

long
plat_recv(void *conn, unsigned char *p, unsigned long n)
{
    long r;

    for (;;) {
        r = plat_recv_nb(conn, p, n);
        if (r != PLAT_EAGAIN)
            return r;
    }
}

void
plat_log(const char *msg)
{
    size_t n = strlen(msg);
    size_t i;

    for (i = 0; i < n; i++) {
        if (msg[i] == '\n' && raw_on)
            fputc('\r', stderr);
        fputc(msg[i], stderr);
    }
    fflush(stderr);
}

void
plat_set_raw_log(int on)
{
    raw_on = on;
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
