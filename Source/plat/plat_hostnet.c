/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * plat_hostnet.c - platform layer for running the AC-compiled AmiSSH core
 * on m68krun (TCC's 680x0 emulator) against a real sshd on the host.
 *
 * TCP goes through m68krun-hostnet.library (connect to 127.0.0.1:port,
 * blocking send/recv); key and known_hosts files are strings linked in by
 * scripts/emu_test.py (emu_data.c).  Entry point: emu_run(port, mode).
 */
#include "core/sys.h"
#include "core/ssh.h"
#include "core/keyfile.h"
#include "plat.h"

struct Library;
void *SysBase;
struct Library *HostNetBase;

struct Library *OpenLibrary(char *name, unsigned long version);
#pragma libcall SysBase OpenLibrary 228 0902

long hn_connect(long port);
long hn_send(long fd, const void *buf, long len);
long hn_recv(long fd, void *buf, long len);
long hn_close(long fd);
long hn_puts(const char *s);
#pragma libcall HostNetBase hn_connect 1e 001
#pragma libcall HostNetBase hn_send 24 18003
#pragma libcall HostNetBase hn_recv 2a 18003
#pragma libcall HostNetBase hn_close 30 001
#pragma libcall HostNetBase hn_puts 3c 801

/* emu_data.c */
extern const char emu_key_ecdsa[];
extern const char emu_key_rsa[];
extern const char emu_known_hosts[];
extern const char emu_command[];
extern const char emu_user[];

static unsigned long out_bytes;
static int out_quiet;

long
sc_stack_call(long (*fn)(void *), void *arg)
{
    return fn(arg);
}

long
plat_send_nb(void *conn, const unsigned char *p, unsigned long n)
{
    long w;

    w = hn_send((long)conn, p, (long)n);
    if (w > 0)
        return w;
    return -1;
}

long
plat_recv_nb(void *conn, unsigned char *p, unsigned long n)
{
    return hn_recv((long)conn, p, (long)n);
}

int
plat_send(void *conn, const unsigned char *p, unsigned long n)
{
    long w;

    while (n > 0) {
        w = plat_send_nb(conn, p, n);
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
    return plat_recv_nb(conn, p, n);
}

void
plat_log(const char *msg)
{
    hn_puts(msg);
}

void
plat_output(int ext, const unsigned char *p, unsigned long n)
{
    char buf[257];
    unsigned long k;

    (void)ext;
    out_bytes += n;
    if (out_quiet)
        return;
    while (n > 0) {
        k = n > 256 ? 256 : n;
        memcpy(buf, p, k);
        buf[k] = 0;
        hn_puts(buf);
        p += k;
        n -= k;
    }
}

long
plat_prompt(const char *prompt, char *buf, unsigned long len, int echo)
{
    (void)buf;
    (void)len;
    (void)echo;
    hn_puts(prompt);
    hn_puts("(no terminal in the emulator)\n");
    return -1;
}

unsigned char *
plat_readfile(const char *name, unsigned long *len)
{
    const char *src;
    unsigned char *b;
    unsigned long n;

    if (strcmp(name, "key_ecdsa") == 0)
        src = emu_key_ecdsa;
    else if (strcmp(name, "key_rsa") == 0)
        src = emu_key_rsa;
    else if (strcmp(name, "known_hosts") == 0)
        src = emu_known_hosts;
    else
        return NULL;
    n = strlen(src);
    b = (unsigned char *)malloc(n + 1);
    if (b == NULL)
        return NULL;
    memcpy(b, src, n + 1);
    *len = n;
    return b;
}

int
plat_appendfile(const char *name, const char *data, unsigned long len)
{
    (void)name;
    (void)data;
    (void)len;
    return -1;
}

const char *
plat_known_hosts(void)
{
    return "known_hosts";
}

/*
 * mode 0: ECDSA user key, 1: RSA user key; + 10: count the output
 * instead of printing it.  Returns the remote exit status, or 1000 + an
 * error step.
 */
long
emu_run(long port, long mode)
{
    struct ssh_key *key;
    struct ssh *s;
    char line[64];
    long fd, rc;

    SysBase = *(void **)4;
    HostNetBase = OpenLibrary("m68krun-hostnet.library", 0);
    if (HostNetBase == NULL)
        return 1001;
    out_quiet = mode >= 10;
    out_bytes = 0;
    if (sc_init() != 0)
        return 1002;
    key = key_load((mode % 10) == 1 ? "key_rsa" : "key_ecdsa", 0);
    if (key == NULL)
        return 1003;
    fd = hn_connect(port);
    if (fd < 0)
        return 1004;
    s = ssh_new((void *)fd, "127.0.0.1", (unsigned long)port);
    if (s == NULL)
        return 1005;
    s->verbose = 1;
    rc = ssh_handshake(s);
    if (rc != SSH_OK) {
        rc = 1100 - rc;
        goto out;
    }
    rc = ssh_auth(s, emu_user, NULL, &key, 1);
    if (rc != SSH_OK) {
        rc = 1200 - rc;
        goto out;
    }
    rc = ssh_session_open(s, NULL, 80, 24, emu_command);
    if (rc != SSH_OK) {
        rc = 1300 - rc;
        goto out;
    }
    ssh_channel_eof(s);
    do {
        rc = ssh_pump(s, 1);
    } while (rc == SSH_OK);
    if (rc != SSH_ERR_CLOSED) {
        rc = 1400 - rc;
        goto out;
    }
    snprintf(line, sizeof(line), "bytes=%lu\n", out_bytes);
    hn_puts(line);
    rc = s->chans[0].exit_status;
out:
    ssh_free(s);
    hn_close(fd);
    key_free(key);
    return rc;
}
