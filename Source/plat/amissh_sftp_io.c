/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amissh_sftp_io.c - sftp_transport over amissh.library channel LVOs.
 * Linked into the Amiga SFTP and SCP CLIs (not into the library).
 */

#include <exec/types.h>
#include <dos/dos.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/bsdsocket.h>

#include <libraries/amissh.h>
#include <proto/amissh.h>

#include "core/sys.h"
#include "core/sftp.h"
#include "amissh_sftp_io.h"

static LONG
wait_process(struct SSHSession *s)
{
    fd_set rfds, wfds;
    LONG sock, n;
    ULONG sigs;

    sock = SshGetSocket(s);
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    sigs = 0;
    if (SshWantWrite(s)) {
        FD_ZERO(&wfds);
        FD_SET(sock, &wfds);
        n = WaitSelect(sock + 1, &rfds, &wfds, NULL, NULL, &sigs);
    } else {
        n = WaitSelect(sock + 1, &rfds, NULL, NULL, NULL, &sigs);
    }
    if (n < 0)
        return SSHERR_NET;
    return SshProcess(s);
}

static int
lib_write(void *v, const unsigned char *p, unsigned long n)
{
    struct amissh_sftp_ctx *c = (struct amissh_sftp_ctx *)v;
    LONG r;

    for (;;) {
        /* On success SshChannelWrite returns the byte count. */
        r = SshChannelWrite(c->ch, (APTR)p, (LONG)n);
        if (r == (LONG)n)
            return SSH_OK;
        if (r != SSHERR_WOULDBLOCK)
            return (int)r;
        r = wait_process(c->s);
        if (r != SSHERR_OK && r != SSHERR_WOULDBLOCK)
            return (int)r;
    }
}

static long
lib_read(void *v, unsigned char *p, unsigned long n)
{
    struct amissh_sftp_ctx *c = (struct amissh_sftp_ctx *)v;
    LONG got;

    got = SshChannelRead(c->ch, (APTR)p, (LONG)n);
    if (got > 0)
        return (long)got;
    if (got < 0 && got != SSHERR_WOULDBLOCK)
        return (long)got;
    return 0;
}

static int
lib_pump(void *v)
{
    struct amissh_sftp_ctx *c = (struct amissh_sftp_ctx *)v;
    LONG r;

    r = wait_process(c->s);
    if (r == SSHERR_WOULDBLOCK)
        return SSH_OK;
    if (r == SSHERR_OK)
        return SSH_OK;
    return (int)r;
}

void
amissh_sftp_bind(struct sftp_transport *t, struct amissh_sftp_ctx *ctx,
                 struct SSHSession *s, struct SSHChannel *ch)
{
    ctx->s = s;
    ctx->ch = ch;
    t->ctx = ctx;
    t->write = lib_write;
    t->read = lib_read;
    t->pump = lib_pump;
}
