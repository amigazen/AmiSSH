/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * con_clip.c - paste clipboard.device unit 0 into the SSH channel.
 *
 * CON: with a clip utility delivers CSI 0 SP v (aRAV).  The autodoc
 * asks the application to read the clip and inject it; we send it as
 * keystrokes on the pty (remote echo), not as console writes.
 */
#include <exec/types.h>
#include <exec/memory.h>
#include <exec/ports.h>
#include <exec/io.h>
#include <devices/clipboard.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <intuition/intuition.h>

#include <proto/exec.h>
#include <proto/dos.h>
#include <string.h>

#include "con_clip.h"

#ifndef ACTION_DISK_INFO
#define ACTION_DISK_INFO 25L
#endif
#ifndef ACTION_UNDISK_INFO
#define ACTION_UNDISK_INFO 513L
#endif

#define ID_FORM 0x464F524DUL
#define ID_FTXT 0x46545854UL
#define ID_CHRS 0x43485253UL
#define CHUNK   256UL

struct clip {
    struct MsgPort *port;
    struct IOClipReq *io;
    con_clip_emit_fn emit;
    void *ctx;
    int last_cr;
};

static ULONG
be32(const unsigned char *p)
{
    return ((ULONG)p[0] << 24) | ((ULONG)p[1] << 16)
        | ((ULONG)p[2] << 8) | (ULONG)p[3];
}

static LONG
clip_read(struct clip *c, unsigned char *buf, ULONG len)
{
    struct IOClipReq *io = c->io;

    if (len == 0)
        return 0;
    io->io_Command = CMD_READ;
    io->io_Data = (STRPTR)buf;
    io->io_Length = len;
    DoIO((struct IORequest *)io);
    if (io->io_Error != 0)
        return -1;
    io->io_Offset += io->io_Actual;
    return (LONG)io->io_Actual;
}

static int
emit_latin1(struct clip *c, const unsigned char *p, ULONG n)
{
    unsigned char out[CHUNK * 2];
    ULONG i, o;
    unsigned char b;
    int rc;

    o = 0;
    for (i = 0; i < n; i++) {
        b = p[i];
        if (b == '\n') {
            if (c->last_cr) {
                c->last_cr = 0;
                continue;
            }
            b = '\r';
        }
        c->last_cr = (b == '\r');
        if (o + 2 > sizeof(out)) {
            rc = c->emit(c->ctx, out, o);
            if (rc != 0)
                return rc;
            o = 0;
        }
        if (b >= 0xA0) {
            out[o++] = (unsigned char)(0xC0 | (b >> 6));
            out[o++] = (unsigned char)(0x80 | (b & 0x3F));
        } else if (b != 0) {
            out[o++] = b;
        }
    }
    if (o > 0)
        return c->emit(c->ctx, out, o);
    return 0;
}

static int
emit_chrs(struct clip *c, ULONG nbytes)
{
    unsigned char buf[CHUNK];
    ULONG n;
    int rc;

    while (nbytes > 0) {
        n = nbytes;
        if (n > CHUNK)
            n = CHUNK;
        if (clip_read(c, buf, n) != (LONG)n)
            return -1;
        rc = emit_latin1(c, buf, n);
        if (rc != 0)
            return rc;
        nbytes -= n;
    }
    return 0;
}

static int
parse_ftxt(struct clip *c)
{
    unsigned char hdr[12], ch[8];
    ULONG form, end, id, sz;
    int rc;

    if (clip_read(c, hdr, 12) != 12)
        return 1;
    if (be32(hdr) != ID_FORM || be32(hdr + 8) != ID_FTXT)
        return 1;
    form = be32(hdr + 4);
    end = 8 + form;
    rc = 0;
    while (c->io->io_Offset + 8 <= end) {
        if (clip_read(c, ch, 8) != 8)
            return 1;
        id = be32(ch);
        sz = be32(ch + 4);
        if (c->io->io_Offset + sz > end)
            return 1;
        if (id == ID_CHRS) {
            rc = emit_chrs(c, sz);
            if (rc != 0)
                return rc;
        } else {
            c->io->io_Offset += sz;
        }
        if (sz & 1)
            c->io->io_Offset += 1;
    }
    return 0;
}

int
con_clip_paste(con_clip_emit_fn emit, void *ctx)
{
    struct clip c;
    unsigned char raw[CHUNK];
    LONG n;
    int rc;

    c.port = CreateMsgPort();
    c.io = NULL;
    c.emit = emit;
    c.ctx = ctx;
    c.last_cr = 0;
    rc = 0;
    if (c.port == NULL)
        return 0;
    c.io = (struct IOClipReq *)CreateIORequest(c.port,
        (ULONG)sizeof(struct IOClipReq));
    if (c.io == NULL) {
        DeleteMsgPort(c.port);
        return 0;
    }
    if (OpenDevice((STRPTR)"clipboard.device", PRIMARY_CLIP,
            (struct IORequest *)c.io, 0) != 0) {
        DeleteIORequest((struct IORequest *)c.io);
        DeleteMsgPort(c.port);
        return 0;
    }
    c.io->io_Offset = 0;
    c.io->io_ClipID = 0;
    rc = parse_ftxt(&c);
    if (rc == 1) {
        /* not FTXT: treat the stream as Latin-1 text */
        c.io->io_Offset = 0;
        c.io->io_ClipID = 0;
        c.last_cr = 0;
        rc = 0;
        for (;;) {
            n = clip_read(&c, raw, CHUNK);
            if (n <= 0)
                break;
            rc = emit_latin1(&c, raw, (ULONG)n);
            if (rc != 0)
                break;
        }
    }
    CloseDevice((struct IORequest *)c.io);
    DeleteIORequest((struct IORequest *)c.io);
    DeleteMsgPort(c.port);
    return rc;
}

static LONG
clip_write(struct clip *c, const unsigned char *buf, ULONG len)
{
    struct IOClipReq *io = c->io;

    if (len == 0)
        return 0;
    io->io_Command = CMD_WRITE;
    io->io_Data = (STRPTR)buf;
    io->io_Length = len;
    DoIO((struct IORequest *)io);
    if (io->io_Error != 0)
        return -1;
    io->io_Offset += io->io_Actual;
    return (LONG)io->io_Actual;
}

static void
put_be32(unsigned char *p, ULONG v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

/* OSC 52 is UTF-8; FTXT CHRS is Latin-1. */
static ULONG
to_latin1(unsigned char *d, unsigned long dsz,
          const unsigned char *s, unsigned long n)
{
    unsigned long i, o;
    unsigned char a, b;

    o = 0;
    i = 0;
    while (i < n && o < dsz) {
        a = s[i++];
        if (a < 0x80) {
            d[o++] = a;
        } else if (a >= 0xC2 && a <= 0xDF && i < n) {
            b = s[i++];
            d[o++] = (unsigned char)(((a & 0x1F) << 6) | (b & 0x3F));
        } else if (a >= 0xE0) {
            while (i < n && (s[i] & 0xC0) == 0x80)
                i++;
        }
    }
    return o;
}

void
con_clip_set(const unsigned char *p, unsigned long n)
{
    struct clip c;
    unsigned char *lat;
    unsigned char hdr[12], ch[8], pad;
    ULONG ln, form;

    lat = NULL;
    ln = 0;
    if (n > 0) {
        lat = (unsigned char *)AllocVec(n, MEMF_PUBLIC);
        if (lat == NULL)
            return;
        ln = to_latin1(lat, n, p, n);
    }
    c.port = CreateMsgPort();
    c.io = NULL;
    if (c.port == NULL) {
        if (lat != NULL)
            FreeVec(lat);
        return;
    }
    c.io = (struct IOClipReq *)CreateIORequest(c.port,
        (ULONG)sizeof(struct IOClipReq));
    if (c.io == NULL) {
        DeleteMsgPort(c.port);
        if (lat != NULL)
            FreeVec(lat);
        return;
    }
    if (OpenDevice((STRPTR)"clipboard.device", PRIMARY_CLIP,
            (struct IORequest *)c.io, 0) != 0) {
        DeleteIORequest((struct IORequest *)c.io);
        DeleteMsgPort(c.port);
        if (lat != NULL)
            FreeVec(lat);
        return;
    }
    c.io->io_Offset = 0;
    c.io->io_ClipID = 0;
    form = 4 + 8 + ln;
    if (ln & 1)
        form++;
    put_be32(hdr, ID_FORM);
    put_be32(hdr + 4, form);
    put_be32(hdr + 8, ID_FTXT);
    put_be32(ch, ID_CHRS);
    put_be32(ch + 4, ln);
    if (clip_write(&c, hdr, 12) == 12 && clip_write(&c, ch, 8) == 8) {
        if (ln > 0)
            clip_write(&c, lat, ln);
        if (ln & 1) {
            pad = 0;
            clip_write(&c, &pad, 1);
        }
    }
    c.io->io_Command = CMD_UPDATE;
    c.io->io_Data = NULL;
    c.io->io_Length = 0;
    DoIO((struct IORequest *)c.io);
    CloseDevice((struct IORequest *)c.io);
    DeleteIORequest((struct IORequest *)c.io);
    DeleteMsgPort(c.port);
    if (lat != NULL)
        FreeVec(lat);
}

int
con_screen_pens(void)
{
    struct Process *pr;
    struct MsgPort *port;
    struct InfoData id;
    struct Window *w;
    int depth, pens;

    pens = 8;
    pr = (struct Process *)FindTask(NULL);
    if (pr == NULL || pr->pr_ConsoleTask == NULL)
        return pens;
    port = (struct MsgPort *)pr->pr_ConsoleTask;
    memset(&id, 0, sizeof(id));
    DoPkt(port, ACTION_DISK_INFO, (LONG)MKBADDR(&id), 0, 0, 0, 0);
    w = (struct Window *)id.id_VolumeNode;
    if (w != NULL && w->WScreen != NULL) {
        depth = (int)w->WScreen->BitMap.Depth;
        if (depth >= 3)
            pens = 8;
        else if (depth == 2)
            pens = 4;
        else
            pens = 2;
    }
    DoPkt(port, ACTION_UNDISK_INFO, 0, 0, 0, 0, 0);
    return pens;
}
