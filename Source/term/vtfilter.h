/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * vtfilter.h - xterm output -> Amiga console.device, and Amiga console
 * keys -> xterm input.  Portable C (no Amiga headers) so it can be tested
 * on the host.
 */
#ifndef SSH_VTFILTER_H
#define SSH_VTFILTER_H

typedef void (*vt_emit_fn)(void *ctx, const unsigned char *p, unsigned long n);

struct vt {
    int state;
    int dec_graphics;           /* ESC ( 0 active in G0 */
    int app_cursor;             /* DECCKM: cursor keys send ESC O x */
    unsigned long ucs;          /* UTF-8 decoding */
    int ulen;
    char par[64];               /* CSI parameter bytes */
    int plen;
    char inter;                 /* last CSI intermediate byte */
    unsigned char out[512];
    unsigned long olen;
    vt_emit_fn emit;
    void *ctx;
};

void vt_init(struct vt *v, vt_emit_fn emit, void *ctx);
/* translate server output; call vt_flush() after a batch */
void vt_write(struct vt *v, const unsigned char *p, unsigned long n);
void vt_flush(struct vt *v);

/* keyboard side */
#define KM_RESIZED  1           /* window bounds report parsed: rows/cols */
#define KM_REQUERY  2           /* window was resized: ask for its bounds */

struct keymap {
    int state;
    unsigned char seq[40];
    int len;
    unsigned long rows, cols;
    struct vt *vt;              /* for app_cursor */
};

void km_init(struct keymap *k, struct vt *vt);
/* translate console input; out must hold 8 * n bytes.  Returns the number
 * of output bytes; *flags gets KM_* bits. */
unsigned long km_feed(struct keymap *k, const unsigned char *in,
                      unsigned long n, unsigned char *out, int *flags);

#endif
