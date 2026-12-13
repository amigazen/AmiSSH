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
typedef void (*vt_clip_fn)(void *ctx, const unsigned char *p, unsigned long n);

struct vt {
    int state;
    int dec_graphics;           /* ESC ( 0 active in G0 */
    int app_cursor;             /* DECCKM: cursor keys send ESC O x */
    int reverse;                /* session uses pen 0 on pen 1 + >1 */
    int npens;                  /* 8, 4 or 2: SGR 30-37 mapping */
    int mouse;                  /* 0, 9, 1000, 1002, 1003 */
    int mouse_sgr;              /* CSI ?1006h */
    unsigned long row, col;     /* 1-based cursor */
    unsigned long rows, cols;
    unsigned long st, sb;       /* DECSTBM region */
    unsigned long sav_row, sav_col;
    int saved;
    unsigned long ucs;          /* UTF-8 decoding */
    int ulen;
    char par[64];               /* CSI parameter bytes */
    int plen;
    char inter;                 /* last CSI intermediate byte */
    char osc[512];
    int oscn;
    unsigned char out[512];
    unsigned long olen;
    vt_emit_fn emit;
    vt_clip_fn clip;
    void *ctx;
};

void vt_init(struct vt *v, vt_emit_fn emit, void *ctx);
/* translate server output; call vt_flush() after a batch */
void vt_write(struct vt *v, const unsigned char *p, unsigned long n);
void vt_flush(struct vt *v);

/* keyboard side */
#define KM_RESIZED  1           /* window bounds report parsed: rows/cols */
#define KM_REQUERY  2           /* SIZEWINDOW / CHANGEWINDOW (zoom): re-query */
#define KM_CLOSE    4           /* CLOSEWINDOW gadget, or Ctrl-\ (0x1C) */
#define KM_PASTE    8           /* aRAV: Right-Amiga-V, read the clipboard */

struct keymap {
    int state;
    unsigned char seq[80];
    int len;
    unsigned long rows, cols;
    struct vt *vt;              /* for app_cursor, mouse, size */
};

void km_init(struct keymap *k, struct vt *vt);
/* translate console input; out must hold 8 * n bytes.  Returns the number
 * of output bytes; *flags gets KM_* bits. */
unsigned long km_feed(struct keymap *k, const unsigned char *in,
                      unsigned long n, unsigned char *out, int *flags);

#endif
