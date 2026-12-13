/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * vtfilter.c - a translation filter, not a terminal emulator.
 *
 * The Amiga console already implements much of ECMA-48 (CUP, ED, EL,
 * ICH/DCH, IL/DL, SU/SD, SGR 0-8/22-27, colours 30-37/40-47).  This filter
 * passes those through and rewrites or swallows what it does not have:
 *
 *   UTF-8                  -> ISO-8859-1, box drawing -> + - |, else ?
 *   ESC ( 0 line drawing   -> ASCII + - |
 *   SGR 90-97/100-107, 38;5;n, 38;2;r;g;b -> nearest of colours 30-37/40-47
 *   CSI n G (CHA)          -> CR + CSI n-1 C
 *   CSI n X (ECH)          -> CSI n P + CSI n @  (same effect)
 *   CSI ?25 h/l            -> CSI " p" / CSI "0 p"  (cursor on/off)
 *   CSI ?1 h/l             -> DECCKM flag for the keymap
 *   CSI ?1049/47/1047 h/l  -> clear the screen (no alternate screen)
 *   OSC ... BEL/ST, unknown CSI/ESC sequences -> swallowed whole
 *
 * Not yet: scroll regions (DECSTBM), save/restore cursor, VPA.  A cell-grid
 * emulator would do these properly (milestone 7).
 */
#include <string.h>

#include "vtfilter.h"

#define CSI_8 0x9B

enum { S_GROUND, S_ESC, S_CSI, S_OSC, S_OSC_ESC, S_CHARSET, S_ESC_SKIP };

void
vt_init(struct vt *v, vt_emit_fn emit, void *ctx)
{
    memset(v, 0, sizeof(*v));
    v->emit = emit;
    v->ctx = ctx;
}

void
vt_flush(struct vt *v)
{
    if (v->olen > 0) {
        v->emit(v->ctx, v->out, v->olen);
        v->olen = 0;
    }
}

static void
put(struct vt *v, unsigned char c)
{
    if (v->olen == sizeof(v->out))
        vt_flush(v);
    v->out[v->olen++] = c;
}

static void
puts_(struct vt *v, const char *s)
{
    while (*s)
        put(v, (unsigned char)*s++);
}

static void
put_num(struct vt *v, unsigned long n)
{
    char d[12];
    int i = 0;

    do {
        d[i++] = (char)('0' + n % 10);
        n /= 10;
    } while (n > 0);
    while (i > 0)
        put(v, (unsigned char)d[--i]);
}

/* ---- characters ---------------------------------------------------- */

static unsigned char
box_char(unsigned long u)
{
    switch (u) {
    case 0x2500: case 0x2501: case 0x2504: case 0x2505: case 0x2508:
    case 0x2509: case 0x254C: case 0x254D: case 0x2550:
        return '-';
    case 0x2502: case 0x2503: case 0x2506: case 0x2507: case 0x250A:
    case 0x250B: case 0x254E: case 0x254F: case 0x2551:
        return '|';
    }
    return '+';
}

static void
put_ucs(struct vt *v, unsigned long u)
{
    if (u < 0x80) {
        put(v, (unsigned char)u);
    } else if (u >= 0xA0 && u <= 0xFF) {
        put(v, (unsigned char)u);
    } else if (u >= 0x2500 && u <= 0x257F) {
        put(v, box_char(u));
    } else if (u == 0x2018 || u == 0x2019 || u == 0x2032) {
        put(v, '\'');
    } else if (u == 0x201C || u == 0x201D || u == 0x2033) {
        put(v, '"');
    } else if (u == 0x2010 || u == 0x2011 || u == 0x2013 || u == 0x2014
            || u == 0x2212) {
        put(v, '-');
    } else if (u == 0x2026) {
        puts_(v, "...");
    } else if (u == 0x2022 || u == 0x00B7 || u == 0x2219) {
        put(v, 0xB7);
    } else if (u == 0x20AC) {
        put(v, 'E');
    } else if (u >= 0x2580 && u <= 0x259F) {
        put(v, '#');                       /* blocks and shades */
    } else {
        put(v, '?');
    }
}

/* DEC special graphics (ESC ( 0) */
static void
put_dec(struct vt *v, unsigned char c)
{
    switch (c) {
    case 'j': case 'k': case 'l': case 'm': case 'n':
    case 't': case 'u': case 'v': case 'w': case '`':
        put(v, '+');
        return;
    case 'q':
        put(v, '-');
        return;
    case 'x':
        put(v, '|');
        return;
    case 'a':
        put(v, '#');
        return;
    case 'f':
        put(v, 0xB0);
        return;
    case 'g':
        put(v, 0xB1);
        return;
    case '~':
        put(v, 0xB7);
        return;
    }
    put(v, c);
}

/* ---- CSI ----------------------------------------------------------- */

/* parse up to max numeric parameters; empty ones are 0 */
static int
params(const char *p, int plen, unsigned long *val, int max)
{
    int n, i;

    n = 0;
    val[0] = 0;
    for (i = 0; i < plen; i++) {
        if (p[i] >= '0' && p[i] <= '9') {
            val[n] = val[n] * 10 + (unsigned long)(p[i] - '0');
        } else if (p[i] == ';' || p[i] == ':') {
            if (n + 1 < max)
                val[++n] = 0;
        }
    }
    return n + 1;
}

/* 256 colour index or RGB -> one of the 8 basic colours */
static unsigned long
rgb8(unsigned long r, unsigned long g, unsigned long b)
{
    return (r >= 128 ? 1 : 0) | (g >= 128 ? 2 : 0) | (b >= 128 ? 4 : 0);
}

static unsigned long
idx8(unsigned long n)
{
    unsigned long r, g, b;

    if (n < 8)
        return n;
    if (n < 16)
        return n - 8;
    if (n < 232) {
        n -= 16;
        r = n / 36;
        g = (n / 6) % 6;
        b = n % 6;
        return (r >= 3 ? 1 : 0) | (g >= 3 ? 2 : 0) | (b >= 3 ? 4 : 0);
    }
    return n >= 244 ? 7 : 0;
}

static void
sgr(struct vt *v)
{
    unsigned long p[16], c;
    int n, i, first;

    n = params(v->par, v->plen, p, 16);
    put(v, CSI_8);
    first = 1;
    for (i = 0; i < n; i++) {
        c = p[i];
        if ((c == 38 || c == 48) && i + 2 < n && p[i + 1] == 5) {
            c = (c == 38 ? 30 : 40) + idx8(p[i + 2]);
            i += 2;
        } else if ((c == 38 || c == 48) && i + 4 < n && p[i + 1] == 2) {
            c = (c == 38 ? 30 : 40) + rgb8(p[i + 2], p[i + 3], p[i + 4]);
            i += 4;
        } else if (c == 38 || c == 48) {
            break;                            /* malformed: stop here */
        } else if (c >= 90 && c <= 97) {
            c -= 60;
        } else if (c >= 100 && c <= 107) {
            c -= 60;
        } else if (c == 21) {
            c = 22;
        } else if (!(c <= 8 || (c >= 22 && c <= 28)
                || (c >= 30 && c <= 37) || c == 39
                || (c >= 40 && c <= 47) || c == 49)) {
            continue;
        }
        if (!first)
            put(v, ';');
        put_num(v, c);
        first = 0;
    }
    if (first)
        put(v, '0');
    put(v, 'm');
}

static void
csi_private(struct vt *v, unsigned char final)
{
    unsigned long p[8];
    int n, i, set;

    if (v->par[0] != '?' || (final != 'h' && final != 'l'))
        return;
    set = final == 'h';
    n = params(v->par + 1, v->plen - 1, p, 8);
    for (i = 0; i < n; i++) {
        switch (p[i]) {
        case 1:
            v->app_cursor = set;
            break;
        case 7:
            put(v, CSI_8);
            puts_(v, set ? "?7h" : "?7l");
            break;
        case 25:
            put(v, CSI_8);
            puts_(v, set ? " p" : "0 p");
            break;
        case 47:
        case 1047:
        case 1049:
            put(v, CSI_8);
            put(v, 'H');
            put(v, CSI_8);
            put(v, 'J');
            break;
        }
    }
}

static void
csi_dispatch(struct vt *v, unsigned char final)
{
    unsigned long p[4];
    int n;

    if (v->plen > 0 && (v->par[0] == '?' || v->par[0] == '>'
            || v->par[0] == '=' || v->par[0] == '<')) {
        csi_private(v, final);
        return;
    }
    if (v->inter != 0)
        return;                               /* CSI ... SP q etc. */
    switch (final) {
    case '@': case 'A': case 'B': case 'C': case 'D': case 'E': case 'F':
    case 'H': case 'J': case 'K': case 'L': case 'M': case 'P': case 'S':
    case 'T': case 'f': case 'Z':
        put(v, CSI_8);
        for (n = 0; n < v->plen; n++)
            put(v, (unsigned char)v->par[n]);
        put(v, final);
        return;
    case 'm':
        sgr(v);
        return;
    case 'G':
    case '`':                                 /* HPA = CHA */
        params(v->par, v->plen, p, 4);
        put(v, '\r');
        if (p[0] > 1) {
            put(v, CSI_8);
            put_num(v, p[0] - 1);
            put(v, 'C');
        }
        return;
    case 'X':
        params(v->par, v->plen, p, 4);
        if (p[0] == 0)
            p[0] = 1;
        put(v, CSI_8);
        put_num(v, p[0]);
        put(v, 'P');
        put(v, CSI_8);
        put_num(v, p[0]);
        put(v, '@');
        return;
    case 'n':
        /* DSR 6 (cursor position): the console answers on its input,
         * and the keymap forwards the answer to the server */
        params(v->par, v->plen, p, 4);
        if (p[0] == 6) {
            put(v, CSI_8);
            puts_(v, "6n");
        }
        return;
    case 'h':
    case 'l':
        params(v->par, v->plen, p, 4);
        if (p[0] == 20) {                     /* LNM */
            put(v, CSI_8);
            puts_(v, final == 'h' ? "20h" : "20l");
        }
        return;
    }
    /* r (scroll region), s/u, t, d, c, b, q ...: swallowed */
}

/* ---- the state machine --------------------------------------------- */

void
vt_write(struct vt *v, const unsigned char *p, unsigned long n)
{
    unsigned long i;
    unsigned char c;

    for (i = 0; i < n; i++) {
        c = p[i];
        /* CAN and SUB abort any sequence */
        if ((c == 0x18 || c == 0x1A) && v->state != S_GROUND) {
            v->state = S_GROUND;
            continue;
        }
        switch (v->state) {
        case S_GROUND:
            if (v->ulen > 0) {
                if ((c & 0xC0) == 0x80) {
                    v->ucs = (v->ucs << 6) | (c & 0x3F);
                    if (--v->ulen == 0)
                        put_ucs(v, v->ucs);
                    continue;
                }
                v->ulen = 0;
                put(v, '?');                  /* truncated sequence */
            }
            if (c == 0x1B) {
                v->state = S_ESC;
            } else if (c >= 0x20 && c < 0x7F) {
                if (v->dec_graphics && c >= 0x60)
                    put_dec(v, c);
                else
                    put(v, c);
            } else if (c >= 0xC2 && c <= 0xDF) {
                v->ucs = c & 0x1F;
                v->ulen = 1;
            } else if (c >= 0xE0 && c <= 0xEF) {
                v->ucs = c & 0x0F;
                v->ulen = 2;
            } else if (c >= 0xF0 && c <= 0xF4) {
                v->ucs = c & 0x07;
                v->ulen = 3;
            } else if (c >= 0x80) {
                put(v, '?');                  /* never pass C1 (0x9B!) */
            } else if (c == 7 || c == 8 || c == 9 || c == 10 || c == 12
                    || c == 13) {
                put(v, c);
            }
            /* other C0 controls (SO/SI switch the Amiga charset): drop */
            break;
        case S_ESC:
            v->state = S_GROUND;
            if (c == '[') {
                v->state = S_CSI;
                v->plen = 0;
                v->inter = 0;
            } else if (c == ']' || c == 'P' || c == '_' || c == '^') {
                v->state = S_OSC;            /* OSC, DCS, APC, PM */
            } else if (c == '(') {
                v->state = S_CHARSET;
            } else if (c == ')' || c == '*' || c == '+' || c == '#'
                    || c == '%' || c == ' ') {
                v->state = S_ESC_SKIP;
            } else if (c == 'M' || c == 'D' || c == 'E' || c == 'c') {
                put(v, 0x1B);
                put(v, c);
                if (c == 'c') {
                    v->dec_graphics = 0;
                    v->app_cursor = 0;
                }
            }
            /* ESC 7/8, ESC =/>, others: swallowed */
            break;
        case S_CSI:
            if (c >= 0x30 && c <= 0x3F) {
                if (v->plen < (int)sizeof(v->par))
                    v->par[v->plen++] = (char)c;
            } else if (c >= 0x20 && c <= 0x2F) {
                v->inter = (char)c;
            } else if (c >= 0x40 && c <= 0x7E) {
                v->state = S_GROUND;
                csi_dispatch(v, c);
            } else if (c == 0x1B) {
                v->state = S_ESC;
            } else if (c < 0x20) {
                /* C0 inside CSI is executed (VT100 behaviour) */
                if (c == 8 || c == 10 || c == 13)
                    put(v, c);
            } else {
                v->state = S_GROUND;
            }
            break;
        case S_OSC:
            if (c == 7)
                v->state = S_GROUND;
            else if (c == 0x1B)
                v->state = S_OSC_ESC;
            break;
        case S_OSC_ESC:
            v->state = c == '\\' ? S_GROUND : S_OSC;
            break;
        case S_CHARSET:
            v->dec_graphics = (c == '0');
            v->state = S_GROUND;
            break;
        case S_ESC_SKIP:
            v->state = S_GROUND;
            break;
        }
    }
}

/* ---- keyboard ------------------------------------------------------ */

void
km_init(struct keymap *k, struct vt *vt)
{
    memset(k, 0, sizeof(*k));
    k->vt = vt;
    k->rows = 24;
    k->cols = 80;
}

static unsigned long
emit_s(unsigned char *o, const char *s)
{
    unsigned long n = 0;

    while (s[n]) {
        o[n] = (unsigned char)s[n];
        n++;
    }
    return n;
}

/* a complete console CSI sequence (without the CSI) */
static unsigned long
km_csi(struct keymap *k, unsigned char *o, int *flags)
{
    static const char *fkeys[10] = {
        "\033OP", "\033OQ", "\033OR", "\033OS", "\033[15~",
        "\033[17~", "\033[18~", "\033[19~", "\033[20~", "\033[21~"
    };
    unsigned long p[8];
    unsigned char *s = k->seq, final;
    int len = k->len, n, app;

    final = s[len - 1];
    app = k->vt != NULL && k->vt->app_cursor;
    if (len == 1 && final >= 'A' && final <= 'D') {
        o[0] = 0x1B;
        o[1] = app ? 'O' : '[';
        o[2] = final;
        return 3;
    }
    if (len == 1 && final == 'T')
        return emit_s(o, "\033[5~");          /* shift-up: Page Up */
    if (len == 1 && final == 'S')
        return emit_s(o, "\033[6~");          /* shift-down: Page Down */
    if (len == 2 && s[0] == ' ' && final == 'A')
        return emit_s(o, "\033[H");           /* shift-left: Home */
    if (len == 2 && s[0] == ' ' && final == '@')
        return emit_s(o, "\033[F");           /* shift-right: End */
    if (final == '~') {
        if (len == 2 && s[0] == '?')
            return emit_s(o, "\033[28~");     /* Help */
        n = params((const char *)s, len - 1, p, 8);
        if (n == 1 && p[0] <= 9)
            return emit_s(o, fkeys[p[0]]);
        if (n == 1 && p[0] == 10)
            return emit_s(o, "\033[23~");     /* shift-F1: F11 */
        if (n == 1 && p[0] == 11)
            return emit_s(o, "\033[24~");     /* shift-F2: F12 */
        if (n == 1 && p[0] == 40)
            return emit_s(o, "\033[2~");      /* Insert */
        if (n == 1 && p[0] == 41)
            return emit_s(o, "\033[5~");      /* Page Up */
        if (n == 1 && p[0] == 42)
            return emit_s(o, "\033[6~");      /* Page Down */
        if (n == 1 && p[0] == 44)
            return emit_s(o, "\033[H");       /* Home */
        if (n == 1 && p[0] == 45)
            return emit_s(o, "\033[F");       /* End */
        return 0;
    }
    if (final == 'r') {
        /* window bounds report: CSI 1;1;rows;cols SP r */
        n = params((const char *)s, len - 1, p, 8);
        if (n == 4 && p[2] > 0 && p[3] > 0) {
            k->rows = p[2];
            k->cols = p[3];
            *flags |= KM_RESIZED;
        }
        return 0;
    }
    if (final == '|') {
        /* raw input event; class 12 = window resized */
        n = params((const char *)s, len - 1, p, 8);
        if (p[0] == 12)
            *flags |= KM_REQUERY;
        return 0;
    }
    if (final == 'R') {
        /* cursor position report for the server (DSR 6 reply) */
        o[0] = 0x1B;
        o[1] = '[';
        memcpy(o + 2, s, (unsigned long)len);
        return (unsigned long)len + 2;
    }
    return 0;
}

unsigned long
km_feed(struct keymap *k, const unsigned char *in, unsigned long n,
        unsigned char *out, int *flags)
{
    unsigned long i, o;
    unsigned char c;

    o = 0;
    *flags = 0;
    for (i = 0; i < n; i++) {
        c = in[i];
        if (k->state) {
            if (k->len < (int)sizeof(k->seq))
                k->seq[k->len++] = c;
            if (c >= 0x40 && c <= 0x7E) {
                k->state = 0;
                o += km_csi(k, out + o, flags);
            } else if (k->len == (int)sizeof(k->seq)) {
                k->state = 0;                 /* runaway: drop */
            }
            continue;
        }
        if (c == CSI_8) {
            k->state = 1;
            k->len = 0;
        } else if (c == 0x08) {
            out[o++] = 0x7F;                  /* Backspace */
        } else if (c == 0x7F) {
            o += emit_s(out + o, "\033[3~");  /* Del */
        } else if (c >= 0xA0) {
            out[o++] = (unsigned char)(0xC0 | (c >> 6));   /* Latin-1 */
            out[o++] = (unsigned char)(0x80 | (c & 0x3F));
        } else if (c < 0x80) {
            out[o++] = c;
        }
    }
    return o;
}
