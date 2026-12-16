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
 *   CSI 1/2 K, CSI 1/2/3 J -> built from CUP, K, J and spaces (the console's
 *                             ED and EL only erase to the end)
 *   CSI t;b r (DECSTBM)    -> track region; IL/DL at the edges to scroll
 *   ESC 7/8, CSI s/u       -> save/restore via CUP (CSI s is aSDSS here)
 *   CSI n d (VPA)          -> CUP n;col
 *   SGR 30-37 on 4/2 pens  -> nearest of the pens that exist
 *   CSI ?9/1000/1002/1003/1006 -> xterm mouse; aSRE class 2
 *   OSC 52 ; c ; b64 BEL   -> clipboard write (titles OSC 0/2 dropped)
 *   OSC ... BEL/ST, unknown CSI/ESC sequences -> swallowed whole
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
    v->npens = 8;
    v->rows = 24;
    v->cols = 80;
    v->st = 1;
    v->sb = 24;
    v->row = 1;
    v->col = 1;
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

static void
cup(struct vt *v, unsigned long r, unsigned long c)
{
    if (r < 1)
        r = 1;
    if (c < 1)
        c = 1;
    if (r > v->rows)
        r = v->rows;
    if (c > v->cols)
        c = v->cols;
    v->row = r;
    v->col = c;
    put(v, CSI_8);
    put_num(v, r);
    put(v, ';');
    put_num(v, c);
    put(v, 'H');
}

static int
full_region(struct vt *v)
{
    return v->st == 1 && v->sb == v->rows;
}

static void
scroll_up(struct vt *v)
{
    put(v, CSI_8);
    put_num(v, v->st);
    put(v, 'H');
    put(v, CSI_8);
    put(v, 'M');
    put(v, CSI_8);
    put_num(v, v->sb);
    put(v, 'H');
    put(v, CSI_8);
    put(v, 'L');
    cup(v, v->sb, v->col);
}

static void
scroll_down(struct vt *v)
{
    put(v, CSI_8);
    put_num(v, v->st);
    put(v, 'H');
    put(v, CSI_8);
    put(v, 'L');
    if (v->sb < v->rows) {
        put(v, CSI_8);
        put_num(v, v->sb + 1);
        put(v, 'H');
        put(v, CSI_8);
        put(v, 'M');
    }
    cup(v, v->st, v->col);
}

static void
index_down(struct vt *v)
{
    if (v->row < v->sb) {
        v->row++;
        if (full_region(v))
            put(v, '\n');
        else
            cup(v, v->row, v->col);
        return;
    }
    if (full_region(v)) {
        put(v, '\n');
        return;
    }
    scroll_up(v);
}

static void
index_up(struct vt *v)
{
    if (v->row > v->st) {
        v->row--;
        cup(v, v->row, v->col);
        return;
    }
    if (full_region(v)) {
        put(v, 0x1B);
        put(v, 'M');
        return;
    }
    scroll_down(v);
}

static void
note_char(struct vt *v)
{
    if (v->col < v->cols)
        v->col++;
}

/* console.device ED and EL erase only to the end of display / line
 * (console.doc: "only to end").  xterm programs also send 1 (to the
 * cursor) and 2 (all); build those from CUP, K, J and spaces.  The
 * cursor ends where it started, as in xterm. */
static void
erase_line(struct vt *v, unsigned long mode)
{
    unsigned long r, c, i;

    r = v->row;
    c = v->col;
    if (mode == 0) {
        put(v, CSI_8);
        put(v, 'K');
    } else if (mode == 2 || (mode == 1 && c >= v->cols)) {
        cup(v, r, 1);
        put(v, CSI_8);
        put(v, 'K');
        cup(v, r, c);
    } else if (mode == 1) {
        cup(v, r, 1);
        for (i = 0; i < c; i++)
            put(v, ' ');
        cup(v, r, c);
    }
}

static void
erase_display(struct vt *v, unsigned long mode)
{
    unsigned long r, c, i;

    r = v->row;
    c = v->col;
    if (mode == 0) {
        put(v, CSI_8);
        put(v, 'J');
    } else if (mode == 2) {
        cup(v, 1, 1);
        put(v, CSI_8);
        put(v, 'J');
        cup(v, r, c);
    } else if (mode == 1) {
        for (i = 1; i < r; i++) {
            cup(v, i, 1);
            put(v, CSI_8);
            put(v, 'K');
        }
        cup(v, r, c);
        erase_line(v, 1);
    }
    /* 3 (scrollback) and anything else: nothing to do */
}

static void
mouse_sre(struct vt *v, int on)
{
    put(v, CSI_8);
    puts_(v, on ? "2;4{" : "2;4}");
}

static int
b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

static void
osc_dispatch(struct vt *v)
{
    unsigned char out[384];
    unsigned long i, o, n, acc, bits;
    int d;
    unsigned char c;

    n = (unsigned long)v->oscn;
    if (n < 3 || v->osc[0] != '5' || v->osc[1] != '2' || v->osc[2] != ';')
        return;
    if (v->clip == NULL)
        return;
    i = 3;
    while (i < n && v->osc[i] != ';')
        i++;
    if (i >= n || v->osc[i] != ';')
        return;
    i++;
    if (i < n && v->osc[i] == '?')
        return;                               /* query: ignore */
    o = 0;
    acc = 0;
    bits = 0;
    for (; i < n; i++) {
        c = (unsigned char)v->osc[i];
        if (c == '=')
            break;
        d = b64val(c);
        if (d < 0)
            continue;
        acc = (acc << 6) | (unsigned long)d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o < sizeof(out))
                out[o++] = (unsigned char)((acc >> bits) & 0xFF);
        }
    }
    v->clip(v->ctx, out, o);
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
        }
        if (v->npens <= 4) {
            if (c >= 30 && c <= 37) {
                if (v->npens == 2)
                    c = (c == 37 || c == 36) ? 30 : 31;
                else
                    c = 30 + (unsigned char)"\x01\x03\x02\x03\x03\x03\x02\x02"[c - 30];
            } else if (c >= 40 && c <= 47) {
                if (v->npens == 2)
                    c = (c == 40) ? 40 : 41;
                else
                    c = 40 + (unsigned char)"\x01\x03\x02\x03\x03\x03\x02\x02"[c - 40];
            }
        }
        if (!(c <= 8 || (c >= 22 && c <= 28)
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
        case 9:
        case 1000:
        case 1002:
        case 1003:
            if (set)
                v->mouse = (int)p[i];
            else if (v->mouse == (int)p[i] || p[i] == 1000)
                v->mouse = 0;
            mouse_sre(v, v->mouse != 0);
            break;
        case 1006:
            v->mouse_sgr = set;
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
            v->row = 1;
            v->col = 1;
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
    case 'H': case 'L': case 'M': case 'P': case 'S':
    case 'T': case 'f': case 'Z':
        n = params(v->par, v->plen, p, 4);
        if (p[0] == 0)
            p[0] = 1;
        if (final == 'A') {
            v->row = v->row > p[0] ? v->row - p[0] : 1;
        } else if (final == 'B' || final == 'E') {
            v->row += p[0];
            if (v->row > v->rows)
                v->row = v->rows;
            if (final == 'E')
                v->col = 1;
        } else if (final == 'C') {
            v->col += p[0];
            if (v->col > v->cols)
                v->col = v->cols;
        } else if (final == 'D') {
            v->col = v->col > p[0] ? v->col - p[0] : 1;
        } else if (final == 'F') {
            v->row = v->row > p[0] ? v->row - p[0] : 1;
            v->col = 1;
        } else if (final == 'H' || final == 'f') {
            if (n < 2 || p[1] == 0)
                p[1] = 1;
            v->row = p[0];
            v->col = p[1];
            if (v->row > v->rows)
                v->row = v->rows;
            if (v->col > v->cols)
                v->col = v->cols;
        }
        if ((final == 'S' || final == 'T') && !full_region(v)) {
            while (p[0]-- > 0) {
                if (final == 'S')
                    scroll_up(v);
                else
                    scroll_down(v);
            }
            return;
        }
        if ((final == 'L' || final == 'M') && !full_region(v)
                && v->sb < v->rows) {
            put(v, CSI_8);
            for (n = 0; n < v->plen; n++)
                put(v, (unsigned char)v->par[n]);
            put(v, final);
            put(v, CSI_8);
            put_num(v, v->sb + 1);
            put(v, 'H');
            put(v, CSI_8);
            put(v, (unsigned char)(final == 'L' ? 'M' : 'L'));
            cup(v, v->row, v->col);
            return;
        }
        put(v, CSI_8);
        for (n = 0; n < v->plen; n++)
            put(v, (unsigned char)v->par[n]);
        put(v, final);
        return;
    case 'm':
        sgr(v);
        return;
    case 'J':                                 /* ED: console has 0 only */
    case 'K':                                 /* EL: console has 0 only */
        params(v->par, v->plen, p, 4);
        if (final == 'K')
            erase_line(v, p[0]);
        else
            erase_display(v, p[0]);
        return;
    case 'G':
    case '`':                                 /* HPA = CHA */
        params(v->par, v->plen, p, 4);
        if (p[0] == 0)
            p[0] = 1;
        v->col = p[0];
        if (v->col > v->cols)
            v->col = v->cols;
        put(v, '\r');
        if (p[0] > 1) {
            put(v, CSI_8);
            put_num(v, p[0] - 1);
            put(v, 'C');
        }
        return;
    case 'd':                                 /* VPA */
        params(v->par, v->plen, p, 4);
        if (p[0] == 0)
            p[0] = 1;
        cup(v, p[0], v->col);
        return;
    case 'r':                                 /* DECSTBM — not Amiga aWBR */
        n = params(v->par, v->plen, p, 4);
        v->st = (n < 1 || p[0] == 0) ? 1 : p[0];
        v->sb = (n < 2 || p[1] == 0) ? v->rows : p[1];
        if (v->st < 1)
            v->st = 1;
        if (v->sb > v->rows)
            v->sb = v->rows;
        if (v->st > v->sb) {
            v->st = 1;
            v->sb = v->rows;
        }
        cup(v, 1, 1);
        return;
    case 's':
        v->sav_row = v->row;
        v->sav_col = v->col;
        v->saved = 1;
        return;
    case 'u':
        if (v->saved)
            cup(v, v->sav_row, v->sav_col);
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
    /* t, c, b, q ...: swallowed */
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
                    if (--v->ulen == 0) {
                        put_ucs(v, v->ucs);
                        note_char(v);
                    }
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
                note_char(v);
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
            } else if (c == 13) {
                v->col = 1;
                put(v, c);
            } else if (c == 10) {
                index_down(v);
            } else if (c == 8) {
                if (v->col > 1)
                    v->col--;
                put(v, c);
            } else if (c == 9) {
                v->col = ((v->col - 1) / 8 + 1) * 8 + 1;
                if (v->col > v->cols)
                    v->col = v->cols;
                put(v, c);
            } else if (c == 7 || c == 12) {
                put(v, c);
                if (c == 12) {
                    v->row = 1;
                    v->col = 1;
                }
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
                v->oscn = 0;
            } else if (c == '(') {
                v->state = S_CHARSET;
            } else if (c == ')' || c == '*' || c == '+' || c == '#'
                    || c == '%' || c == ' ') {
                v->state = S_ESC_SKIP;
            } else if (c == '7') {
                v->sav_row = v->row;
                v->sav_col = v->col;
                v->saved = 1;
            } else if (c == '8') {
                if (v->saved)
                    cup(v, v->sav_row, v->sav_col);
            } else if (c == 'D') {
                index_down(v);
            } else if (c == 'E') {
                v->col = 1;
                put(v, '\r');
                index_down(v);
            } else if (c == 'M') {
                index_up(v);
            } else if (c == 'c') {
                put(v, 0x1B);
                put(v, c);
                v->dec_graphics = 0;
                v->app_cursor = 0;
                if (v->mouse)
                    mouse_sre(v, 0);
                v->mouse = 0;
                v->mouse_sgr = 0;
                v->st = 1;
                v->sb = v->rows;
                v->row = 1;
                v->col = 1;
                v->saved = 0;
                /* RIS resets aSDSS; put reverse pens and window bg back. */
                if (v->reverse) {
                    put(v, CSI_8);
                    puts_(v, "41;30m");
                    put(v, CSI_8);
                    puts_(v, ">1m");
                    put(v, CSI_8);
                    puts_(v, " s");
                }
            }
            /* ESC =/>, others: swallowed */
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
            if (c == 7) {
                osc_dispatch(v);
                v->oscn = 0;
                v->state = S_GROUND;
            } else if (c == 0x1B) {
                v->state = S_OSC_ESC;
            } else if (v->oscn < (int)sizeof(v->osc) - 1) {
                v->osc[v->oscn++] = (char)c;
            }
            break;
        case S_OSC_ESC:
            if (c == '\\') {
                osc_dispatch(v);
                v->oscn = 0;
                v->state = S_GROUND;
            } else {
                v->state = S_OSC;
            }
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

static unsigned long
emit_num(unsigned char *o, unsigned long n)
{
    char d[12];
    int i, j;

    i = 0;
    do {
        d[i++] = (char)('0' + (n % 10));
        n /= 10;
    } while (n > 0);
    j = 0;
    while (i > 0)
        o[j++] = (unsigned char)d[--i];
    return (unsigned long)j;
}

/* IECLASS_RAWMOUSE / POINTERPOS -> xterm X10 or SGR 1006 */
static unsigned long
km_mouse(struct keymap *k, unsigned char *o, unsigned long *p)
{
    static int last = 3;
    unsigned long x, y, n;
    int code, up, b, motion, sb;

    code = (int)p[2];
    up = (code & 0x80) != 0;
    code &= 0x7F;
    motion = (p[0] == 4) || (code != 0x68 && code != 0x69 && code != 0x6A);
    if (code == 0x68)
        b = 0;
    else if (code == 0x69)
        b = 2;
    else if (code == 0x6A)
        b = 1;
    else
        b = last == 3 ? 3 : last;
    if (motion) {
        if (k->vt->mouse != 1002 && k->vt->mouse != 1003)
            return 0;
        sb = 32 + (last == 3 ? 3 : last);
    } else if (up) {
        sb = b;
        last = 3;
    } else {
        sb = b;
        last = b;
    }
    if (k->vt->mouse == 9 && (up || motion))
        return 0;
    x = p[4];
    y = p[5];
    if (x > k->cols)
        x = x / 8 + 1;
    if (y > k->rows)
        y = y / 8 + 1;
    if (x < 1)
        x = 1;
    if (y < 1)
        y = 1;
    if (k->vt->mouse_sgr) {
        o[0] = 0x1B;
        o[1] = '[';
        o[2] = '<';
        n = 3;
        n += emit_num(o + n, (unsigned long)sb);
        o[n++] = ';';
        n += emit_num(o + n, x);
        o[n++] = ';';
        n += emit_num(o + n, y);
        o[n++] = (unsigned char)(up && !motion ? 'm' : 'M');
        return n;
    }
    if (up)
        sb = 3;
    if (x > 223)
        x = 223;
    if (y > 223)
        y = 223;
    o[0] = 0x1B;
    o[1] = '[';
    o[2] = 'M';
    o[3] = (unsigned char)(32 + sb);
    o[4] = (unsigned char)(32 + x);
    o[5] = (unsigned char)(32 + y);
    return 6;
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
            if (k->vt != NULL) {
                if (k->vt->sb == k->vt->rows)
                    k->vt->sb = p[2];
                k->vt->rows = p[2];
                k->vt->cols = p[3];
            }
            *flags |= KM_RESIZED;
        }
        return 0;
    }
    if (final == '|') {
        /* aIER: CSI class;subclass;code;qual;x;y;sec;micros | */
        n = params((const char *)s, len - 1, p, 8);
        if (p[0] == 11)
            *flags |= KM_CLOSE;               /* IECLASS_CLOSEWINDOW */
        else if (p[0] == 12 || p[0] == 21)
            *flags |= KM_REQUERY;             /* SIZEWINDOW / CHANGEWINDOW */
        else if ((p[0] == 2 || p[0] == 4) && k->vt != NULL && k->vt->mouse)
            return km_mouse(k, o, p);
        return 0;                             /* never inject into the pty */
    }
    if (final == 'v') {
        /* aRAV: CSI 0 SP v — clip utility wants us to paste */
        *flags |= KM_PASTE;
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
            if (c >= 0x40 && c <= 0x7E) {
                if (k->len < (int)sizeof(k->seq))
                    k->seq[k->len++] = c;
                k->state = 0;
                if (k->len < (int)sizeof(k->seq))
                    o += km_csi(k, out + o, flags);
            } else if (k->len < (int)sizeof(k->seq) - 1) {
                k->seq[k->len++] = c;
            }
            continue;
        }
        if (c == CSI_8) {
            k->state = 1;
            k->len = 0;
        } else if (c == 0x1C) {
            *flags |= KM_CLOSE;               /* CON: Ctrl-\ in raw mode */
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
