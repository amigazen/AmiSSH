/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * vt_test.c - host unit tests for Source/term/vtfilter.c
 */
#include <stdio.h>
#include <string.h>
#include "../Source/term/vtfilter.h"

static unsigned char got[4096];
static unsigned long glen;
static unsigned char clipb[64];
static unsigned long clipn;
static int fails;

static void emit(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    memcpy(got + glen, p, n);
    glen += n;
}

static void clip_emit(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    if (n > sizeof(clipb))
        n = sizeof(clipb);
    memcpy(clipb, p, n);
    clipn = n;
}

static void show(const unsigned char *p, unsigned long n)
{
    unsigned long i;
    for (i = 0; i < n; i++) {
        if (p[i] == 0x9B) printf("<CSI>");
        else if (p[i] == 0x1B) printf("<ESC>");
        else if (p[i] < 32 || p[i] >= 127) printf("<%02X>", p[i]);
        else putchar(p[i]);
    }
}

static void out_case(const char *name, const char *in, const char *want)
{
    struct vt v;
    vt_init(&v, emit, NULL);
    glen = 0;
    vt_write(&v, (const unsigned char *)in, strlen(in));
    vt_flush(&v);
    if (glen != strlen(want) || memcmp(got, want, glen) != 0) {
        fails++;
        printf("FAIL %s: got ", name); show(got, glen);
        printf(" want "); show((const unsigned char *)want, strlen(want));
        printf("\n");
    }
}

static void key_case(const char *name, int app, const char *in, const char *want, int wflags)
{
    struct vt v;
    struct keymap k;
    unsigned char o[512];
    unsigned long n;
    int f;
    vt_init(&v, emit, NULL);
    v.app_cursor = app;
    km_init(&k, &v);
    n = km_feed(&k, (const unsigned char *)in, strlen(in), o, &f);
    if (n != strlen(want) || memcmp(o, want, n) != 0 || f != wflags) {
        fails++;
        printf("FAIL %s: got ", name); show(o, n); printf(" flags %d\n", f);
    }
}

int main(void)
{
    out_case("plain", "hello\r\n", "hello\r\n");
    out_case("utf8 latin1", "caf\xc3\xa9", "caf\xe9");
    out_case("utf8 box", "\xe2\x94\x8c\xe2\x94\x80\xe2\x94\x82", "+-|");
    out_case("utf8 other", "\xe4\xb8\xad", "?");
    out_case("c1 never passes", "\xc2\x9b", "?");
    out_case("cup", "\x1b[10;5H", "\x9b" "10;5H");
    out_case("sgr bright", "\x1b[1;91;104m", "\x9b" "1;31;44m");
    out_case("sgr 256", "\x1b[38;5;196m", "\x9b" "31m");
    out_case("sgr rgb", "\x1b[48;2;0;200;0m", "\x9b" "42m");
    out_case("sgr empty", "\x1b[m", "\x9b" "0m");
    {
        struct vt v;
        vt_init(&v, emit, NULL);
        v.reverse = 1;
        glen = 0;
        vt_write(&v, (const unsigned char *)"\x1b[7m\x1b[27m", 9);
        vt_flush(&v);
        if (glen != 7 || memcmp(got, "\x9b" "7m" "\x9b" "27m", 7) != 0) {
            fails++;
            printf("FAIL sgr reverse pass: got ");
            show(got, glen);
            printf("\n");
        }
        glen = 0;
        vt_write(&v, (const unsigned char *)"\x1b" "c", 2);
        vt_flush(&v);
        if (glen != 16 || memcmp(got,
                "\x1b" "c" "\x9b" "41;30m" "\x9b" ">1m" "\x9b" " s", 16) != 0) {
            fails++;
            printf("FAIL ris reverse restore: got ");
            show(got, glen);
            printf("\n");
        }
    }
    out_case("osc title", "\x1b]0;user@host: ~\x07$ ", "$ ");
    out_case("osc st", "\x1b]2;t\x1b\\x", "x");
    out_case("bracketed paste", "\x1b[?2004h$", "$");
    out_case("cursor hide", "\x1b[?25l", "\x9b" "0 p");
    out_case("altscreen", "\x1b[?1049h", "\x9bH\x9bJ");
    out_case("cha", "\x1b[5G", "\r\x9b" "4C");
    out_case("ech", "\x1b[3X", "\x9b" "3P\x9b" "3@");
    out_case("el 0", "\x1b[K", "\x9b" "K");
    out_case("el 0 explicit", "\x1b[0K", "\x9b" "K");
    out_case("el 2", "\x1b[5;10H\x1b[2K",
        "\x9b" "5;10H" "\x9b" "5;1H" "\x9b" "K" "\x9b" "5;10H");
    out_case("el 1", "\x1b[5;4H\x1b[1K",
        "\x9b" "5;4H" "\x9b" "5;1H" "    " "\x9b" "5;4H");
    out_case("el 1 at right edge", "\x1b[2;80H\x1b[1K",
        "\x9b" "2;80H" "\x9b" "2;1H" "\x9b" "K" "\x9b" "2;80H");
    out_case("ed 0", "\x1b[J", "\x9b" "J");
    out_case("ed 2", "\x1b[3;4H\x1b[2J",
        "\x9b" "3;4H" "\x9b" "1;1H" "\x9b" "J" "\x9b" "3;4H");
    out_case("ed 1", "\x1b[3;4H\x1b[1J",
        "\x9b" "3;4H" "\x9b" "1;1H" "\x9b" "K" "\x9b" "2;1H" "\x9b" "K"
        "\x9b" "3;4H" "\x9b" "3;1H" "    " "\x9b" "3;4H");
    out_case("ed 3 dropped", "\x1b[3J", "");
    out_case("decstbm", "\x1b[1;20r", "\x9b" "1;1H");
    out_case("vpa", "\x1b[10d", "\x9b" "10;1H");
    out_case("csi s save", "\x1b[10;5H\x1b[sX", "\x9b" "10;5HX");
    out_case("esc 78", "\x1b[10;5H\x1b" "7\x1b[1;1H\x1b" "8",
        "\x9b" "10;5H" "\x9b" "1;1H" "\x9b" "10;5H");
    out_case("csi u", "\x1b[10;5H\x1b[s\x1b[H\x1b[u",
        "\x9b" "10;5H" "\x9bH" "\x9b" "10;5H");
    out_case("mouse on", "\x1b[?1000h", "\x9b" "2;4{");
    out_case("mouse off", "\x1b[?1000l", "\x9b" "2;4}");
    out_case("sgr mouse only", "\x1b[?1006h", "");
    {
        struct vt v;
        const char *osc52;
        vt_init(&v, emit, NULL);
        v.npens = 4;
        glen = 0;
        vt_write(&v, (const unsigned char *)"\x1b[31;44m", 8);
        vt_flush(&v);
        if (glen != 7 || memcmp(got, "\x9b" "33;43m", 7) != 0) {
            fails++;
            printf("FAIL 4pen: got ");
            show(got, glen);
            printf("\n");
        }
        clipn = 0;
        v.clip = clip_emit;
        glen = 0;
        osc52 = "\x1b]52;c;SGVsbG8=\x07";
        vt_write(&v, (const unsigned char *)osc52, strlen(osc52));
        vt_flush(&v);
        if (clipn != 5 || memcmp(clipb, "Hello", 5) != 0) {
            fails++;
            printf("FAIL osc52: clipn %lu\n", clipn);
        }
    }
    out_case("dec graphics", "\x1b(0lqk\x1b(Bq", "+-+q");
    out_case("split csi", "\x1b[3", "");
    out_case("SO/SI dropped", "a\x0e" "b\x0f", "ab");
    key_case("up", 0, "\x9b" "A", "\x1b[A", 0);
    key_case("up app", 1, "\x9b" "A", "\x1bOA", 0);
    key_case("f1", 0, "\x9b" "0~", "\x1bOP", 0);
    key_case("f10", 0, "\x9b" "9~", "\x1b[21~", 0);
    key_case("bs del", 0, "\x08\x7f", "\x7f\x1b[3~", 0);
    key_case("latin1", 0, "\xe9", "\xc3\xa9", 0);
    key_case("bounds", 0, "\x9b" "1;1;30;100 r", "", KM_RESIZED);
    key_case("bounds2", 0, "\x9b" "1;1;30;100r", "", KM_RESIZED);
    key_case("resize ev", 0, "\x9b" "12;0;0;0;0;0;0;0|", "", KM_REQUERY);
    key_case("zoom ev", 0, "\x9b" "21;0;0;0;0;0;0;0|", "", KM_REQUERY);
    key_case("close ev", 0, "\x9b" "11;0;0;0;0;0;0;0|", "", KM_CLOSE);
    key_case("ctrl-fs", 0, "\x1c", "", KM_CLOSE);
    key_case("paste rav", 0, "\x9b" "0 v", "", KM_PASTE);
    key_case("refresh swallow", 0, "\x9b" "13;0;0;0;0;0;0;0|", "", 0);
    key_case("long aIER", 0,
        "\x9b" "12;0;0;0;0;0;12345678901234567890;12345678901234567890|",
        "", KM_REQUERY);
    key_case("cpr", 0, "\x9b" "5;10R", "\x1b[5;10R", 0);
    {
        struct vt v;
        struct keymap k;
        unsigned char o[64];
        unsigned long n;
        int f;
        const char *in;
        vt_init(&v, emit, NULL);
        v.mouse = 1000;
        km_init(&k, &v);
        in = "\x9b" "2;0;104;0;10;5;0;0|";
        n = km_feed(&k, (const unsigned char *)in, strlen(in), o, &f);
        if (n != 6 || o[0] != 0x1B || o[1] != '[' || o[2] != 'M'
                || o[3] != 32 || o[4] != 42 || o[5] != 37 || f != 0) {
            fails++;
            printf("FAIL mouse x10: got ");
            show(o, n);
            printf("\n");
        }
        v.mouse_sgr = 1;
        n = km_feed(&k, (const unsigned char *)in, strlen(in), o, &f);
        if (n != 10 || memcmp(o, "\x1b[<0;10;5M", 10) != 0) {
            fails++;
            printf("FAIL mouse sgr: got ");
            show(o, n);
            printf("\n");
        }
    }
    printf("%s (%d failures)\n", fails ? "FAILED" : "vt ok", fails);
    return fails != 0;
}
