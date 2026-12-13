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
static int fails;

static void emit(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    memcpy(got + glen, p, n);
    glen += n;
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
    out_case("osc title", "\x1b]0;user@host: ~\x07$ ", "$ ");
    out_case("osc st", "\x1b]2;t\x1b\\x", "x");
    out_case("bracketed paste", "\x1b[?2004h$", "$");
    out_case("cursor hide", "\x1b[?25l", "\x9b" "0 p");
    out_case("altscreen", "\x1b[?1049h", "\x9bH\x9bJ");
    out_case("cha", "\x1b[5G", "\r\x9b" "4C");
    out_case("ech", "\x1b[3X", "\x9b" "3P\x9b" "3@");
    out_case("decstbm dropped", "\x1b[1;20r", "");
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
    key_case("cpr", 0, "\x9b" "5;10R", "\x1b[5;10R", 0);
    printf("%s (%d failures)\n", fails ? "FAILED" : "vt ok", fails);
    return fails != 0;
}
