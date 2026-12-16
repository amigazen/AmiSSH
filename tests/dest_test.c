/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * dest_test.c - host unit tests for Source/plat/dest.h
 */
#include <stdio.h>
#include <string.h>
#include "../Source/plat/dest.h"

static int fails;

static void
check(const char *in, const char *want_host, int want_ret,
      unsigned long want_port)
{
    char buf[64];
    unsigned long port;
    int r;

    strcpy(buf, in);
    port = 22;
    r = dest_split_port(buf, &port);
    if (r != want_ret || strcmp(buf, want_host) != 0
            || (want_ret && port != want_port)
            || (!want_ret && port != 22)) {
        fails++;
        printf("FAIL %s: host '%s' ret %d port %lu\n", in, buf, r, port);
    }
}

int
main(void)
{
    check("host", "host", 0, 0);
    check("host:2222", "host", 1, 2222);
    check("10.0.0.1:22", "10.0.0.1", 1, 22);
    check("host:", "host:", 0, 0);
    check("host:abc", "host:abc", 0, 0);
    check("host:0", "host:0", 0, 0);
    check("host:70000", "host:70000", 0, 0);
    check("fe80::1", "fe80::1", 0, 0);
    check("[::1]", "::1", 0, 0);
    check("[::1]:2200", "::1", 1, 2200);
    check("[::1", "[::1", 0, 0);
    check("[::1]x", "[::1]x", 0, 0);
    printf("%s (%d failures)\n", fails ? "FAILED" : "dest ok", fails);
    return fails != 0;
}
