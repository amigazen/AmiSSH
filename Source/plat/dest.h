/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * dest.h - split an optional :port off a host name (SSH front ends).
 *
 * Header-only (static) so both the standalone and the amissh.library
 * front ends share one implementation without another object file.
 *
 *   host:2222       -> host, 2222
 *   [::1]:2222      -> ::1, 2222
 *   [::1]           -> ::1 (no port)
 *   fe80::1         -> unchanged (more than one colon, not bracketed)
 *   host:abc        -> unchanged
 *
 * The caller applies an explicit P=/PORT=/-P argument itself, and that
 * wins over a :port suffix.  Returns 1 when a port was found and stored.
 */
#ifndef SSH_DEST_H
#define SSH_DEST_H

#ifndef NULL
#define NULL ((void *)0)
#endif

/* Not strchr(): the wired SSH-amissh link has no strchr (amiga_libc.o
 * provides only strrchr), and adding one there would collide with the
 * ones in atls_mbedtls_libc.c and amiga_xfer_libc.c in other targets. */
static char *
dest_chr(char *s, int c)
{
    for (; *s != 0; s++) {
        if (*s == (char)c)
            return s;
    }
    return NULL;
}

static int
dest_split_port(char *host, unsigned long *port)
{
    char *colon, *close, *p;
    unsigned long v;
    int digits;

    colon = NULL;
    close = NULL;
    if (host[0] == '[') {
        close = dest_chr(host, ']');
        if (close == NULL)
            return 0;
        if (close[1] == ':')
            colon = close + 1;
        else if (close[1] != 0)
            return 0;
    } else {
        colon = dest_chr(host, ':');
        if (colon != NULL && dest_chr(colon + 1, ':') != NULL)
            return 0;                         /* bare IPv6 address */
    }

    v = 0;
    digits = 0;
    if (colon != NULL) {
        p = colon + 1;
        while (*p >= '0' && *p <= '9' && digits < 6) {
            v = v * 10 + (unsigned long)(*p - '0');
            digits++;
            p++;
        }
        if (digits == 0 || *p != 0 || v == 0 || v > 65535UL)
            return 0;
    }

    if (close != NULL) {
        /* [addr]: drop the brackets (manual copy: no memmove in the
         * wired link, see dest_chr above) */
        p = host + 1;
        while (p < close)
            *host++ = *p++;
        *host = 0;
    } else if (colon != NULL) {
        *colon = 0;
    }
    if (colon == NULL)
        return 0;
    *port = v;
    return 1;
}

#endif
