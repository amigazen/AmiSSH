/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amiga_libc.c - the C library functions AmiSSH uses that AmiTLS's shim
 * (atls_mbedtls_libc.c) does not provide.
 *
 * Do not #include <string.h>: some AC builds treat those names specially
 * and emit XDEF without a label body, which A68k then rejects.
 *
 * malloc/strcmp/memmove for SFTP/SCP live in amiga_xfer_libc.c so they
 * do not clash with AmiTLS when linking amissh.library.
 */

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;

/* strlen lives in AC's runtime (ac_string.o); declare only. */
size_t strlen(const char *s);

/* ------------------------------------------------------------------ */

char *
strcpy(char *d, const char *s)
{
    char *r;

    r = d;
    while ((*d++ = *s++) != 0)
        ;
    return r;
}

char *
strcat(char *d, const char *s)
{
    strcpy(d + strlen(d), s);
    return d;
}

char *
strncpy(char *d, const char *s, size_t n)
{
    size_t i;

    for (i = 0; i < n && s[i]; i++)
        d[i] = s[i];
    for (; i < n; i++)
        d[i] = 0;
    return d;
}

void *
memchr(const void *s, int c, size_t n)
{
    const unsigned char *p;

    p = (const unsigned char *)s;
    while (n-- > 0) {
        if (*p == (unsigned char)c)
            return (void *)p;
        p++;
    }
    return NULL;
}

char *
strrchr(const char *s, int c)
{
    const char *r;

    r = NULL;
    do {
        if (*s == (char)c)
            r = s;
    } while (*s++);
    return (char *)r;
}
