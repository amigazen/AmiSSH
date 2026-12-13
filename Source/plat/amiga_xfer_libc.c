/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amiga_xfer_libc.c - allocator and string bits for SFTP/SCP CLIs only.
 * Not linked into amissh.library (AmiTLS already provides these).
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <proto/exec.h>

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;

extern struct ExecBase *SysBase;

void *
malloc(size_t n)
{
    ULONG *p;

    if (n == 0)
        n = 1;
    p = (ULONG *)AllocVec(n + sizeof(ULONG), MEMF_ANY);
    if (p == NULL)
        return NULL;
    *p = (ULONG)n;
    return (void *)(p + 1);
}

void
free(void *q)
{
    ULONG *p;

    if (q == NULL)
        return;
    p = ((ULONG *)q) - 1;
    FreeVec(p);
}

void *
calloc(size_t n, size_t m)
{
    size_t t, i;
    unsigned char *p;

    t = n * m;
    p = (unsigned char *)malloc(t);
    if (p == NULL)
        return NULL;
    for (i = 0; i < t; i++)
        p[i] = 0;
    return p;
}

int
strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

char *
strchr(const char *s, int c)
{
    do {
        if (*s == (char)c)
            return (char *)s;
    } while (*s++);
    return NULL;
}

void *
memmove(void *d, const void *s, size_t n)
{
    unsigned char *dp;
    const unsigned char *sp;

    dp = (unsigned char *)d;
    sp = (const unsigned char *)s;
    if (dp == sp || n == 0)
        return d;
    if (dp < sp) {
        while (n--)
            *dp++ = *sp++;
    } else {
        dp += n;
        sp += n;
        while (n--)
            *--dp = *--sp;
    }
    return d;
}
