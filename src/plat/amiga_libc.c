/*
 * amiga_libc.c - the C library functions AmiSSH uses that AmiTLS's shim
 * (atls_mbedtls_libc.c) does not provide.
 */
#include <stddef.h>
#include <string.h>

/* ------------------------------------------------------------------ */

char *
strcpy(char *d, const char *s)
{
    char *r = d;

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
    const unsigned char *p = (const unsigned char *)s;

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
    const char *r = NULL;

    do {
        if (*s == (char)c)
            r = s;
    } while (*s++);
    return (char *)r;
}
