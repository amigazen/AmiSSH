/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * atls_mbedtls_libc.c - the C library functions Mbed TLS calls by name,
 * for amissh.library / Sesshin (no C runtime is linked into the library):
 *
 *   mem/str functions      memset memcpy memmove memcmp strlen strcmp
 *                          strncmp strchr strstr
 *   snprintf/vsnprintf     formatting helpers
 *   gmtime_r               MBEDTLS_PLATFORM_GMTIME_R_ALT
 *
 * Plain C with no AmigaOS calls.  It does not include <string.h>: AC's
 * header may map these names to its __builtin_ helpers.
 *
 * Adapted from AmiTLS mbedtls_port for the Sesshin tree.
 */

#include <stdarg.h>
#include <stddef.h>
#include <time.h>

#include <mbedtls/platform_util.h>

typedef unsigned char atls_u8;
typedef unsigned long atls_u32;

/* ------------------------------------------------------------------ */
/* Strings                                                             */
/* ------------------------------------------------------------------ */

#undef memset
#undef memcpy
#undef memmove
#undef memcmp
#undef strlen
#undef strcmp
#undef strncmp
#undef strchr
#undef strstr

/*
 * Longword fill: mbedtls_platform_zeroize() comes here through a volatile
 * pointer for every free (16K+ record buffers per connection, each cert
 * of the trust store), and the byte loop made DisposeTlsConnection and
 * the expunge crawl on a 68000.
 */
void *
memset(void *d, int c, size_t n)
{
    atls_u8 *p;
    atls_u32 v;
    atls_u32 *w;

    p = (atls_u8 *)d;
    while (n != 0 && ((atls_u32)p & 3) != 0) {
        *p++ = (atls_u8)c;
        n--;
    }
    if (n >= 4) {
        v = (atls_u32)(atls_u8)c;
        v |= v << 8;
        v |= v << 16;
        w = (atls_u32 *)p;
        while (n >= 32) {
            w[0] = v;
            w[1] = v;
            w[2] = v;
            w[3] = v;
            w[4] = v;
            w[5] = v;
            w[6] = v;
            w[7] = v;
            w += 8;
            n -= 32;
        }
        while (n >= 4) {
            *w++ = v;
            n -= 4;
        }
        p = (atls_u8 *)w;
    }
    while (n != 0) {
        *p++ = (atls_u8)c;
        n--;
    }
    return d;
}

void *
memcpy(void *d, const void *s, size_t n)
{
    atls_u8 *dp;
    const atls_u8 *sp;

    dp = (atls_u8 *)d;
    sp = (const atls_u8 *)s;
    if ((((atls_u32)dp | (atls_u32)sp) & 3) == 0) {
        while (n >= 16) {
            ((atls_u32 *)dp)[0] = ((const atls_u32 *)sp)[0];
            ((atls_u32 *)dp)[1] = ((const atls_u32 *)sp)[1];
            ((atls_u32 *)dp)[2] = ((const atls_u32 *)sp)[2];
            ((atls_u32 *)dp)[3] = ((const atls_u32 *)sp)[3];
            dp += 16;
            sp += 16;
            n -= 16;
        }
        while (n >= 4) {
            *(atls_u32 *)dp = *(const atls_u32 *)sp;
            dp += 4;
            sp += 4;
            n -= 4;
        }
    }
    while (n-- != 0) {
        *dp++ = *sp++;
    }
    return d;
}

void *
memmove(void *d, const void *s, size_t n)
{
    atls_u8 *dp;
    const atls_u8 *sp;

    dp = (atls_u8 *)d;
    sp = (const atls_u8 *)s;
    if (dp == sp || n == 0) {
        return d;
    }
    if (dp < sp || dp >= sp + n) {
        while (n-- != 0) {
            *dp++ = *sp++;
        }
    } else {
        dp += n;
        sp += n;
        while (n-- != 0) {
            *--dp = *--sp;
        }
    }
    return d;
}

int
memcmp(const void *a, const void *b, size_t n)
{
    const atls_u8 *p;
    const atls_u8 *q;

    p = (const atls_u8 *)a;
    q = (const atls_u8 *)b;
    while (n-- != 0) {
        if (*p != *q) {
            return (int)*p - (int)*q;
        }
        p++;
        q++;
    }
    return 0;
}

size_t
strlen(const char *s)
{
    const char *p;

    p = s;
    while (*p != '\0') {
        p++;
    }
    return (size_t)(p - s);
}

int
strcmp(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return (int)(atls_u8)*a - (int)(atls_u8)*b;
}

int
strncmp(const char *a, const char *b, size_t n)
{
    while (n != 0 && *a != '\0' && *a == *b) {
        a++;
        b++;
        n--;
    }
    if (n == 0) {
        return 0;
    }
    return (int)(atls_u8)*a - (int)(atls_u8)*b;
}

char *
strchr(const char *s, int c)
{
    for (;;) {
        if (*s == (char)c) {
            return (char *)s;
        }
        if (*s == '\0') {
            return NULL;
        }
        s++;
    }
}

char *
strstr(const char *h, const char *n)
{
    const char *a;
    const char *b;

    if (*n == '\0') {
        return (char *)h;
    }
    for (; *h != '\0'; h++) {
        a = h;
        b = n;
        while (*a != '\0' && *a == *b) {
            a++;
            b++;
        }
        if (*b == '\0') {
            return (char *)h;
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* snprintf                                                            */
/* ------------------------------------------------------------------ */

struct AtlsOut
{
    char   *buf;
    size_t  cap;
    size_t  len;
};

static void
atls_out_ch(struct AtlsOut *o, char c)
{
    if (o->len + 1 < o->cap) {
        o->buf[o->len] = c;
    }
    o->len++;
}

static void
atls_out_pad(struct AtlsOut *o, char c, int n)
{
    while (n-- > 0) {
        atls_out_ch(o, c);
    }
}

/*
 * %[-0+ #][width|*][.prec|.*][hh|h|l|ll|z|t|j](d i u x X o c s p %)
 * - the subset Mbed TLS's X.509 and error formatting uses.
 */
int
vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap)
{
    struct AtlsOut o;
    char digits[24];
    const char *s;
    unsigned long long uv;
    long long sv;
    int left;
    int zero;
    int plus;
    int space;
    int alt;
    int width;
    int prec;
    int lng;
    int nd;
    int neg;
    int base;
    int upper;
    int slen;
    int pad;
    char sign;
    char c;

    o.buf = buf;
    o.cap = cap;
    o.len = 0;
    while ((c = *fmt++) != '\0') {
        if (c != '%') {
            atls_out_ch(&o, c);
            continue;
        }
        left = zero = plus = space = alt = 0;
        for (;;) {
            c = *fmt;
            if (c == '-') {
                left = 1;
            } else if (c == '0') {
                zero = 1;
            } else if (c == '+') {
                plus = 1;
            } else if (c == ' ') {
                space = 1;
            } else if (c == '#') {
                alt = 1;
            } else {
                break;
            }
            fmt++;
        }
        width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            if (width < 0) {
                left = 1;
                width = -width;
            }
            fmt++;
        } else {
            while (*fmt >= '0' && *fmt <= '9') {
                width = width * 10 + (*fmt++ - '0');
            }
        }
        prec = -1;
        if (*fmt == '.') {
            fmt++;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                fmt++;
            } else {
                while (*fmt >= '0' && *fmt <= '9') {
                    prec = prec * 10 + (*fmt++ - '0');
                }
            }
        }
        lng = 0;    /* 0 int, 1 long, 2 long long */
        for (;;) {
            c = *fmt;
            if (c == 'h') {
                fmt++;
            } else if (c == 'l') {
                lng++;
                fmt++;
            } else if (c == 'z' || c == 't' || c == 'j') {
                lng = (c == 'j') ? 2 : 1;
                fmt++;
            } else {
                break;
            }
        }
        c = *fmt++;
        if (c == '\0') {
            break;
        }
        switch (c) {
        case '%':
            atls_out_ch(&o, '%');
            continue;
        case 'c':
            pad = width - 1;
            if (!left) {
                atls_out_pad(&o, ' ', pad);
            }
            atls_out_ch(&o, (char)va_arg(ap, int));
            if (left) {
                atls_out_pad(&o, ' ', pad);
            }
            continue;
        case 's':
            s = va_arg(ap, const char *);
            if (s == NULL) {
                s = "(null)";
            }
            slen = 0;
            while (s[slen] != '\0' && (prec < 0 || slen < prec)) {
                slen++;
            }
            pad = width - slen;
            if (!left) {
                atls_out_pad(&o, ' ', pad);
            }
            while (slen-- > 0) {
                atls_out_ch(&o, *s++);
            }
            if (left) {
                atls_out_pad(&o, ' ', pad);
            }
            continue;
        case 'd':
        case 'i':
            if (lng == 2) {
                sv = va_arg(ap, long long);
            } else if (lng == 1) {
                sv = va_arg(ap, long);
            } else {
                sv = va_arg(ap, int);
            }
            neg = (sv < 0);
            uv = neg ? (unsigned long long)(-(sv + 1)) + 1ULL
                     : (unsigned long long)sv;
            base = 10;
            upper = 0;
            break;
        case 'p':
            uv = (unsigned long long)(atls_u32)va_arg(ap, void *);
            neg = 0;
            base = 16;
            upper = 0;
            alt = 1;
            break;
        case 'u':
        case 'x':
        case 'X':
        case 'o':
            if (lng == 2) {
                uv = va_arg(ap, unsigned long long);
            } else if (lng == 1) {
                uv = va_arg(ap, unsigned long);
            } else {
                uv = va_arg(ap, unsigned int);
            }
            neg = 0;
            base = (c == 'o') ? 8 : (c == 'u') ? 10 : 16;
            upper = (c == 'X');
            break;
        default:
            /* unknown conversion: print it as is */
            atls_out_ch(&o, '%');
            atls_out_ch(&o, c);
            continue;
        }
        nd = 0;
        if (uv <= 0xFFFFFFFFULL) {
            /* 32-bit division is much cheaper on the 68000 */
            atls_u32 v32 = (atls_u32)uv;
            do {
                digits[nd++] = "0123456789abcdef0123456789ABCDEF"
                    [(v32 % (atls_u32)base) + (upper ? 16 : 0)];
                v32 /= (atls_u32)base;
            } while (v32 != 0);
        } else {
            do {
                digits[nd++] = "0123456789abcdef0123456789ABCDEF"
                    [(int)(uv % (unsigned long long)base) + (upper ? 16 : 0)];
                uv /= (unsigned long long)base;
            } while (uv != 0);
        }
        if (prec == 0 && nd == 1 && digits[0] == '0') {
            nd = 0;
        }
        sign = 0;
        if (neg) {
            sign = '-';
        } else if (c == 'd' || c == 'i') {
            if (plus) {
                sign = '+';
            } else if (space) {
                sign = ' ';
            }
        }
        slen = (prec > nd) ? prec : nd;
        if (sign) {
            slen++;
        }
        if (alt && base == 16) {
            slen += 2;
        }
        pad = width - slen;
        if (!left && !(zero && prec < 0)) {
            atls_out_pad(&o, ' ', pad);
        }
        if (sign) {
            atls_out_ch(&o, sign);
        }
        if (alt && base == 16) {
            atls_out_ch(&o, '0');
            atls_out_ch(&o, upper ? 'X' : 'x');
        }
        if (!left && zero && prec < 0) {
            atls_out_pad(&o, '0', pad);
        }
        atls_out_pad(&o, '0', prec - nd);
        while (nd > 0) {
            atls_out_ch(&o, digits[--nd]);
        }
        if (left) {
            atls_out_pad(&o, ' ', pad);
        }
    }
    if (o.cap != 0) {
        o.buf[(o.len < o.cap) ? o.len : o.cap - 1] = '\0';
    }
    return (int)o.len;
}

int
snprintf(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    int r;

    va_start(ap, fmt);
    r = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}

/* Days since 1970-01-01 to civil date (H. Hinnant's algorithm). */
struct tm *
mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf)
{
    long t;
    long days;
    long secs;
    long era;
    long doe;
    long yoe;
    long doy;
    long mp;
    long y;
    long m;
    long d;

    if (tt == NULL || tm_buf == NULL) {
        return NULL;
    }
    t = (long)*tt;
    days = t / 86400L;
    secs = t % 86400L;
    if (secs < 0) {
        secs += 86400L;
        days--;
    }
    tm_buf->tm_hour = (int)(secs / 3600L);
    tm_buf->tm_min = (int)((secs % 3600L) / 60L);
    tm_buf->tm_sec = (int)(secs % 60L);
    tm_buf->tm_wday = (int)((days % 7L + 11L) % 7L);   /* 1970-01-01: Thu */

    days += 719468L;
    era = (days >= 0 ? days : days - 146096L) / 146097L;
    doe = days - era * 146097L;
    yoe = (doe - doe / 1460L + doe / 36524L - doe / 146096L) / 365L;
    y = yoe + era * 400L;
    doy = doe - (365L * yoe + yoe / 4L - yoe / 100L);
    mp = (5L * doy + 2L) / 153L;
    d = doy - (153L * mp + 2L) / 5L + 1L;
    m = mp < 10L ? mp + 3L : mp - 9L;
    if (m <= 2L) {
        y++;
    }
    tm_buf->tm_year = (int)(y - 1900L);
    tm_buf->tm_mon = (int)(m - 1L);
    tm_buf->tm_mday = (int)d;
    tm_buf->tm_yday = 0;
    tm_buf->tm_isdst = 0;
    return tm_buf;
}
