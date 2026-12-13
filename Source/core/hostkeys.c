/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * hostkeys.c - known_hosts checking, OpenSSH file format.
 *
 * Reads plain and hashed (|1|salt|hash, HMAC-SHA1) host entries so a file
 * copied from Unix works; new entries are written unhashed.  A known host
 * whose key of the same type has changed is refused, with no override.
 */

#include "sys.h"
#include "ssh.h"
#include "plat/plat.h"

#define HK_UNKNOWN 0
#define HK_MATCH   1
#define HK_CHANGED 2
#define HK_REVOKED 3

static int
lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static int
name_eq(const char *a, unsigned long alen, const char *b)
{
    unsigned long i;

    for (i = 0; i < alen; i++) {
        if (b[i] == 0 || lower((unsigned char)a[i]) != lower((unsigned char)b[i]))
            return 0;
    }
    return b[alen] == 0;
}

/* |1|base64(salt)|base64(HMAC-SHA1(salt, host)) */
static int
hashed_match(const char *f, unsigned long n, const char *host)
{
    unsigned char salt[64], want[64], got[SC_MAXHASH];
    const char *bar;
    long sl, wl;

    f += 3;
    n -= 3;
    bar = (const char *)memchr(f, '|', n);
    if (bar == NULL)
        return 0;
    sl = sc_b64_decode(salt, sizeof(salt), (const unsigned char *)f,
        (unsigned long)(bar - f));
    wl = sc_b64_decode(want, sizeof(want), (const unsigned char *)bar + 1,
        n - (unsigned long)(bar - f) - 1);
    if (sl <= 0 || wl != 20)
        return 0;
    if (sc_hmac(SC_SHA1, salt, (unsigned long)sl,
            (const unsigned char *)host, strlen(host), got) != 0)
        return 0;
    return memcmp(got, want, 20) == 0;
}

static int
hosts_match(const char *f, unsigned long n, const char *host)
{
    unsigned long i, start;

    if (n > 3 && memcmp(f, "|1|", 3) == 0)
        return hashed_match(f, n, host);
    start = 0;
    for (i = 0; i <= n; i++) {
        if (i == n || f[i] == ',') {
            if (name_eq(f + start, i - start, host))
                return 1;
            start = i + 1;
        }
    }
    return 0;
}

static const char *
skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t')
        p++;
    return p;
}

static const char *
field_end(const char *p)
{
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
        p++;
    return p;
}

static int
lookup(const char *file, const char *host, const unsigned char *type,
       unsigned long tlen, const unsigned char *blob, unsigned long len)
{
    unsigned char *data, *kb;
    const char *p, *f1, *e1, *f2, *e2, *f3, *e3;
    unsigned long dlen;
    long kl;
    int result, revoked;

    data = plat_readfile(file, &dlen);
    if (data == NULL)
        return HK_UNKNOWN;
    kb = (unsigned char *)malloc(dlen + 1);
    if (kb == NULL) {
        free(data);
        return HK_UNKNOWN;
    }
    result = HK_UNKNOWN;
    p = (const char *)data;
    while (*p && result != HK_REVOKED) {
        p = skip_ws(p);
        revoked = 0;
        if (*p == '@') {
            e1 = field_end(p);
            revoked = (e1 - p == 8 && memcmp(p, "@revoked", 8) == 0);
            if (!revoked) {
                /* @cert-authority and others: not supported, skip */
                while (*p && *p != '\n')
                    p++;
                if (*p)
                    p++;
                continue;
            }
            p = skip_ws(e1);
        }
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == 0) {
            while (*p && *p != '\n')
                p++;
            if (*p)
                p++;
            continue;
        }
        f1 = p;
        e1 = field_end(f1);
        f2 = skip_ws(e1);
        e2 = field_end(f2);
        f3 = skip_ws(e2);
        e3 = field_end(f3);
        if (hosts_match(f1, (unsigned long)(e1 - f1), host)
                && (unsigned long)(e2 - f2) == tlen
                && memcmp(f2, type, tlen) == 0) {
            kl = sc_b64_decode(kb, dlen, (const unsigned char *)f3,
                (unsigned long)(e3 - f3));
            if (kl == (long)len && memcmp(kb, blob, len) == 0) {
                if (revoked)
                    result = HK_REVOKED;
                else
                    result = HK_MATCH;
            } else if (!revoked && result == HK_UNKNOWN) {
                result = HK_CHANGED;
            }
        }
        p = e3;
        while (*p && *p != '\n')
            p++;
        if (*p)
            p++;
    }
    free(kb);
    free(data);
    return result;
}

int
hostkey_fingerprint(const unsigned char *blob, unsigned long len, char *out,
                    unsigned long olen)
{
    unsigned char d[32], b64[64];
    long n;

    if (sc_hash(SC_SHA256, blob, len, d) != 0)
        return -1;
    n = sc_b64_encode(b64, sizeof(b64), d, 32);
    if (n < 0)
        return -1;
    while (n > 0 && b64[n - 1] == '=')
        n--;
    b64[n] = 0;
    snprintf(out, olen, "SHA256:%s", (char *)b64);
    return 0;
}

int
hostkey_check(struct ssh *s, const unsigned char *blob, unsigned long len)
{
    char host[300], fp[80], answer[16], *line;
    const unsigned char *type;
    unsigned long tlen, ll;
    struct rbuf r;
    const char *file;
    long n;
    int res;

    rb_init(&r, blob, len);
    tlen = rb_string(&r, &type);
    if (r.err || tlen == 0 || tlen > 40)
        return SSH_ERR_PROTO;
    if (s->port == 22)
        snprintf(host, sizeof(host), "%s", s->host);
    else
        snprintf(host, sizeof(host), "[%s]:%lu", s->host, s->port);
    hostkey_fingerprint(blob, len, fp, sizeof(fp));
    file = ssh_hook_known_hosts(s);
    res = lookup(file, host, type, tlen, blob, len);
    if (res == HK_MATCH) {
        ssh_logf(s, "ssh: host key %s found in %s", fp, file);
        return SSH_OK;
    }
    if (res == HK_REVOKED) {
        ssh_errorf("ssh: the host key for %s is marked as revoked", host);
        return SSH_ERR_HOSTKEY;
    }
    if (res == HK_CHANGED) {
        ssh_errorf(
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
            "Someone could be eavesdropping on you right now, or the\n"
            "host key has just been changed.  The %.*s key sent by\n"
            "%s has fingerprint\n%s\n"
            "Remove the old entry from %s if you trust the new key.\n"
            "Host key verification failed.",
            (int)tlen, type, host, fp, file);
        return SSH_ERR_HOSTKEY;
    }

    ssh_errorf("The authenticity of host '%s' can't be established.\n"
        "%.*s key fingerprint is %s.", host, (int)tlen, type, fp);
    for (;;) {
        n = ssh_hook_prompt(s,
            "Are you sure you want to continue connecting (yes/no)? ",
            answer, sizeof(answer), 1);
        if (n < 0 || strcmp(answer, "no") == 0) {
            ssh_errorf("Host key verification failed.");
            return SSH_ERR_HOSTKEY;
        }
        if (strcmp(answer, "yes") == 0)
            break;
    }
    return hostkey_append(s, blob, len);
}

int
hostkey_append(struct ssh *s, const unsigned char *blob, unsigned long len)
{
    char host[300], *line;
    const unsigned char *type;
    unsigned long tlen, ll;
    struct rbuf r;
    const char *file;
    long n;

    rb_init(&r, blob, len);
    tlen = rb_string(&r, &type);
    if (r.err || tlen == 0)
        return SSH_ERR_PROTO;
    if (s->port == 22)
        snprintf(host, sizeof(host), "%s", s->host);
    else
        snprintf(host, sizeof(host), "[%s]:%lu", s->host, s->port);
    file = ssh_hook_known_hosts(s);
    ll = strlen(host) + tlen + len * 2 + 16;
    line = (char *)malloc(ll);
    if (line == NULL)
        return SSH_ERR_MEM;
    n = (long)snprintf(line, ll, "%s %.*s ", host, (int)tlen, type);
    n += sc_b64_encode((unsigned char *)line + n, ll - (unsigned long)n - 2,
        blob, len);
    line[n++] = '\n';
    line[n] = 0;
    if (plat_appendfile(file, line, (unsigned long)n) != 0)
        ssh_errorf("ssh: could not write %s", file);
    else
        ssh_errorf("Warning: permanently added '%s' to the list of known hosts.",
            host);
    free(line);
    return SSH_OK;
}
