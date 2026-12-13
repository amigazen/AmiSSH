/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * transport.c - SSH transport layer (RFC 4253) for the client side.
 *
 * Packets: plaintext until the first NEWKEYS, then AES-GCM
 * (aes128/256-gcm@openssh.com).  Key exchange: curve25519-sha256 and
 * ecdh-sha2-nistp256 (RFC 8731, RFC 5656), with OpenSSH strict KEX
 * (Terrapin countermeasure).
 *
 * I/O is pull-based: ssh_send_packet enqueues ciphertext; ssh_flush /
 * ssh_process drain it.  ssh_connect_step advances version exchange and
 * KEX and may return SSH_ERR_WOULDBLOCK.  ssh_handshake is a blocking
 * wrapper for the static client and tests.
 */

#include "sys.h"
#include "ssh.h"
#include "plat/plat.h"

#define KEX_ALGS_FIRST "curve25519-sha256,curve25519-sha256@libssh.org," \
    "ecdh-sha2-nistp256,ext-info-c,kex-strict-c-v00@openssh.com"
#define KEX_ALGS "curve25519-sha256,curve25519-sha256@libssh.org," \
    "ecdh-sha2-nistp256"
#define HK_ALGS "ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"
#define CIPHERS "aes128-gcm@openssh.com,aes256-gcm@openssh.com"
#define MACS "hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"

static int kex_step(struct ssh *s);
static int kex_start(struct ssh *s, int rekey);

/* ------------------------------------------------------------------ */
/* Default hooks → plat_*                                              */
/* ------------------------------------------------------------------ */

static void
def_log(void *ctx, const char *msg)
{
    (void)ctx;
    plat_log(msg);
}

static void
def_output(void *ctx, int ext, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    plat_output(ext, p, n);
}

static long
def_prompt(void *ctx, const char *prompt, char *buf, unsigned long len,
           int echo)
{
    (void)ctx;
    return plat_prompt(prompt, buf, len, echo);
}

static const char *
def_known_hosts(void *ctx)
{
    (void)ctx;
    return plat_known_hosts();
}

void
ssh_set_hooks(struct ssh *s, const struct ssh_hooks *h)
{
    if (h == NULL) {
        s->hooks.log = def_log;
        s->hooks.output = def_output;
        s->hooks.prompt = def_prompt;
        s->hooks.known_hosts = def_known_hosts;
        s->hooks.ctx = NULL;
        return;
    }
    s->hooks = *h;
    if (s->hooks.log == NULL)
        s->hooks.log = def_log;
    if (s->hooks.output == NULL)
        s->hooks.output = def_output;
    if (s->hooks.prompt == NULL)
        s->hooks.prompt = def_prompt;
    if (s->hooks.known_hosts == NULL)
        s->hooks.known_hosts = def_known_hosts;
}

void
ssh_hook_log(struct ssh *s, const char *msg)
{
    if (s != NULL && s->hooks.log != NULL)
        s->hooks.log(s->hooks.ctx, msg);
    else
        plat_log(msg);
}

void
ssh_hook_output(struct ssh *s, int ext, const unsigned char *p,
                unsigned long n)
{
    if (s != NULL && s->hooks.output != NULL)
        s->hooks.output(s->hooks.ctx, ext, p, n);
    else
        plat_output(ext, p, n);
}

long
ssh_hook_prompt(struct ssh *s, const char *prompt, char *buf,
                unsigned long len, int echo)
{
    if (s != NULL && s->hooks.prompt != NULL)
        return s->hooks.prompt(s->hooks.ctx, prompt, buf, len, echo);
    return plat_prompt(prompt, buf, len, echo);
}

const char *
ssh_hook_known_hosts(struct ssh *s)
{
    if (s != NULL && s->hooks.known_hosts != NULL)
        return s->hooks.known_hosts(s->hooks.ctx);
    return plat_known_hosts();
}

/* ------------------------------------------------------------------ */
/* Lifetime and logging                                                */
/* ------------------------------------------------------------------ */

struct ssh *
ssh_new(void *conn, const char *host, unsigned long port)
{
    struct ssh *s;
    int i;

    s = (struct ssh *)calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->ibuf = (unsigned char *)malloc(SSH_IBUF_SIZE);
    s->obuf = (unsigned char *)malloc(SSH_OBUF_SIZE);
    s->outq = (unsigned char *)malloc(SSH_OUTQ_SIZE);
    s->tbuf = (unsigned char *)malloc(SSH_PAYLOAD_MAX + 64);
    if (s->ibuf == NULL || s->obuf == NULL || s->outq == NULL
            || s->tbuf == NULL) {
        ssh_free(s);
        return NULL;
    }
    s->conn = conn;
    s->sock_fd = (long)conn;
    s->host = host;
    s->port = port;
    s->kex_hash = SC_SHA256;
    strcpy(s->hk_pref, HK_ALGS);
    s->hostkey_cb = hostkey_check;
    ssh_set_hooks(s, NULL);
    s->conn_state = SSH_CS_NEW;
    s->kex_state = SSH_KEX_IDLE;
    s->auth_state = SSH_AS_IDLE;
    s->next_chan_id = 0;
    for (i = 0; i < SSH_MAX_CHANNELS; i++)
        s->chans[i].exit_status = -1;
    return s;
}

void
ssh_free(struct ssh *s)
{
    int i;

    if (s == NULL)
        return;
    sc_cipher_free(s->cin);
    sc_cipher_free(s->cout);
    if (s->kex_kx != NULL)
        sc_kex_free(s->kex_kx);
    free(s->kex_ks);
    free(s->ibuf);
    free(s->obuf);
    free(s->outq);
    free(s->tbuf);
    free(s->kex_c);
    free(s->kex_s);
    free(s->hostkey);
    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        free(s->chans[i].rx);
        free(s->chans[i].ex);
    }
    sc_wipe(s, sizeof(*s));
    free(s);
}

void
ssh_logf(struct ssh *s, const char *fmt, ...)
{
    char line[300];
    va_list ap;

    if (s != NULL && !s->verbose)
        return;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    strcat(line, "\n");
    ssh_hook_log(s, line);
}

void
ssh_errorf(const char *fmt, ...)
{
    char line[300];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    strcat(line, "\n");
    plat_log(line);
}

/* ------------------------------------------------------------------ */
/* Output queue                                                        */
/* ------------------------------------------------------------------ */

int
ssh_want_write(struct ssh *s)
{
    return s->outq_sent < s->outq_len;
}

static void
outq_compact(struct ssh *s)
{
    if (s->outq_sent == 0)
        return;
    if (s->outq_sent >= s->outq_len) {
        s->outq_sent = 0;
        s->outq_len = 0;
        return;
    }
    memmove(s->outq, s->outq + s->outq_sent, s->outq_len - s->outq_sent);
    s->outq_len -= s->outq_sent;
    s->outq_sent = 0;
}

int
ssh_flush(struct ssh *s)
{
    long n;

    while (s->outq_sent < s->outq_len) {
        n = plat_send_nb(s->conn, s->outq + s->outq_sent,
            s->outq_len - s->outq_sent);
        if (n == PLAT_EAGAIN)
            return SSH_ERR_WOULDBLOCK;
        if (n <= 0)
            return SSH_ERR_NET;
        s->outq_sent += (unsigned long)n;
    }
    s->outq_sent = 0;
    s->outq_len = 0;
    return SSH_OK;
}

int
ssh_flush_block(struct ssh *s)
{
    while (s->outq_sent < s->outq_len) {
        if (plat_send(s->conn, s->outq + s->outq_sent,
                s->outq_len - s->outq_sent) != 0)
            return SSH_ERR_NET;
        s->outq_sent = s->outq_len;
    }
    s->outq_sent = 0;
    s->outq_len = 0;
    return SSH_OK;
}

static int
outq_append(struct ssh *s, const unsigned char *p, unsigned long n)
{
    int r;

    if (n > SSH_OUTQ_SIZE)
        return SSH_ERR;
    if (s->outq_len - s->outq_sent + n > SSH_OUTQ_SIZE) {
        r = ssh_flush(s);
        if (r == SSH_ERR_WOULDBLOCK) {
            r = ssh_flush_block(s);
        }
        if (r != SSH_OK)
            return r;
        outq_compact(s);
    } else {
        outq_compact(s);
    }
    if (s->outq_len + n > SSH_OUTQ_SIZE)
        return SSH_ERR;
    memcpy(s->outq + s->outq_len, p, n);
    s->outq_len += n;
    return SSH_OK;
}

/* ------------------------------------------------------------------ */
/* Packets                                                             */
/* ------------------------------------------------------------------ */

static void
drop_used(struct ssh *s)
{
    if (s->iused > 0) {
        memmove(s->ibuf, s->ibuf + s->iused, s->ilen - s->iused);
        s->ilen -= s->iused;
        s->iused = 0;
        s->pay = NULL;
        s->paylen = 0;
    }
}

int
ssh_fill(struct ssh *s)
{
    long n;

    drop_used(s);
    if (s->ilen >= SSH_IBUF_SIZE)
        return SSH_ERR_PROTO;
    n = plat_recv_nb(s->conn, s->ibuf + s->ilen, SSH_IBUF_SIZE - s->ilen);
    if (n == PLAT_EAGAIN)
        return SSH_ERR_WOULDBLOCK;
    if (n == 0)
        return SSH_ERR_CLOSED;
    if (n < 0)
        return SSH_ERR_NET;
    s->ilen += (unsigned long)n;
    return SSH_OK;
}

int
ssh_fill_block(struct ssh *s)
{
    long n;

    drop_used(s);
    if (s->ilen >= SSH_IBUF_SIZE)
        return SSH_ERR_PROTO;
    n = plat_recv(s->conn, s->ibuf + s->ilen, SSH_IBUF_SIZE - s->ilen);
    if (n == 0)
        return SSH_ERR_CLOSED;
    if (n < 0)
        return SSH_ERR_NET;
    s->ilen += (unsigned long)n;
    return SSH_OK;
}

int
ssh_poll_packet(struct ssh *s)
{
    unsigned long len, need, pad;
    unsigned char *p;

    drop_used(s);
    if (s->ilen < 4)
        return 0;
    p = s->ibuf;
    len = get_u32(p);
    if (len < 5 || len > SSH_MAX_PACKET
            || (s->cin != NULL && (len & 15) != 0)) {
        ssh_errorf("ssh: bad packet length %lu", len);
        return SSH_ERR_PROTO;
    }
    need = 4 + len + (s->cin != NULL ? 16 : 0);
    if (s->ilen < need)
        return 0;
    if (s->cin != NULL) {
        if (sc_gcm_open(s->cin, p, p + 4, len, p + 4 + len) != 0) {
            ssh_errorf("ssh: packet authentication failed");
            return SSH_ERR_PROTO;
        }
    }
    pad = p[4];
    if (pad < 4 || pad + 1 > len) {
        ssh_errorf("ssh: bad padding");
        return SSH_ERR_PROTO;
    }
    s->pay = p + 5;
    s->paylen = len - pad - 1;
    s->iused = need;
    s->seq_in = (s->seq_in + 1) & 0xFFFFFFFFUL;
    if (s->paylen == 0) {
        ssh_errorf("ssh: empty packet");
        return SSH_ERR_PROTO;
    }
    return 1;
}

static int
read_raw(struct ssh *s)
{
    int r;

    for (;;) {
        r = ssh_poll_packet(s);
        if (r != 0)
            return r < 0 ? r : SSH_OK;
        r = ssh_fill_block(s);
        if (r != SSH_OK)
            return r;
    }
}

int
ssh_send_packet(struct ssh *s, const unsigned char *p, unsigned long n)
{
    unsigned long blk, pad, len, total;
    unsigned char *o;
    int r;

    if (n > SSH_PAYLOAD_MAX)
        return SSH_ERR;
    o = s->obuf;
    if (s->cout != NULL) {
        blk = 16;
        pad = blk - ((1 + n) % blk);
    } else {
        blk = 8;
        pad = blk - ((5 + n) % blk);
    }
    if (pad < 4)
        pad += blk;
    len = 1 + n + pad;
    put_u32(o, len);
    o[4] = (unsigned char)pad;
    memcpy(o + 5, p, n);
    if (s->cout != NULL)
        sc_random(o + 5 + n, pad);
    else
        memset(o + 5 + n, 0, pad);
    total = 4 + len;
    if (s->cout != NULL) {
        if (sc_gcm_seal(s->cout, o, o + 4, len, o + 4 + len) != 0)
            return SSH_ERR;
        total += 16;
    }
    s->seq_out = (s->seq_out + 1) & 0xFFFFFFFFUL;
    r = outq_append(s, o, total);
    if (r != SSH_OK)
        return r;
    /* Queued data is fine: the caller drains via ssh_flush / ssh_process. */
    r = ssh_flush(s);
    if (r == SSH_ERR_WOULDBLOCK)
        return SSH_OK;
    return r;
}

static int
send_unimplemented(struct ssh *s, unsigned long seq)
{
    unsigned char m[5];

    m[0] = SSH_MSG_UNIMPLEMENTED;
    put_u32(m + 1, seq);
    return ssh_send_packet(s, m, 5);
}

int
ssh_disconnect(struct ssh *s, unsigned long reason, const char *msg)
{
    struct sbuf b;
    int r;

    sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(&b, SSH_MSG_DISCONNECT);
    sb_u32(&b, reason);
    sb_cstr(&b, msg);
    sb_cstr(&b, "");
    r = ssh_send_packet(s, b.p, b.len);
    if (r == SSH_OK)
        r = ssh_flush_block(s);
    return r;
}

static void
show_disconnect(struct ssh *s)
{
    struct rbuf r;
    char msg[200];
    unsigned long code;

    rb_init(&r, s->pay + 1, s->paylen - 1);
    code = rb_u32(&r);
    rb_cstr(&r, msg, sizeof(msg));
    ssh_errorf("ssh: disconnected by server (%lu): %s", code, msg);
}

int
ssh_next_packet(struct ssh *s, int block)
{
    int r;

    for (;;) {
        r = ssh_poll_packet(s);
        if (r < 0)
            return r;
        if (r == 0) {
            if (!block)
                return 0;
            r = ssh_fill_block(s);
            if (r != SSH_OK)
                return r;
            continue;
        }
        switch (s->pay[0]) {
        case SSH_MSG_IGNORE:
        case SSH_MSG_DEBUG:
        case SSH_MSG_UNIMPLEMENTED:
        case SSH_MSG_EXT_INFO:
            continue;
        case SSH_MSG_DISCONNECT:
            show_disconnect(s);
            return SSH_ERR_CLOSED;
        case SSH_MSG_KEXINIT:
            ssh_logf(s, "ssh: server started a new key exchange");
            r = kex_start(s, 1);
            if (r != SSH_OK && r != SSH_ERR_WOULDBLOCK)
                return r;
            while (s->kex_state != SSH_KEX_IDLE
                    && s->kex_state != SSH_KEX_DONE) {
                r = kex_step(s);
                if (r == SSH_ERR_WOULDBLOCK) {
                    r = ssh_flush_block(s);
                    if (r != SSH_OK)
                        return r;
                    r = ssh_fill_block(s);
                    if (r != SSH_OK)
                        return r;
                    continue;
                }
                if (r != SSH_OK)
                    return r;
            }
            s->kex_state = SSH_KEX_IDLE;
            continue;
        }
        return 1;
    }
}

int
ssh_read_packet(struct ssh *s)
{
    int r;

    r = ssh_flush_block(s);
    if (r != SSH_OK)
        return r;
    r = ssh_next_packet(s, 1);
    return r == 1 ? SSH_OK : r;
}

/* ------------------------------------------------------------------ */
/* Version exchange                                                    */
/* ------------------------------------------------------------------ */

static int
version_send(struct ssh *s)
{
    char line[300];
    int r;

    strcpy(s->v_c, AMISSH_VERSION);
    strcpy(line, AMISSH_VERSION "\r\n");
    r = outq_append(s, (unsigned char *)line, strlen(line));
    if (r != SSH_OK)
        return r;
    r = ssh_flush(s);
    if (r == SSH_ERR_WOULDBLOCK)
        return SSH_OK;
    return r;
}

static int
version_read(struct ssh *s)
{
    char line[300];
    unsigned long i, n;
    int r;

    for (;;) {
        for (i = 0; i < s->ilen && s->ibuf[i] != '\n'; i++)
            ;
        if (i == s->ilen) {
            if (s->ilen > 1024)
                return SSH_ERR_PROTO;
            r = ssh_fill(s);
            if (r == SSH_ERR_WOULDBLOCK)
                return SSH_ERR_WOULDBLOCK;
            if (r != SSH_OK)
                return r;
            continue;
        }
        n = i;
        if (n > 0 && s->ibuf[n - 1] == '\r')
            n--;
        if (n > 255)
            n = 255;
        memcpy(line, s->ibuf, n);
        line[n] = 0;
        s->iused = i + 1;
        drop_used(s);
        if (strncmp(line, "SSH-", 4) == 0) {
            strcpy(s->v_s, line);
            break;
        }
        ssh_logf(s, "ssh: banner: %s", line);
    }
    ssh_logf(s, "ssh: server version %s", s->v_s);
    if (strncmp(s->v_s, "SSH-2.0-", 8) != 0
            && strncmp(s->v_s, "SSH-1.99-", 9) != 0) {
        ssh_errorf("ssh: server does not speak SSH 2 (%s)", s->v_s);
        return SSH_ERR_PROTO;
    }
    return SSH_OK;
}

/* ------------------------------------------------------------------ */
/* Key exchange helpers                                                */
/* ------------------------------------------------------------------ */

static int
send_kexinit(struct ssh *s)
{
    struct sbuf b;
    unsigned char cookie[16];

    sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(&b, SSH_MSG_KEXINIT);
    sc_random(cookie, 16);
    sb_bytes(&b, cookie, 16);
    sb_cstr(&b, s->kex_done ? KEX_ALGS : KEX_ALGS_FIRST);
    sb_cstr(&b, s->hk_pref);
    sb_cstr(&b, CIPHERS);
    sb_cstr(&b, CIPHERS);
    sb_cstr(&b, MACS);
    sb_cstr(&b, MACS);
    sb_cstr(&b, "none");
    sb_cstr(&b, "none");
    sb_cstr(&b, "");
    sb_cstr(&b, "");
    sb_u8(&b, 0);
    sb_u32(&b, 0);
    if (b.err)
        return SSH_ERR;
    free(s->kex_c);
    s->kex_c = (unsigned char *)malloc(b.len);
    if (s->kex_c == NULL)
        return SSH_ERR_MEM;
    memcpy(s->kex_c, b.p, b.len);
    s->kex_c_len = b.len;
    return ssh_send_packet(s, b.p, b.len);
}

static int
pick(const char *what, const char *ours, const unsigned char *theirs,
     unsigned long tlen, char *out)
{
    if (namelist_pick(ours, theirs, tlen, out, 64))
        return SSH_OK;
    ssh_errorf("ssh: no common %s algorithm (server offers %.*s)", what,
        (int)(tlen > 200 ? 200 : tlen), theirs);
    return SSH_ERR_PROTO;
}

static int
take_server_kexinit(struct ssh *s)
{
    struct rbuf r;
    const unsigned char *l;
    unsigned long n;
    int first_follows;

    free(s->kex_s);
    s->kex_s = (unsigned char *)malloc(s->paylen);
    if (s->kex_s == NULL)
        return SSH_ERR_MEM;
    memcpy(s->kex_s, s->pay, s->paylen);
    s->kex_s_len = s->paylen;

    rb_init(&r, s->kex_s, s->kex_s_len);
    rb_u8(&r);
    r.pos += 16;
    n = rb_string(&r, &l);
    if (!s->kex_done)
        s->strict_kex = namelist_has(l, n, "kex-strict-s-v00@openssh.com");
    if (pick("key exchange", KEX_ALGS, l, n, s->alg_kex) != SSH_OK)
        return SSH_ERR_PROTO;
    n = rb_string(&r, &l);
    if (pick("host key", s->hk_pref, l, n, s->alg_hk) != SSH_OK)
        return SSH_ERR_PROTO;
    n = rb_string(&r, &l);
    if (pick("cipher", CIPHERS, l, n, s->alg_c2s) != SSH_OK)
        return SSH_ERR_PROTO;
    n = rb_string(&r, &l);
    if (pick("cipher", CIPHERS, l, n, s->alg_s2c) != SSH_OK)
        return SSH_ERR_PROTO;
    rb_string(&r, &l);
    rb_string(&r, &l);
    n = rb_string(&r, &l);
    if (!namelist_has(l, n, "none"))
        return pick("compression", "none", l, n, s->alg_c2s);
    n = rb_string(&r, &l);
    if (!namelist_has(l, n, "none"))
        return pick("compression", "none", l, n, s->alg_s2c);
    rb_string(&r, &l);
    rb_string(&r, &l);
    first_follows = rb_u8(&r);
    if (r.err)
        return SSH_ERR_PROTO;
    if (first_follows) {
        ssh_errorf("ssh: first_kex_packet_follows is not supported");
        return SSH_ERR_PROTO;
    }
    ssh_logf(s, "ssh: kex %s, host key %s, ciphers %s / %s%s", s->alg_kex,
        s->alg_hk, s->alg_c2s, s->alg_s2c, s->strict_kex ? ", strict" : "");
    return SSH_OK;
}

static void
hash_string(SC_HASH *h, const unsigned char *p, unsigned long n)
{
    unsigned char l[4];

    put_u32(l, n);
    sc_hash_update(h, l, 4);
    sc_hash_update(h, p, n);
}

static int
derive(struct ssh *s, const unsigned char *kenc, unsigned long klen,
       const unsigned char *hash, char letter, unsigned char *out,
       unsigned long need)
{
    unsigned char d[SC_MAXHASH * 4];
    unsigned long have, hl;
    unsigned char c;
    SC_HASH *h;

    hl = sc_hash_len(s->kex_hash);
    if (need > sizeof(d))
        return SSH_ERR;
    h = sc_hash_begin(s->kex_hash);
    if (h == NULL)
        return SSH_ERR;
    c = (unsigned char)letter;
    sc_hash_update(h, kenc, klen);
    sc_hash_update(h, hash, hl);
    sc_hash_update(h, &c, 1);
    sc_hash_update(h, s->session_id, s->sid_len);
    sc_hash_finish(h, d);
    have = hl;
    while (have < need) {
        h = sc_hash_begin(s->kex_hash);
        if (h == NULL)
            return SSH_ERR;
        sc_hash_update(h, kenc, klen);
        sc_hash_update(h, hash, hl);
        sc_hash_update(h, d, have);
        sc_hash_finish(h, d + have);
        have += hl;
    }
    memcpy(out, d, need);
    sc_wipe(d, sizeof(d));
    return SSH_OK;
}

static unsigned long
cipher_keylen(const char *name)
{
    return strcmp(name, "aes256-gcm@openssh.com") == 0 ? 32 : 16;
}

static int
verify_hostkey(struct ssh *s, const unsigned char *ks, unsigned long kslen,
               const unsigned char *sig, unsigned long siglen,
               const unsigned char *hash, unsigned long hlen)
{
    struct rbuf k, g, in;
    const unsigned char *t, *st, *q, *e, *n, *sv, *inner;
    unsigned long tl, stl, ql, el, nl, svl, il;
    unsigned char rs[64];
    int alg, r;

    rb_init(&k, ks, kslen);
    tl = rb_string(&k, &t);
    rb_init(&g, sig, siglen);
    stl = rb_string(&g, &st);
    if (k.err || g.err)
        return SSH_ERR_PROTO;
    if (stl != strlen(s->alg_hk) || memcmp(st, s->alg_hk, stl) != 0) {
        ssh_errorf("ssh: host key signature is %.*s, expected %s",
            (int)stl, st, s->alg_hk);
        return SSH_ERR_HOSTKEY;
    }
    if (strcmp(s->alg_hk, "ecdsa-sha2-nistp256") == 0) {
        if (tl != 19 || memcmp(t, "ecdsa-sha2-nistp256", 19) != 0)
            return SSH_ERR_HOSTKEY;
        rb_string(&k, &q);
        ql = rb_string(&k, &q);
        il = rb_string(&g, &inner);
        if (k.err || g.err || ql != 65)
            return SSH_ERR_PROTO;
        rb_init(&in, inner, il);
        rb_mpint_fixed(&in, rs, 32);
        rb_mpint_fixed(&in, rs + 32, 32);
        if (in.err)
            return SSH_ERR_PROTO;
        r = sc_verify_ecdsa(q, ql, hash, hlen, rs);
    } else {
        if (tl != 7 || memcmp(t, "ssh-rsa", 7) != 0)
            return SSH_ERR_HOSTKEY;
        el = rb_string(&k, &e);
        nl = rb_string(&k, &n);
        svl = rb_string(&g, &sv);
        if (k.err || g.err)
            return SSH_ERR_PROTO;
        alg = strcmp(s->alg_hk, "rsa-sha2-512") == 0
            ? SC_SIG_RSA_SHA512 : SC_SIG_RSA_SHA256;
        r = sc_verify_rsa(alg, n, nl, e, el, hash, hlen, sv, svl);
    }
    if (r != 0) {
        ssh_errorf("ssh: host key signature does not verify");
        return SSH_ERR_HOSTKEY;
    }
    return SSH_OK;
}

/* Non-blocking: poll for an expected KEX message.  Returns SSH_OK when
 * it is the current packet, WOULDBLOCK if more data is needed. */
static int
expect_nb(struct ssh *s, int type)
{
    int r;

    for (;;) {
        r = ssh_poll_packet(s);
        if (r < 0)
            return r;
        if (r == 0) {
            r = ssh_fill(s);
            if (r == SSH_ERR_WOULDBLOCK)
                return SSH_ERR_WOULDBLOCK;
            if (r != SSH_OK)
                return r;
            continue;
        }
        if (s->pay[0] == type)
            return SSH_OK;
        if (s->pay[0] == SSH_MSG_DISCONNECT) {
            show_disconnect(s);
            return SSH_ERR_CLOSED;
        }
        if (!s->strict_kex && (s->pay[0] == SSH_MSG_IGNORE
                || s->pay[0] == SSH_MSG_DEBUG))
            continue;
        ssh_errorf("ssh: unexpected message %d during key exchange (wanted %d)",
            s->pay[0], type);
        return SSH_ERR_PROTO;
    }
}

static int
kex_start(struct ssh *s, int rekey)
{
    int rc;

    s->kex_rekey = rekey;
    if (s->kex_kx != NULL) {
        sc_kex_free(s->kex_kx);
        s->kex_kx = NULL;
    }
    free(s->kex_ks);
    s->kex_ks = NULL;
    s->kex_kslen = 0;

    if (rekey) {
        rc = take_server_kexinit(s);
        if (rc != SSH_OK)
            return rc;
        rc = send_kexinit(s);
        if (rc != SSH_OK)
            return rc;
        s->kex_state = SSH_KEX_SEND_ECDH;
        return SSH_OK;
    }
    rc = send_kexinit(s);
    if (rc != SSH_OK)
        return rc;
    s->kex_state = SSH_KEX_WAIT_INIT;
    return SSH_OK;
}

static int
kex_finish_reply(struct ssh *s)
{
    unsigned char secret[32], iv[12], key[32];
    unsigned long slen, kslen, qslen, siglen, hl;
    const unsigned char *ks, *qs, *sig;
    struct sbuf b;
    struct rbuf r;
    SC_HASH *h;
    SC_CIPHER *c;
    int rc;

    rb_init(&r, s->pay + 1, s->paylen - 1);
    kslen = rb_string(&r, &ks);
    qslen = rb_string(&r, &qs);
    siglen = rb_string(&r, &sig);
    slen = sizeof(secret);
    if (r.err || sc_kex_shared(s->kex_kx, qs, qslen, secret, &slen) != 0) {
        sc_kex_free(s->kex_kx);
        s->kex_kx = NULL;
        ssh_errorf("ssh: key agreement failed");
        return SSH_ERR_PROTO;
    }
    sc_kex_free(s->kex_kx);
    s->kex_kx = NULL;

    sb_init(&b, s->kex_kenc, sizeof(s->kex_kenc));
    sb_mpint(&b, secret, slen);
    s->kex_klen = b.len;
    sc_wipe(secret, sizeof(secret));

    hl = sc_hash_len(s->kex_hash);
    h = sc_hash_begin(s->kex_hash);
    if (h == NULL)
        return SSH_ERR;
    hash_string(h, (unsigned char *)s->v_c, strlen(s->v_c));
    hash_string(h, (unsigned char *)s->v_s, strlen(s->v_s));
    hash_string(h, s->kex_c, s->kex_c_len);
    hash_string(h, s->kex_s, s->kex_s_len);
    hash_string(h, ks, kslen);
    hash_string(h, s->kex_qc, s->kex_qclen);
    hash_string(h, qs, qslen);
    sc_hash_update(h, s->kex_kenc, s->kex_klen);
    sc_hash_finish(h, s->kex_hash_h);
    s->kex_hlen = hl;

    rc = verify_hostkey(s, ks, kslen, sig, siglen, s->kex_hash_h, hl);
    if (rc != SSH_OK)
        return rc;
    if (!s->kex_done) {
        rc = s->hostkey_cb(s, ks, kslen);
        if (rc != SSH_OK)
            return rc;
        s->hostkey = (unsigned char *)malloc(kslen);
        if (s->hostkey == NULL)
            return SSH_ERR_MEM;
        memcpy(s->hostkey, ks, kslen);
        s->hostkey_len = kslen;
        memcpy(s->session_id, s->kex_hash_h, hl);
        s->sid_len = hl;
    } else if (kslen != s->hostkey_len
            || memcmp(ks, s->hostkey, kslen) != 0) {
        ssh_errorf("ssh: host key changed during rekey");
        return SSH_ERR_HOSTKEY;
    }

    s->tbuf[0] = SSH_MSG_NEWKEYS;
    rc = ssh_send_packet(s, s->tbuf, 1);
    if (rc != SSH_OK)
        return rc;
    if (s->strict_kex)
        s->seq_out = 0;
    derive(s, s->kex_kenc, s->kex_klen, s->kex_hash_h, 'A', iv, 12);
    derive(s, s->kex_kenc, s->kex_klen, s->kex_hash_h, 'C', key,
        cipher_keylen(s->alg_c2s));
    c = sc_gcm_new(key, cipher_keylen(s->alg_c2s), iv);
    if (c == NULL)
        return SSH_ERR;
    sc_cipher_free(s->cout);
    s->cout = c;
    s->kex_state = SSH_KEX_WAIT_NEWKEYS;
    return SSH_OK;
}

static int
kex_apply_in_keys(struct ssh *s)
{
    unsigned char iv[12], key[32];
    SC_CIPHER *c;

    if (s->strict_kex)
        s->seq_in = 0;
    derive(s, s->kex_kenc, s->kex_klen, s->kex_hash_h, 'B', iv, 12);
    derive(s, s->kex_kenc, s->kex_klen, s->kex_hash_h, 'D', key,
        cipher_keylen(s->alg_s2c));
    c = sc_gcm_new(key, cipher_keylen(s->alg_s2c), iv);
    sc_wipe(key, sizeof(key));
    sc_wipe(iv, sizeof(iv));
    sc_wipe(s->kex_kenc, sizeof(s->kex_kenc));
    if (c == NULL)
        return SSH_ERR;
    sc_cipher_free(s->cin);
    s->cin = c;
    s->kex_done = 1;
    s->kex_state = SSH_KEX_DONE;
    ssh_logf(s, "ssh: keys exchanged");
    return SSH_OK;
}

static int
kex_step(struct ssh *s)
{
    struct sbuf b;
    int rc;

    switch (s->kex_state) {
    case SSH_KEX_WAIT_INIT:
        rc = expect_nb(s, SSH_MSG_KEXINIT);
        if (rc != SSH_OK)
            return rc;
        rc = take_server_kexinit(s);
        if (rc != SSH_OK)
            return rc;
        if (s->strict_kex && !s->kex_done && s->seq_in != 1) {
            ssh_errorf("ssh: strict KEX: KEXINIT was not the first packet");
            return SSH_ERR_PROTO;
        }
        s->kex_state = SSH_KEX_SEND_ECDH;
        /* fall through */
    case SSH_KEX_SEND_ECDH:
        if (!s->kex_done)
            ssh_hook_log(s, "Negotiating keys...\n");
        s->kex_qclen = sizeof(s->kex_qc);
        s->kex_kx = sc_kex_new(strncmp(s->alg_kex, "curve25519", 10) == 0
            ? SC_KEX_X25519 : SC_KEX_P256, s->kex_qc, &s->kex_qclen);
        if (s->kex_kx == NULL)
            return SSH_ERR;
        sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
        sb_u8(&b, SSH_MSG_KEX_ECDH_INIT);
        sb_string(&b, s->kex_qc, s->kex_qclen);
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        s->kex_state = SSH_KEX_WAIT_REPLY;
        /* fall through */
    case SSH_KEX_WAIT_REPLY:
        rc = expect_nb(s, SSH_MSG_KEX_ECDH_REPLY);
        if (rc != SSH_OK)
            return rc;
        rc = kex_finish_reply(s);
        if (rc != SSH_OK)
            return rc;
        /* fall through */
    case SSH_KEX_WAIT_NEWKEYS:
        rc = expect_nb(s, SSH_MSG_NEWKEYS);
        if (rc != SSH_OK)
            return rc;
        return kex_apply_in_keys(s);
    case SSH_KEX_DONE:
        return SSH_OK;
    default:
        return SSH_ERR;
    }
}

/* ------------------------------------------------------------------ */
/* Connect state machine                                               */
/* ------------------------------------------------------------------ */

int
ssh_connect_step(struct ssh *s)
{
    int r;

    r = ssh_flush(s);
    if (r == SSH_ERR_WOULDBLOCK)
        return SSH_ERR_WOULDBLOCK;
    if (r != SSH_OK)
        return r;

    switch (s->conn_state) {
    case SSH_CS_NEW:
        r = version_send(s);
        if (r != SSH_OK)
            return r;
        s->conn_state = SSH_CS_VER_SENT;
        /* fall through */
    case SSH_CS_VER_SENT:
        r = version_read(s);
        if (r != SSH_OK)
            return r;
        s->conn_state = SSH_CS_VER_DONE;
        /* fall through */
    case SSH_CS_VER_DONE:
        r = kex_start(s, 0);
        if (r != SSH_OK)
            return r;
        s->conn_state = SSH_CS_KEX;
        /* fall through */
    case SSH_CS_KEX:
        r = kex_step(s);
        if (r != SSH_OK)
            return r;
        s->kex_state = SSH_KEX_IDLE;
        s->conn_state = SSH_CS_DONE;
        return SSH_OK;
    case SSH_CS_DONE:
        return SSH_OK;
    default:
        return SSH_ERR;
    }
}

int
ssh_handshake(struct ssh *s)
{
    int r;

    for (;;) {
        r = ssh_connect_step(s);
        if (r == SSH_OK && s->conn_state == SSH_CS_DONE)
            return SSH_OK;
        if (r != SSH_ERR_WOULDBLOCK)
            return r;
        if (ssh_want_write(s)) {
            r = ssh_flush_block(s);
            if (r != SSH_OK)
                return r;
        } else {
            r = ssh_fill_block(s);
            if (r != SSH_OK)
                return r;
        }
    }
}

int
ssh_service_request(struct ssh *s, const char *name)
{
    struct sbuf b;
    int r;

    sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(&b, SSH_MSG_SERVICE_REQUEST);
    sb_cstr(&b, name);
    r = ssh_send_packet(s, b.p, b.len);
    if (r == SSH_OK)
        r = ssh_flush_block(s);
    if (r == SSH_OK)
        r = ssh_read_packet(s);
    if (r != SSH_OK)
        return r;
    if (s->pay[0] != SSH_MSG_SERVICE_ACCEPT) {
        ssh_errorf("ssh: service %s refused", name);
        return SSH_ERR_PROTO;
    }
    return SSH_OK;
}

int
ssh_process(struct ssh *s)
{
    int r, got;

    r = ssh_flush(s);
    if (r != SSH_OK && r != SSH_ERR_WOULDBLOCK)
        return r;

    /* advance connect / auth / channel-open if in progress */
    if (s->conn_state != SSH_CS_DONE && s->conn_state != SSH_CS_NEW) {
        r = ssh_connect_step(s);
        if (r != SSH_OK && r != SSH_ERR_WOULDBLOCK)
            return r;
    }
    if (s->auth_state != SSH_AS_IDLE && s->auth_state != SSH_AS_DONE) {
        r = ssh_auth_step(s);
        if (r != SSH_OK && r != SSH_ERR_WOULDBLOCK)
            return r;
    }
    if (s->chop != NULL && s->chop->chop_state != SSH_CHOP_IDLE
            && s->chop->chop_state != SSH_CHOP_DONE) {
        r = ssh_channel_open_step(s);
        if (r != SSH_OK && r != SSH_ERR_WOULDBLOCK)
            return r;
    }

    r = ssh_fill(s);
    if (r == SSH_ERR_WOULDBLOCK)
        r = SSH_OK;
    if (r != SSH_OK)
        return r;

    got = 0;
    for (;;) {
        r = ssh_poll_packet(s);
        if (r < 0)
            return r;
        if (r == 0)
            break;
        got = 1;
        if (s->pay[0] == SSH_MSG_IGNORE || s->pay[0] == SSH_MSG_DEBUG
                || s->pay[0] == SSH_MSG_UNIMPLEMENTED
                || s->pay[0] == SSH_MSG_EXT_INFO)
            continue;
        if (s->pay[0] == SSH_MSG_DISCONNECT) {
            show_disconnect(s);
            return SSH_ERR_CLOSED;
        }
        if (s->pay[0] == SSH_MSG_KEXINIT
                && s->kex_state == SSH_KEX_IDLE) {
            r = kex_start(s, 1);
            if (r != SSH_OK)
                return r;
            continue;
        }
        if (s->kex_state != SSH_KEX_IDLE && s->kex_state != SSH_KEX_DONE) {
            r = kex_step(s);
            if (r != SSH_OK && r != SSH_ERR_WOULDBLOCK)
                return r;
            if (s->kex_state == SSH_KEX_DONE)
                s->kex_state = SSH_KEX_IDLE;
            continue;
        }
        r = ssh_channel_dispatch(s);
        if (r != SSH_OK)
            return r;
    }
    (void)got;
    return ssh_want_write(s) ? SSH_ERR_WOULDBLOCK : SSH_OK;
}

int
ssh_unimplemented(struct ssh *s)
{
    return send_unimplemented(s, (s->seq_in - 1) & 0xFFFFFFFFUL);
}
