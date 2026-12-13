/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * ssh_crypto_mbed.c - ssh_crypto.h over the TF-PSA-Crypto (Mbed TLS 4) API.
 *
 * Bignum work (key generation, key agreement, signature verification)
 * runs through sc_stack_call(), which on the Amiga switches to a private
 * stack (PSA needs far more than a 4 KB Shell stack); on the host it is a
 * plain call.
 */
/* the bignum API (RSA CRT values for openssh-key-v1 keys) is "private" */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>
#include <mbedtls/base64.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/private/bignum.h>

#include "ssh_crypto.h"

/* provided by the platform layer */
extern long sc_stack_call(long (*fn)(void *), void *arg);

struct sc_hash {
    psa_hash_operation_t op;
    int alg;
};

struct sc_kex {
    psa_key_id_t key;
    int alg;
};

#define SC_GCM_MAX 35100UL

struct sc_cipher {
    psa_key_id_t key;
    unsigned char iv[12];
    unsigned char *scratch;      /* SC_GCM_MAX + 16 */
};

static int sc_ready = 0;

static psa_algorithm_t
sc_psa_hash(int alg)
{
    switch (alg) {
    case SC_SHA1:   return PSA_ALG_SHA_1;
    case SC_SHA256: return PSA_ALG_SHA_256;
    case SC_SHA512: return PSA_ALG_SHA_512;
    }
    return 0;
}

unsigned long
sc_hash_len(int alg)
{
    switch (alg) {
    case SC_SHA1:   return 20;
    case SC_SHA256: return 32;
    case SC_SHA512: return 64;
    }
    return 0;
}

static long
sc_init_fn(void *arg)
{
    (void)arg;
    return psa_crypto_init() == PSA_SUCCESS ? 0 : -1;
}

int
sc_init(void)
{
    if (sc_ready)
        return 0;
    if (sc_stack_call(sc_init_fn, NULL) != 0)
        return -1;
    sc_ready = 1;
    return 0;
}

void
sc_done(void)
{
    if (sc_ready) {
        mbedtls_psa_crypto_free();
        sc_ready = 0;
    }
}

int
sc_random(unsigned char *buf, unsigned long len)
{
    return psa_generate_random(buf, len) == PSA_SUCCESS ? 0 : -1;
}

void
sc_wipe(void *p, unsigned long n)
{
    mbedtls_platform_zeroize(p, n);
}

/* ------------------------------------------------------------------ */
/* Hashes                                                              */
/* ------------------------------------------------------------------ */

int
sc_hash(int alg, const unsigned char *d, unsigned long n, unsigned char *out)
{
    size_t olen;

    /* exact sizes: PSA copies the whole stated output buffer back */
    return psa_hash_compute(sc_psa_hash(alg), d, n, out, sc_hash_len(alg),
        &olen) == PSA_SUCCESS ? 0 : -1;
}

SC_HASH *
sc_hash_begin(int alg)
{
    SC_HASH *h;

    h = (SC_HASH *)calloc(1, sizeof(*h));
    if (h == NULL)
        return NULL;
    h->op = psa_hash_operation_init();
    h->alg = alg;
    if (psa_hash_setup(&h->op, sc_psa_hash(alg)) != PSA_SUCCESS) {
        free(h);
        return NULL;
    }
    return h;
}

int
sc_hash_update(SC_HASH *h, const unsigned char *d, unsigned long n)
{
    return psa_hash_update(&h->op, d, n) == PSA_SUCCESS ? 0 : -1;
}

int
sc_hash_finish(SC_HASH *h, unsigned char *out)
{
    size_t olen;
    int r;

    r = psa_hash_finish(&h->op, out, sc_hash_len(h->alg), &olen)
        == PSA_SUCCESS ? 0 : -1;
    free(h);
    return r;
}

void
sc_hash_abort(SC_HASH *h)
{
    if (h != NULL) {
        psa_hash_abort(&h->op);
        free(h);
    }
}

int
sc_hmac(int alg, const unsigned char *key, unsigned long klen,
        const unsigned char *d, unsigned long n, unsigned char *out)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id;
    psa_algorithm_t a;
    size_t olen;
    int r;

    a = PSA_ALG_HMAC(sc_psa_hash(alg));
    psa_set_key_type(&at, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&at, a);
    if (psa_import_key(&at, key, klen, &id) != PSA_SUCCESS)
        return -1;
    r = psa_mac_compute(id, a, d, n, out, sc_hash_len(alg), &olen)
        == PSA_SUCCESS ? 0 : -1;
    psa_destroy_key(id);
    return r;
}

/* ------------------------------------------------------------------ */
/* Key exchange                                                        */
/* ------------------------------------------------------------------ */

struct sc_kex_args {
    SC_KEX *k;
    const unsigned char *peer;
    unsigned long plen;
    unsigned char *out;
    unsigned long olen;
};

static long
sc_kex_new_fn(void *arg)
{
    struct sc_kex_args *a = (struct sc_kex_args *)arg;
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    size_t olen;

    if (a->k->alg == SC_KEX_X25519) {
        psa_set_key_type(&at,
            PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
        psa_set_key_bits(&at, 255);
    } else {
        psa_set_key_type(&at,
            PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&at, 256);
    }
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&at, PSA_ALG_ECDH);
    if (psa_generate_key(&at, &a->k->key) != PSA_SUCCESS)
        return -1;
    if (psa_export_public_key(a->k->key, a->out, a->olen, &olen)
            != PSA_SUCCESS)
        return -1;
    a->olen = olen;
    return 0;
}

SC_KEX *
sc_kex_new(int alg, unsigned char *pub_out, unsigned long *pub_len)
{
    struct sc_kex_args a;
    SC_KEX *k;

    k = (SC_KEX *)calloc(1, sizeof(*k));
    if (k == NULL)
        return NULL;
    k->alg = alg;
    a.k = k;
    a.out = pub_out;
    a.olen = *pub_len;
    if (sc_stack_call(sc_kex_new_fn, &a) != 0) {
        sc_kex_free(k);
        return NULL;
    }
    *pub_len = a.olen;
    return k;
}

static long
sc_kex_shared_fn(void *arg)
{
    struct sc_kex_args *a = (struct sc_kex_args *)arg;
    size_t olen;

    if (psa_raw_key_agreement(PSA_ALG_ECDH, a->k->key, a->peer, a->plen,
            a->out, a->olen, &olen) != PSA_SUCCESS)
        return -1;
    a->olen = olen;
    return 0;
}

int
sc_kex_shared(SC_KEX *k, const unsigned char *peer, unsigned long plen,
              unsigned char *secret, unsigned long *slen)
{
    struct sc_kex_args a;

    a.k = k;
    a.peer = peer;
    a.plen = plen;
    a.out = secret;
    a.olen = *slen;
    if (sc_stack_call(sc_kex_shared_fn, &a) != 0)
        return -1;
    *slen = a.olen;
    return 0;
}

void
sc_kex_free(SC_KEX *k)
{
    if (k != NULL) {
        if (k->key != 0)
            psa_destroy_key(k->key);
        free(k);
    }
}

/* ------------------------------------------------------------------ */
/* Signature verification                                              */
/* ------------------------------------------------------------------ */

struct sc_verify_args {
    psa_key_type_t type;
    unsigned long bits;
    psa_algorithm_t alg;
    const unsigned char *key;
    unsigned long klen;
    const unsigned char *data;
    unsigned long dlen;
    const unsigned char *sig;
    unsigned long slen;
};

static long
sc_verify_fn(void *arg)
{
    struct sc_verify_args *a = (struct sc_verify_args *)arg;
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id;
    psa_status_t st;

    psa_set_key_type(&at, a->type);
    if (a->bits != 0)
        psa_set_key_bits(&at, a->bits);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&at, a->alg);
    if (psa_import_key(&at, a->key, a->klen, &id) != PSA_SUCCESS)
        return -2;
    st = psa_verify_message(id, a->alg, a->data, a->dlen, a->sig, a->slen);
    psa_destroy_key(id);
    return st == PSA_SUCCESS ? 0 : -1;
}

int
sc_verify_ecdsa(const unsigned char *q, unsigned long qlen,
                const unsigned char *data, unsigned long dlen,
                const unsigned char *rs64)
{
    struct sc_verify_args a;

    a.type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);
    a.bits = 256;
    a.alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    a.key = q;
    a.klen = qlen;
    a.data = data;
    a.dlen = dlen;
    a.sig = rs64;
    a.slen = 64;
    return (int)sc_stack_call(sc_verify_fn, &a);
}

/* DER INTEGER from a big endian magnitude; returns bytes written */
static unsigned long
sc_der_int(unsigned char *p, const unsigned char *v, unsigned long n)
{
    unsigned long len, i;
    int pad;

    while (n > 1 && v[0] == 0) {
        v++;
        n--;
    }
    pad = (v[0] & 0x80) != 0;
    len = n + pad;
    i = 0;
    p[i++] = 0x02;
    if (len < 0x80) {
        p[i++] = (unsigned char)len;
    } else if (len < 0x100) {
        p[i++] = 0x81;
        p[i++] = (unsigned char)len;
    } else {
        p[i++] = 0x82;
        p[i++] = (unsigned char)(len >> 8);
        p[i++] = (unsigned char)len;
    }
    if (pad)
        p[i++] = 0;
    memcpy(p + i, v, n);
    return i + n;
}

int
sc_verify_rsa(int sig_alg, const unsigned char *n, unsigned long nlen,
              const unsigned char *e, unsigned long elen,
              const unsigned char *data, unsigned long dlen,
              const unsigned char *sig, unsigned long slen)
{
    struct sc_verify_args a;
    unsigned char *der, *s2;
    unsigned long body, mod;
    int r;

    while (nlen > 1 && n[0] == 0) {
        n++;
        nlen--;
    }
    if (nlen < 128 || nlen > 1024 || elen == 0 || elen > 16 || slen > nlen)
        return -1;
    mod = nlen;
    der = (unsigned char *)malloc(nlen + elen + 32);
    s2 = (unsigned char *)calloc(1, mod);
    if (der == NULL || s2 == NULL) {
        free(der);
        free(s2);
        return -1;
    }
    /* RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } */
    body = sc_der_int(der + 4, n, nlen);
    body += sc_der_int(der + 4 + body, e, elen);
    der[0] = 0x30;
    der[1] = 0x82;
    der[2] = (unsigned char)(body >> 8);
    der[3] = (unsigned char)body;
    /* the signature must be exactly as long as the modulus */
    memcpy(s2 + (mod - slen), sig, slen);

    a.type = PSA_KEY_TYPE_RSA_PUBLIC_KEY;
    a.bits = 0;
    a.alg = PSA_ALG_RSA_PKCS1V15_SIGN(sig_alg == SC_SIG_RSA_SHA512
        ? PSA_ALG_SHA_512 : PSA_ALG_SHA_256);
    a.key = der;
    a.klen = body + 4;
    a.data = data;
    a.dlen = dlen;
    a.sig = s2;
    a.slen = mod;
    r = (int)sc_stack_call(sc_verify_fn, &a);
    free(der);
    free(s2);
    return r;
}

/* ------------------------------------------------------------------ */
/* User keys                                                           */
/* ------------------------------------------------------------------ */

struct sc_privkey {
    psa_key_id_t key;
    int rsa;
    unsigned long siglen;
};

static SC_PRIVKEY *
sc_privkey_import(psa_key_type_t type, unsigned long bits, int rsa,
                  const unsigned char *data, unsigned long len)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    SC_PRIVKEY *k;

    k = (SC_PRIVKEY *)calloc(1, sizeof(*k));
    if (k == NULL)
        return NULL;
    psa_set_key_type(&at, type);
    if (bits != 0)
        psa_set_key_bits(&at, bits);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_SIGN_MESSAGE);
    if (rsa) {
        psa_set_key_algorithm(&at,
            PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_ANY_HASH));
    } else {
        psa_set_key_algorithm(&at, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    }
    if (psa_import_key(&at, data, len, &k->key) != PSA_SUCCESS) {
        free(k);
        return NULL;
    }
    k->rsa = rsa;
    k->siglen = rsa ? (psa_get_key_attributes(k->key, &at) == PSA_SUCCESS
        ? PSA_BITS_TO_BYTES(psa_get_key_bits(&at)) : 0) : 64;
    psa_reset_key_attributes(&at);
    return k;
}

SC_PRIVKEY *
sc_privkey_ecdsa(const unsigned char *d, unsigned long dlen)
{
    unsigned char k[32];
    SC_PRIVKEY *pk;

    while (dlen > 32 && d[0] == 0) {
        d++;
        dlen--;
    }
    if (dlen > 32)
        return NULL;
    memset(k, 0, sizeof(k));
    memcpy(k + 32 - dlen, d, dlen);
    pk = sc_privkey_import(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
        256, 0, k, 32);
    sc_wipe(k, sizeof(k));
    return pk;
}

/* DER INTEGER from an mbedtls_mpi */
static unsigned long
sc_der_mpi(unsigned char *p, const mbedtls_mpi *x, unsigned char *tmp)
{
    unsigned long n;

    n = mbedtls_mpi_size(x);
    if (n == 0)
        n = 1;
    mbedtls_mpi_write_binary(x, tmp, n);
    return sc_der_int(p, tmp, n);
}

struct sc_rsa_args {
    const unsigned char *v[6];
    unsigned long l[6];
    SC_PRIVKEY *out;
};

/* openssh-key-v1 keeps n, e, d, iqmp, p, q: PKCS#1 also wants
 * d mod (p-1) and d mod (q-1) */
static long
sc_rsa_fn(void *arg)
{
    struct sc_rsa_args *a = (struct sc_rsa_args *)arg;
    mbedtls_mpi m[8], t;
    unsigned char *der, *tmp, *p;
    unsigned long cap, body;
    int i, ok;

    for (i = 0; i < 8; i++)
        mbedtls_mpi_init(&m[i]);
    mbedtls_mpi_init(&t);
    cap = 0;
    for (i = 0; i < 6; i++)
        cap += a->l[i];
    cap = cap * 2 + 64;
    der = (unsigned char *)malloc(cap);
    tmp = (unsigned char *)malloc(cap);
    ok = der != NULL && tmp != NULL;
    /* m[0..7]: n e d p q dp dq qp */
    ok = ok && mbedtls_mpi_read_binary(&m[0], a->v[0], a->l[0]) == 0
        && mbedtls_mpi_read_binary(&m[1], a->v[1], a->l[1]) == 0
        && mbedtls_mpi_read_binary(&m[2], a->v[2], a->l[2]) == 0
        && mbedtls_mpi_read_binary(&m[7], a->v[3], a->l[3]) == 0
        && mbedtls_mpi_read_binary(&m[3], a->v[4], a->l[4]) == 0
        && mbedtls_mpi_read_binary(&m[4], a->v[5], a->l[5]) == 0
        && mbedtls_mpi_sub_int(&t, &m[3], 1) == 0
        && mbedtls_mpi_mod_mpi(&m[5], &m[2], &t) == 0
        && mbedtls_mpi_sub_int(&t, &m[4], 1) == 0
        && mbedtls_mpi_mod_mpi(&m[6], &m[2], &t) == 0;
    if (ok) {
        /* RSAPrivateKey ::= SEQUENCE { version 0, n, e, d, p, q, dp, dq, qp } */
        p = der + 4;
        p[0] = 0x02;
        p[1] = 0x01;
        p[2] = 0x00;
        body = 3;
        for (i = 0; i < 8; i++)
            body += sc_der_mpi(p + body, &m[i], tmp);
        der[0] = 0x30;
        der[1] = 0x82;
        der[2] = (unsigned char)(body >> 8);
        der[3] = (unsigned char)body;
        a->out = sc_privkey_import(PSA_KEY_TYPE_RSA_KEY_PAIR, 0, 1, der,
            body + 4);
        sc_wipe(der, body + 4);
    }
    for (i = 0; i < 8; i++)
        mbedtls_mpi_free(&m[i]);
    mbedtls_mpi_free(&t);
    if (tmp != NULL)
        sc_wipe(tmp, cap);
    free(der);
    free(tmp);
    return a->out != NULL ? 0 : -1;
}

SC_PRIVKEY *
sc_privkey_rsa(const unsigned char *n, unsigned long nlen,
               const unsigned char *e, unsigned long elen,
               const unsigned char *d, unsigned long dlen,
               const unsigned char *p, unsigned long plen,
               const unsigned char *q, unsigned long qlen,
               const unsigned char *iqmp, unsigned long iqlen)
{
    struct sc_rsa_args a;

    a.v[0] = n; a.l[0] = nlen;
    a.v[1] = e; a.l[1] = elen;
    a.v[2] = d; a.l[2] = dlen;
    a.v[3] = iqmp; a.l[3] = iqlen;
    a.v[4] = p; a.l[4] = plen;
    a.v[5] = q; a.l[5] = qlen;
    a.out = NULL;
    sc_stack_call(sc_rsa_fn, &a);
    return a.out;
}

struct sc_sign_args {
    SC_PRIVKEY *k;
    psa_algorithm_t alg;
    const unsigned char *data;
    unsigned long dlen;
    unsigned char *sig;
    unsigned long slen;
};

static long
sc_sign_fn(void *arg)
{
    struct sc_sign_args *a = (struct sc_sign_args *)arg;
    size_t olen;

    if (psa_sign_message(a->k->key, a->alg, a->data, a->dlen, a->sig,
            a->slen, &olen) != PSA_SUCCESS)
        return -1;
    a->slen = olen;
    return 0;
}

int
sc_sign(SC_PRIVKEY *k, int sig_alg, const unsigned char *data,
        unsigned long dlen, unsigned char *sig, unsigned long *slen)
{
    struct sc_sign_args a;

    a.k = k;
    if (k->rsa)
        a.alg = PSA_ALG_RSA_PKCS1V15_SIGN(sig_alg == SC_SIG_RSA_SHA512
            ? PSA_ALG_SHA_512 : PSA_ALG_SHA_256);
    else
        a.alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    a.data = data;
    a.dlen = dlen;
    a.sig = sig;
    a.slen = *slen;
    if (sc_stack_call(sc_sign_fn, &a) != 0)
        return -1;
    *slen = a.slen;
    return 0;
}

void
sc_privkey_free(SC_PRIVKEY *k)
{
    if (k != NULL) {
        psa_destroy_key(k->key);
        free(k);
    }
}

/* ------------------------------------------------------------------ */
/* AES-GCM (RFC 5647 as used by aes*-gcm@openssh.com)                  */
/* ------------------------------------------------------------------ */

SC_CIPHER *
sc_gcm_new(const unsigned char *key, unsigned long klen,
           const unsigned char *iv)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    SC_CIPHER *c;

    c = (SC_CIPHER *)calloc(1, sizeof(*c));
    if (c == NULL)
        return NULL;
    c->scratch = (unsigned char *)malloc(SC_GCM_MAX + 16);
    if (c->scratch == NULL) {
        free(c);
        return NULL;
    }
    memcpy(c->iv, iv, 12);
    psa_set_key_type(&at, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&at, klen * 8);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&at, PSA_ALG_GCM);
    if (psa_import_key(&at, key, klen, &c->key) != PSA_SUCCESS) {
        free(c->scratch);
        free(c);
        return NULL;
    }
    return c;
}

/* invocation counter: the last 8 IV bytes, big endian, +1 per packet */
static void
sc_gcm_next(SC_CIPHER *c)
{
    int i;

    for (i = 11; i >= 4; i--) {
        c->iv[i]++;
        if (c->iv[i] != 0)
            break;
    }
}

int
sc_gcm_seal(SC_CIPHER *c, const unsigned char *aad, unsigned char *buf,
            unsigned long len, unsigned char *tag)
{
    size_t olen;

    if (len > SC_GCM_MAX)
        return -1;
    if (psa_aead_encrypt(c->key, PSA_ALG_GCM, c->iv, 12, aad, 4,
            buf, len, c->scratch, len + 16, &olen) != PSA_SUCCESS
            || olen != len + 16)
        return -1;
    memcpy(buf, c->scratch, len);
    memcpy(tag, c->scratch + len, 16);
    sc_gcm_next(c);
    return 0;
}

int
sc_gcm_open(SC_CIPHER *c, const unsigned char *aad, unsigned char *buf,
            unsigned long len, const unsigned char *tag)
{
    size_t olen;

    if (len > SC_GCM_MAX)
        return -1;
    /* ciphertext||tag must be contiguous for psa_aead_decrypt */
    memcpy(c->scratch, buf, len);
    memcpy(c->scratch + len, tag, 16);
    if (psa_aead_decrypt(c->key, PSA_ALG_GCM, c->iv, 12, aad, 4,
            c->scratch, len + 16, buf, len, &olen) != PSA_SUCCESS
            || olen != len)
        return -1;
    sc_gcm_next(c);
    return 0;
}

void
sc_cipher_free(SC_CIPHER *c)
{
    if (c != NULL) {
        psa_destroy_key(c->key);
        sc_wipe(c->iv, sizeof(c->iv));
        free(c->scratch);
        free(c);
    }
}

/* ------------------------------------------------------------------ */
/* base64                                                              */
/* ------------------------------------------------------------------ */

long
sc_b64_encode(unsigned char *dst, unsigned long dlen,
              const unsigned char *src, unsigned long slen)
{
    size_t olen;

    if (mbedtls_base64_encode(dst, dlen, &olen, src, slen) != 0)
        return -1;
    return (long)olen;
}

long
sc_b64_decode(unsigned char *dst, unsigned long dlen,
              const unsigned char *src, unsigned long slen)
{
    size_t olen;

    if (mbedtls_base64_decode(dst, dlen, &olen, src, slen) != 0)
        return -1;
    return (long)olen;
}
