/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * ssh_crypto.h - the only crypto interface the SSH core sees.
 *
 * Opaque handles; no PSA or Mbed TLS types leak out, so the backend
 * (ssh_crypto_mbed.c) could later move into a shared library unchanged.
 * All functions return 0 on success, negative on failure unless noted.
 */
#ifndef SSH_CRYPTO_H
#define SSH_CRYPTO_H

/* hash algorithms */
#define SC_SHA1     1
#define SC_SHA256   2
#define SC_SHA512   3
#define SC_MAXHASH  64

/* key exchange */
#define SC_KEX_X25519   1
#define SC_KEX_P256     2

/* host key / signature algorithms */
#define SC_SIG_ECDSA_P256   1     /* ecdsa-sha2-nistp256 */
#define SC_SIG_RSA_SHA256   2     /* rsa-sha2-256 */
#define SC_SIG_RSA_SHA512   3     /* rsa-sha2-512 */

typedef struct sc_hash SC_HASH;
typedef struct sc_kex SC_KEX;
typedef struct sc_cipher SC_CIPHER;

int  sc_init(void);
void sc_done(void);
int  sc_random(unsigned char *buf, unsigned long len);

/* out must hold exactly sc_hash_len(alg) bytes (no more is written) */
unsigned long sc_hash_len(int alg);
int  sc_hash(int alg, const unsigned char *d, unsigned long n, unsigned char *out);
SC_HASH *sc_hash_begin(int alg);
int  sc_hash_update(SC_HASH *h, const unsigned char *d, unsigned long n);
int  sc_hash_finish(SC_HASH *h, unsigned char *out);   /* frees h */
void sc_hash_abort(SC_HASH *h);
int  sc_hmac(int alg, const unsigned char *key, unsigned long klen,
             const unsigned char *d, unsigned long n, unsigned char *out);

/* Ephemeral key exchange.  pub_out: 32 bytes (X25519) or 65 (P-256). */
SC_KEX *sc_kex_new(int alg, unsigned char *pub_out, unsigned long *pub_len);
/* secret: 32 bytes (raw X coordinate / X25519 output) */
int  sc_kex_shared(SC_KEX *k, const unsigned char *peer, unsigned long plen,
                   unsigned char *secret, unsigned long *slen);
void sc_kex_free(SC_KEX *k);

/*
 * Verify a signature over data.  key/sig are the algorithm specific parts:
 *   ECDSA: key = Q (65 bytes), sig = r||s (64 bytes, each left padded)
 *   RSA:   key = n, e (big endian magnitudes), sig = s
 */
int  sc_verify_ecdsa(const unsigned char *q, unsigned long qlen,
                     const unsigned char *data, unsigned long dlen,
                     const unsigned char *rs64);
int  sc_verify_rsa(int sig_alg, const unsigned char *n, unsigned long nlen,
                   const unsigned char *e, unsigned long elen,
                   const unsigned char *data, unsigned long dlen,
                   const unsigned char *sig, unsigned long slen);

/*
 * User keys for publickey authentication.  Values are big endian
 * magnitudes (leading zeros allowed).  Signatures come back raw:
 * ECDSA r||s (64 bytes), RSA s (modulus length).
 */
typedef struct sc_privkey SC_PRIVKEY;
SC_PRIVKEY *sc_privkey_ecdsa(const unsigned char *d, unsigned long dlen);
SC_PRIVKEY *sc_privkey_rsa(const unsigned char *n, unsigned long nlen,
                           const unsigned char *e, unsigned long elen,
                           const unsigned char *d, unsigned long dlen,
                           const unsigned char *p, unsigned long plen,
                           const unsigned char *q, unsigned long qlen,
                           const unsigned char *iqmp, unsigned long iqlen);
int  sc_sign(SC_PRIVKEY *k, int sig_alg, const unsigned char *data,
             unsigned long dlen, unsigned char *sig, unsigned long *slen);
void sc_privkey_free(SC_PRIVKEY *k);

/* AES-GCM packet cipher, one per direction.  key 16 or 32 bytes, iv 12. */
SC_CIPHER *sc_gcm_new(const unsigned char *key, unsigned long klen,
                      const unsigned char *iv);
/* Encrypt/decrypt len bytes at buf in place (aad is the 4-byte length
 * field before it); tag is 16 bytes.  The invocation counter advances. */
int  sc_gcm_seal(SC_CIPHER *c, const unsigned char *aad, unsigned char *buf,
                 unsigned long len, unsigned char *tag);
int  sc_gcm_open(SC_CIPHER *c, const unsigned char *aad, unsigned char *buf,
                 unsigned long len, const unsigned char *tag);
void sc_cipher_free(SC_CIPHER *c);

/* base64 (known_hosts, fingerprints); return output length or -1 */
long sc_b64_encode(unsigned char *dst, unsigned long dlen,
                   const unsigned char *src, unsigned long slen);
long sc_b64_decode(unsigned char *dst, unsigned long dlen,
                   const unsigned char *src, unsigned long slen);

/* Clear memory in a way the compiler may not remove. */
void sc_wipe(void *p, unsigned long n);

#endif
