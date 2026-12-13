/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * keyfile.c - user private keys in OpenSSH's openssh-key-v1 format.
 *
 *   -----BEGIN OPENSSH PRIVATE KEY-----
 *   base64( "openssh-key-v1\0" string cipher, string kdf, string kdfopts,
 *           uint32 nkeys, string pubkey, string private-section )
 *
 * v1 reads unencrypted ECDSA P-256 and RSA keys.  Ed25519 and
 * passphrase-protected keys (bcrypt_pbkdf + aes256-ctr) are milestone 6.
 */

#include "sys.h"
#include "ssh.h"
#include "keyfile.h"
#include "plat/plat.h"

#define BEGIN_MARK "-----BEGIN OPENSSH PRIVATE KEY-----"
#define END_MARK   "-----END OPENSSH PRIVATE KEY-----"

void
key_free(struct ssh_key *k)
{
    if (k != NULL) {
        sc_privkey_free(k->priv);
        free(k->pub);
        free(k);
    }
}

/* base64 body between the markers, whitespace removed */
static unsigned char *
dearmor(const char *text, unsigned long *len)
{
    const char *b, *e;
    unsigned char *clean, *raw;
    unsigned long n, i;
    long r;

    b = strstr(text, BEGIN_MARK);
    if (b == NULL)
        return NULL;
    b += strlen(BEGIN_MARK);
    e = strstr(b, END_MARK);
    if (e == NULL)
        return NULL;
    clean = (unsigned char *)malloc((unsigned long)(e - b) + 1);
    if (clean == NULL)
        return NULL;
    n = 0;
    for (i = 0; b + i < e; i++) {
        if (b[i] != '\n' && b[i] != '\r' && b[i] != ' ' && b[i] != '\t')
            clean[n++] = (unsigned char)b[i];
    }
    raw = (unsigned char *)malloc(n);
    r = raw != NULL ? sc_b64_decode(raw, n, clean, n) : -1;
    free(clean);
    if (r < 0) {
        free(raw);
        return NULL;
    }
    *len = (unsigned long)r;
    return raw;
}

struct ssh_key *
key_load(const char *file, int quiet)
{
    const unsigned char *cipher, *kdf, *pub, *priv, *t, *v[6];
    unsigned long cl, kl, pl, prl, tl, vl[6], i;
    unsigned char *text, *raw;
    unsigned long tlen, rlen;
    struct ssh_key *k;
    struct rbuf r, s;

    text = plat_readfile(file, &tlen);
    if (text == NULL) {
        if (!quiet)
            ssh_errorf("ssh: cannot read key file %s", file);
        return NULL;
    }
    raw = dearmor((const char *)text, &rlen);
    sc_wipe(text, tlen);
    free(text);
    if (raw == NULL || rlen < 15 || memcmp(raw, "openssh-key-v1", 15) != 0) {
        ssh_errorf("ssh: %s is not an OpenSSH private key", file);
        free(raw);
        return NULL;
    }
    k = NULL;
    rb_init(&r, raw + 15, rlen - 15);
    cl = rb_string(&r, &cipher);
    kl = rb_string(&r, &kdf);
    rb_string(&r, &t);                         /* kdf options */
    if (rb_u32(&r) != 1)
        goto bad;
    pl = rb_string(&r, &pub);
    prl = rb_string(&r, &priv);
    if (r.err)
        goto bad;
    if (cl != 4 || memcmp(cipher, "none", 4) != 0
            || kl != 4 || memcmp(kdf, "none", 4) != 0) {
        ssh_errorf("ssh: %s is protected by a passphrase "
            "(not supported yet)", file);
        goto out;
    }
    rb_init(&s, priv, prl);
    if (rb_u32(&s) != rb_u32(&s))              /* check ints */
        goto bad;
    tl = rb_string(&s, &t);
    k = (struct ssh_key *)calloc(1, sizeof(*k));
    if (k == NULL)
        goto out;
    if (tl >= sizeof(k->type))
        goto bad;
    memcpy(k->type, t, tl);
    k->type[tl] = 0;
    if (strcmp(k->type, "ecdsa-sha2-nistp256") == 0) {
        rb_string(&s, &t);                     /* curve */
        rb_string(&s, &t);                     /* Q */
        vl[0] = rb_string(&s, &v[0]);          /* d */
        if (s.err)
            goto bad;
        k->priv = sc_privkey_ecdsa(v[0], vl[0]);
        k->rsa = 0;
    } else if (strcmp(k->type, "ssh-rsa") == 0) {
        for (i = 0; i < 6; i++)                /* n e d iqmp p q */
            vl[i] = rb_string(&s, &v[i]);
        if (s.err)
            goto bad;
        k->priv = sc_privkey_rsa(v[0], vl[0], v[1], vl[1], v[2], vl[2],
            v[4], vl[4], v[5], vl[5], v[3], vl[3]);
        k->rsa = 1;
    } else {
        ssh_errorf("ssh: %s: key type %s is not supported yet", file,
            k->type);
        goto fail;
    }
    if (k->priv == NULL) {
        ssh_errorf("ssh: %s: the key could not be loaded", file);
        goto fail;
    }
    k->pub = (unsigned char *)malloc(pl);
    if (k->pub == NULL)
        goto fail;
    memcpy(k->pub, pub, pl);
    k->publen = pl;
    goto out;
bad:
    ssh_errorf("ssh: %s: malformed private key", file);
fail:
    key_free(k);
    k = NULL;
out:
    sc_wipe(raw, rlen);
    free(raw);
    return k;
}
