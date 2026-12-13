/*
 * auth.c - user authentication (RFC 4252, RFC 4256).
 *
 * Order: "none" (to learn the allowed methods), then keyboard-interactive,
 * then password.  Many servers disable plain password but accept
 * keyboard-interactive, which asks the same question.
 */

#include "sys.h"
#include "ssh.h"
#include "keyfile.h"
#include "../plat/plat.h"

#define AUTH_TRIES 3

static char methods[256];

static void
show_banner(struct ssh *s)
{
    struct rbuf r;
    const unsigned char *m;
    unsigned long n;

    rb_init(&r, s->pay + 1, s->paylen - 1);
    n = rb_string(&r, &m);
    if (!r.err && n > 0)
        plat_output(1, m, n);
}

static void
begin_request(struct ssh *s, struct sbuf *b, const char *method)
{
    sb_init(b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(b, SSH_MSG_USERAUTH_REQUEST);
    sb_cstr(b, s->user);
    sb_cstr(b, "ssh-connection");
    sb_cstr(b, method);
}

/*
 * Wait for the outcome of a request.  Returns 1 on success, 0 on failure
 * (methods[] updated), SSH_MSG_USERAUTH_INFO_REQUEST for a k-i question,
 * or a negative error.
 */
static int
auth_reply(struct ssh *s)
{
    struct rbuf r;
    int rc;

    for (;;) {
        rc = ssh_read_packet(s);
        if (rc != SSH_OK)
            return rc;
        switch (s->pay[0]) {
        case SSH_MSG_USERAUTH_BANNER:
            show_banner(s);
            continue;
        case SSH_MSG_USERAUTH_SUCCESS:
            return 1;
        case SSH_MSG_USERAUTH_FAILURE:
            rb_init(&r, s->pay + 1, s->paylen - 1);
            rb_cstr(&r, methods, sizeof(methods));
            ssh_logf(s, "ssh: authentication methods: %s", methods);
            return 0;
        case SSH_MSG_USERAUTH_INFO_REQUEST:
            return SSH_MSG_USERAUTH_INFO_REQUEST;
        }
        ssh_errorf("ssh: unexpected message %d during authentication",
            s->pay[0]);
        return SSH_ERR_PROTO;
    }
}

static int
has_method(const char *m)
{
    return namelist_has((const unsigned char *)methods, strlen(methods), m);
}

/* RFC 4256: answer each prompt; "Password:" style prompts use a given
 * password once */
static int
kbd_interactive(struct ssh *s, const char *password, int *used_pw)
{
    char name[128], instr[256], prompt[256], answer[256];
    const unsigned char *lang;
    unsigned long count, i;
    struct sbuf b;
    struct rbuf r;
    int echo, rc;
    long n;

    begin_request(s, &b, "keyboard-interactive");
    sb_cstr(&b, "");                 /* language */
    sb_cstr(&b, "");                 /* submethods */
    rc = ssh_send_packet(s, b.p, b.len);
    if (rc != SSH_OK)
        return rc;
    for (;;) {
        rc = auth_reply(s);
        if (rc != SSH_MSG_USERAUTH_INFO_REQUEST)
            return rc;
        rb_init(&r, s->pay + 1, s->paylen - 1);
        rb_cstr(&r, name, sizeof(name));
        rb_cstr(&r, instr, sizeof(instr));
        rb_string(&r, &lang);
        count = rb_u32(&r);
        if (r.err || count > 16)
            return SSH_ERR_PROTO;
        if (name[0]) {
            plat_output(1, (const unsigned char *)name, strlen(name));
            plat_output(1, (const unsigned char *)"\n", 1);
        }
        if (instr[0]) {
            plat_output(1, (const unsigned char *)instr, strlen(instr));
            plat_output(1, (const unsigned char *)"\n", 1);
        }
        /* the request stays in ibuf while the response is built in tbuf */
        sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
        sb_u8(&b, SSH_MSG_USERAUTH_INFO_RESPONSE);
        sb_u32(&b, count);
        for (i = 0; i < count; i++) {
            rb_cstr(&r, prompt, sizeof(prompt));
            echo = rb_u8(&r);
            if (r.err)
                return SSH_ERR_PROTO;
            if (password != NULL && !*used_pw && !echo) {
                strncpy(answer, password, sizeof(answer) - 1);
                answer[sizeof(answer) - 1] = 0;
                *used_pw = 1;
                n = (long)strlen(answer);
            } else {
                n = plat_prompt(prompt, answer, sizeof(answer), echo);
                if (n < 0)
                    return SSH_ERR_AUTH;
            }
            sb_string(&b, answer, (unsigned long)n);
            sc_wipe(answer, sizeof(answer));
        }
        if (b.err)
            return SSH_ERR;
        rc = ssh_send_packet(s, b.p, b.len);
        sc_wipe(s->tbuf, b.len);
        if (rc != SSH_OK)
            return rc;
    }
}

static int
password_auth(struct ssh *s, const char *pw)
{
    struct sbuf b;
    int rc;

    begin_request(s, &b, "password");
    sb_u8(&b, 0);
    sb_cstr(&b, pw);
    rc = ssh_send_packet(s, b.p, b.len);
    sc_wipe(s->tbuf, b.len);
    if (rc != SSH_OK)
        return rc;
    rc = auth_reply(s);
    if (rc == SSH_MSG_USERAUTH_INFO_REQUEST)
        return 0;        /* SSH_MSG_USERAUTH_PASSWD_CHANGEREQ: not supported */
    return rc;
}

/*
 * RFC 4252 section 7: sign
 *   string session_id, byte 50, string user, string service,
 *   string "publickey", bool TRUE, string alg, string key
 * and send the same fields (without the session id) plus the signature.
 */
static int
publickey_auth(struct ssh *s, struct ssh_key *k)
{
    unsigned char raw[1024];
    unsigned long rl, sigstart;
    const char *alg;
    struct sbuf b, sig, inner;
    unsigned char *signbuf;
    unsigned char innerbuf[80];
    int rc;

    alg = k->rsa ? "rsa-sha2-512" : k->type;
    begin_request(s, &b, "publickey");
    sb_u8(&b, 1);
    sb_cstr(&b, alg);
    sb_string(&b, k->pub, k->publen);
    if (b.err)
        return SSH_ERR;
    /* data to sign: session id string, then the request so far */
    signbuf = s->obuf;
    sb_init(&sig, signbuf, SSH_PAYLOAD_MAX);
    sb_string(&sig, s->session_id, s->sid_len);
    sb_bytes(&sig, b.p, b.len);
    if (sig.err)
        return SSH_ERR;
    rl = sizeof(raw);
    if (sc_sign(k->priv, k->rsa ? SC_SIG_RSA_SHA512 : SC_SIG_ECDSA_P256,
            sig.p, sig.len, raw, &rl) != 0) {
        ssh_errorf("ssh: signing with the %s key failed", k->type);
        return SSH_ERR;
    }
    /* signature blob: string alg, string sig (ECDSA: mpint r, mpint s) */
    sigstart = b.len;
    sb_u32(&b, 0);
    sb_cstr(&b, alg);
    if (k->rsa) {
        sb_string(&b, raw, rl);
    } else {
        sb_init(&inner, innerbuf, sizeof(innerbuf));
        sb_mpint(&inner, raw, 32);
        sb_mpint(&inner, raw + 32, 32);
        sb_string(&b, inner.p, inner.len);
    }
    if (b.err)
        return SSH_ERR;
    put_u32(b.p + sigstart, b.len - sigstart - 4);
    ssh_logf(s, "ssh: trying publickey %s", k->type);
    rc = ssh_send_packet(s, b.p, b.len);
    if (rc != SSH_OK)
        return rc;
    rc = auth_reply(s);
    if (rc == SSH_MSG_USERAUTH_INFO_REQUEST)    /* PK_OK: not expected */
        return SSH_ERR_PROTO;
    return rc;
}

int
ssh_auth(struct ssh *s, const char *user, const char *password,
         struct ssh_key **keys, int nkeys)
{
    int i;
    char pw[256], prompt[400];
    struct sbuf b;
    int rc, tries, used_pw;
    long n;

    strncpy(s->user, user, sizeof(s->user) - 1);
    s->user[sizeof(s->user) - 1] = 0;

    rc = ssh_service_request(s, "ssh-userauth");
    if (rc != SSH_OK)
        return rc;

    begin_request(s, &b, "none");
    rc = ssh_send_packet(s, b.p, b.len);
    if (rc != SSH_OK)
        return rc;
    rc = auth_reply(s);
    if (rc == 1)
        return SSH_OK;
    if (rc < 0)
        return rc;

    if (has_method("publickey")) {
        for (i = 0; i < nkeys; i++) {
            rc = publickey_auth(s, keys[i]);
            if (rc == 1)
                return SSH_OK;
            if (rc < 0)
                return rc;
        }
    }
    used_pw = 0;
    if (has_method("keyboard-interactive")) {
        for (tries = 0; tries < AUTH_TRIES; tries++) {
            rc = kbd_interactive(s, password, &used_pw);
            if (rc == 1)
                return SSH_OK;
            if (rc < 0)
                return rc;
            if (!has_method("keyboard-interactive"))
                break;
            plat_log("Permission denied, please try again.\n");
        }
    }
    if (has_method("password")) {
        for (tries = 0; tries < AUTH_TRIES; tries++) {
            if (password != NULL && !used_pw) {
                strncpy(pw, password, sizeof(pw) - 1);
                pw[sizeof(pw) - 1] = 0;
                used_pw = 1;
            } else {
                snprintf(prompt, sizeof(prompt), "%s@%s's password: ",
                    s->user, s->host);
                n = plat_prompt(prompt, pw, sizeof(pw), 0);
                if (n < 0)
                    return SSH_ERR_AUTH;
            }
            rc = password_auth(s, pw);
            sc_wipe(pw, sizeof(pw));
            if (rc == 1)
                return SSH_OK;
            if (rc < 0)
                return rc;
            plat_log("Permission denied, please try again.\n");
        }
    }
    ssh_errorf("%s@%s: Permission denied (%s).", s->user, s->host, methods);
    return SSH_ERR_AUTH;
}
