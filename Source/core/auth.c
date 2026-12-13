/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * auth.c - user authentication (RFC 4252, RFC 4256).
 *
 * Order: "none" (to learn the allowed methods), then publickey, then
 * password when the caller supplied one, then keyboard-interactive.
 * (GUI clients collect the password first; kbd-interactive banners
 * otherwise steal the next USERAUTH packet if Process() polls.)
 * ssh_auth_step is non-blocking; ssh_auth is the blocking wrapper.
 */

#include "sys.h"
#include "ssh.h"
#include "keyfile.h"
#include "plat/plat.h"

#define AUTH_TRIES 3

static void
show_banner(struct ssh *s)
{
    struct rbuf r;
    const unsigned char *m;
    unsigned long n;

    rb_init(&r, s->pay + 1, s->paylen - 1);
    n = rb_string(&r, &m);
    if (!r.err && n > 0)
        ssh_hook_output(s, 1, m, n);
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

static int
has_method(struct ssh *s, const char *m)
{
    return namelist_has((const unsigned char *)s->methods,
        strlen(s->methods), m);
}

/*
 * Poll for an auth outcome.  Returns 1 success, 0 failure (methods
 * updated), SSH_MSG_USERAUTH_INFO_REQUEST, WOULDBLOCK, or an error.
 */
static int
auth_reply_nb(struct ssh *s)
{
    struct rbuf r;
    int rc;

    for (;;) {
        rc = ssh_poll_packet(s);
        if (rc < 0)
            return rc;
        if (rc == 0) {
            rc = ssh_fill(s);
            if (rc == SSH_ERR_WOULDBLOCK)
                return SSH_ERR_WOULDBLOCK;
            if (rc != SSH_OK)
                return rc;
            continue;
        }
        switch (s->pay[0]) {
        case SSH_MSG_IGNORE:
        case SSH_MSG_DEBUG:
        case SSH_MSG_EXT_INFO:
        case SSH_MSG_UNIMPLEMENTED:
            continue;
        case SSH_MSG_USERAUTH_BANNER:
            show_banner(s);
            continue;
        case SSH_MSG_USERAUTH_SUCCESS:
            return 1;
        case SSH_MSG_USERAUTH_FAILURE:
            rb_init(&r, s->pay + 1, s->paylen - 1);
            rb_cstr(&r, s->methods, sizeof(s->methods));
            ssh_logf(s, "ssh: authentication methods: %s", s->methods);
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
send_publickey(struct ssh *s, struct ssh_key *k)
{
    unsigned char raw[1024];
    unsigned long rl, sigstart;
    const char *alg;
    struct sbuf b, sig, inner;
    unsigned char *signbuf;
    unsigned char innerbuf[80];

    alg = k->rsa ? "rsa-sha2-512" : k->type;
    begin_request(s, &b, "publickey");
    sb_u8(&b, 1);
    sb_cstr(&b, alg);
    sb_string(&b, k->pub, k->publen);
    if (b.err)
        return SSH_ERR;
    /* sign into outq scratch only when empty; else use a stack copy path
     * via obuf after the request is complete in tbuf */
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
    return ssh_send_packet(s, b.p, b.len);
}

static int
send_password(struct ssh *s, const char *pw)
{
    struct sbuf b;
    int rc;

    begin_request(s, &b, "password");
    sb_u8(&b, 0);
    sb_cstr(&b, pw);
    rc = ssh_send_packet(s, b.p, b.len);
    sc_wipe(s->tbuf, b.len);
    return rc;
}

static int
send_kbd_start(struct ssh *s)
{
    struct sbuf b;

    begin_request(s, &b, "keyboard-interactive");
    sb_cstr(&b, "");
    sb_cstr(&b, "");
    return ssh_send_packet(s, b.p, b.len);
}

static int
kbd_answer(struct ssh *s)
{
    char name[128], instr[256], prompt[256], answer[256];
    const unsigned char *lang;
    unsigned long count, i;
    struct sbuf b;
    struct rbuf r;
    int echo;
    long n;

    rb_init(&r, s->pay + 1, s->paylen - 1);
    rb_cstr(&r, name, sizeof(name));
    rb_cstr(&r, instr, sizeof(instr));
    rb_string(&r, &lang);
    count = rb_u32(&r);
    if (r.err || count > 16)
        return SSH_ERR_PROTO;
    if (name[0]) {
        ssh_hook_output(s, 1, (const unsigned char *)name, strlen(name));
        ssh_hook_output(s, 1, (const unsigned char *)"\n", 1);
    }
    if (instr[0]) {
        ssh_hook_output(s, 1, (const unsigned char *)instr, strlen(instr));
        ssh_hook_output(s, 1, (const unsigned char *)"\n", 1);
    }
    sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(&b, SSH_MSG_USERAUTH_INFO_RESPONSE);
    sb_u32(&b, count);
    for (i = 0; i < count; i++) {
        rb_cstr(&r, prompt, sizeof(prompt));
        echo = rb_u8(&r);
        if (r.err)
            return SSH_ERR_PROTO;
        if (s->auth_have_password && !s->auth_used_pw && !echo) {
            strncpy(answer, s->auth_password, sizeof(answer) - 1);
            answer[sizeof(answer) - 1] = 0;
            s->auth_used_pw = 1;
            n = (long)strlen(answer);
        } else {
            n = ssh_hook_prompt(s, prompt, answer, sizeof(answer), echo);
            if (n < 0)
                return SSH_ERR_AUTH;
        }
        sb_string(&b, answer, (unsigned long)n);
        sc_wipe(answer, sizeof(answer));
    }
    if (b.err)
        return SSH_ERR;
    n = ssh_send_packet(s, b.p, b.len);
    sc_wipe(s->tbuf, b.len);
    return (int)n;
}

int
ssh_auth_start(struct ssh *s, const char *user, const char *password,
               struct ssh_key **keys, int nkeys)
{
    strncpy(s->user, user, sizeof(s->user) - 1);
    s->user[sizeof(s->user) - 1] = 0;
    s->auth_password[0] = 0;
    s->auth_have_password = 0;
    if (password != NULL) {
        strncpy(s->auth_password, password, sizeof(s->auth_password) - 1);
        s->auth_password[sizeof(s->auth_password) - 1] = 0;
        s->auth_have_password = 1;
    }
    s->auth_keys = keys;
    s->auth_nkeys = nkeys;
    s->auth_key_i = 0;
    s->auth_tries = 0;
    s->auth_used_pw = 0;
    s->methods[0] = 0;
    s->auth_state = SSH_AS_SERVICE;
    return SSH_OK;
}

int
ssh_auth_step(struct ssh *s)
{
    struct sbuf b;
    char pw[256], prompt[400];
    int rc;
    long n;

    rc = ssh_flush(s);
    if (rc == SSH_ERR_WOULDBLOCK)
        return SSH_ERR_WOULDBLOCK;
    if (rc != SSH_OK)
        return rc;

    switch (s->auth_state) {
    case SSH_AS_SERVICE:
        sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
        sb_u8(&b, SSH_MSG_SERVICE_REQUEST);
        sb_cstr(&b, "ssh-userauth");
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        s->auth_state = SSH_AS_WAIT_SERVICE;
        /* fall through */
    case SSH_AS_WAIT_SERVICE:
        for (;;) {
            rc = ssh_poll_packet(s);
            if (rc < 0)
                return rc;
            if (rc == 0) {
                rc = ssh_fill(s);
                if (rc == SSH_ERR_WOULDBLOCK)
                    return SSH_ERR_WOULDBLOCK;
                if (rc != SSH_OK)
                    return rc;
                continue;
            }
            if (s->pay[0] == SSH_MSG_IGNORE || s->pay[0] == SSH_MSG_DEBUG
                    || s->pay[0] == SSH_MSG_EXT_INFO)
                continue;
            if (s->pay[0] != SSH_MSG_SERVICE_ACCEPT) {
                ssh_errorf("ssh: service ssh-userauth refused");
                return SSH_ERR_PROTO;
            }
            break;
        }
        s->auth_state = SSH_AS_NONE;
        /* fall through */
    case SSH_AS_NONE:
        begin_request(s, &b, "none");
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        s->auth_state = SSH_AS_WAIT_NONE;
        /* fall through */
    case SSH_AS_WAIT_NONE:
        rc = auth_reply_nb(s);
        if (rc == SSH_ERR_WOULDBLOCK)
            return SSH_ERR_WOULDBLOCK;
        if (rc == 1) {
            s->auth_state = SSH_AS_DONE;
            return SSH_OK;
        }
        if (rc == SSH_MSG_USERAUTH_INFO_REQUEST) {
            s->auth_state = SSH_AS_KBD_REPLY;
            return ssh_auth_step(s);
        }
        if (rc < 0)
            return rc;
        s->auth_state = SSH_AS_PUBKEY;
        /* fall through */
    case SSH_AS_PUBKEY:
        if (!has_method(s, "publickey") || s->auth_key_i >= s->auth_nkeys) {
            s->auth_tries = 0;
            if (s->auth_have_password && has_method(s, "password"))
                s->auth_state = SSH_AS_PASSWORD;
            else
                s->auth_state = SSH_AS_KBD;
            return ssh_auth_step(s);
        }
        rc = send_publickey(s, s->auth_keys[s->auth_key_i]);
        if (rc != SSH_OK)
            return rc;
        s->auth_state = SSH_AS_WAIT_PUBKEY;
        /* fall through */
    case SSH_AS_WAIT_PUBKEY:
        rc = auth_reply_nb(s);
        if (rc == SSH_ERR_WOULDBLOCK)
            return SSH_ERR_WOULDBLOCK;
        if (rc == 1) {
            s->auth_state = SSH_AS_DONE;
            return SSH_OK;
        }
        if (rc == SSH_MSG_USERAUTH_INFO_REQUEST) {
            s->auth_state = SSH_AS_KBD_REPLY;
            return ssh_auth_step(s);
        }
        if (rc < 0)
            return rc;
        s->auth_key_i++;
        s->auth_state = SSH_AS_PUBKEY;
        return ssh_auth_step(s);

    case SSH_AS_KBD:
        if (!has_method(s, "keyboard-interactive")
                || s->auth_tries >= AUTH_TRIES) {
            if (has_method(s, "password") && !s->auth_used_pw) {
                s->auth_state = SSH_AS_PASSWORD;
                s->auth_tries = 0;
                return ssh_auth_step(s);
            }
            ssh_errorf("%s@%s: Permission denied (%s).", s->user, s->host,
                s->methods);
            return SSH_ERR_AUTH;
        }
        rc = send_kbd_start(s);
        if (rc != SSH_OK)
            return rc;
        s->auth_state = SSH_AS_WAIT_KBD;
        /* fall through */
    case SSH_AS_WAIT_KBD:
        rc = auth_reply_nb(s);
        if (rc == SSH_ERR_WOULDBLOCK)
            return SSH_ERR_WOULDBLOCK;
        if (rc == 1) {
            s->auth_state = SSH_AS_DONE;
            return SSH_OK;
        }
        if (rc < 0)
            return rc;
        if (rc == 0) {
            s->auth_tries++;
            ssh_hook_log(s, "Permission denied, please try again.\n");
            s->auth_state = SSH_AS_KBD;
            return ssh_auth_step(s);
        }
        /* INFO_REQUEST */
        s->auth_state = SSH_AS_KBD_REPLY;
        /* fall through */
    case SSH_AS_KBD_REPLY:
        rc = kbd_answer(s);
        if (rc != SSH_OK)
            return rc;
        s->auth_state = SSH_AS_WAIT_KBD;
        return ssh_auth_step(s);

    case SSH_AS_PASSWORD:
        if (!has_method(s, "password") || s->auth_tries >= AUTH_TRIES) {
            s->auth_tries = 0;
            if (has_method(s, "keyboard-interactive")) {
                s->auth_state = SSH_AS_KBD;
                s->auth_used_pw = 0;
                return ssh_auth_step(s);
            }
            ssh_errorf("%s@%s: Permission denied (%s).", s->user, s->host,
                s->methods);
            return SSH_ERR_AUTH;
        }
        if (s->auth_have_password && !s->auth_used_pw) {
            strncpy(pw, s->auth_password, sizeof(pw) - 1);
            pw[sizeof(pw) - 1] = 0;
            s->auth_used_pw = 1;
        } else {
            snprintf(prompt, sizeof(prompt), "%s@%s's password: ",
                s->user, s->host);
            n = ssh_hook_prompt(s, prompt, pw, sizeof(pw), 0);
            if (n < 0)
                return SSH_ERR_AUTH;
        }
        rc = send_password(s, pw);
        sc_wipe(pw, sizeof(pw));
        if (rc != SSH_OK)
            return rc;
        s->auth_state = SSH_AS_WAIT_PASSWORD;
        /* fall through */
    case SSH_AS_WAIT_PASSWORD:
        rc = auth_reply_nb(s);
        if (rc == SSH_ERR_WOULDBLOCK)
            return SSH_ERR_WOULDBLOCK;
        if (rc == 1) {
            s->auth_state = SSH_AS_DONE;
            return SSH_OK;
        }
        if (rc == SSH_MSG_USERAUTH_INFO_REQUEST) {
            s->auth_state = SSH_AS_KBD_REPLY;
            return ssh_auth_step(s);
        }
        if (rc < 0)
            return rc;
        s->auth_tries++;
        ssh_hook_log(s, "Permission denied, please try again.\n");
        s->auth_state = SSH_AS_PASSWORD;
        return ssh_auth_step(s);

    case SSH_AS_DONE:
        return SSH_OK;
    default:
        return SSH_ERR;
    }
}

int
ssh_auth(struct ssh *s, const char *user, const char *password,
         struct ssh_key **keys, int nkeys)
{
    int r;

    r = ssh_auth_start(s, user, password, keys, nkeys);
    if (r != SSH_OK)
        return r;
    for (;;) {
        r = ssh_auth_step(s);
        if (r == SSH_OK && s->auth_state == SSH_AS_DONE) {
            sc_wipe(s->auth_password, sizeof(s->auth_password));
            return SSH_OK;
        }
        if (r != SSH_ERR_WOULDBLOCK) {
            sc_wipe(s->auth_password, sizeof(s->auth_password));
            return r;
        }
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
