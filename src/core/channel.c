/*
 * channel.c - connection protocol (RFC 4254): one session channel.
 *
 * Flow control: we grant the server SSH_WINDOW bytes and top the window
 * up once half is used.  Data is consumed when plat_output() returns, so
 * a slow console holds the server back instead of us buffering.
 */

#include "sys.h"
#include "ssh.h"
#include "../plat/plat.h"

#define OUR_CHANNEL 0

static int
send_simple(struct ssh *s, int type)
{
    unsigned char m[5];

    m[0] = (unsigned char)type;
    put_u32(m + 1, s->ch_remote);
    return ssh_send_packet(s, m, 5);
}

static int
consume_window(struct ssh *s, unsigned long n)
{
    unsigned char m[9];

    s->ch_lwin = n > s->ch_lwin ? 0 : s->ch_lwin - n;
    if (s->ch_lwin < SSH_WINDOW / 2 && !s->ch_closed) {
        m[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
        put_u32(m + 1, s->ch_remote);
        put_u32(m + 5, SSH_WINDOW - s->ch_lwin);
        s->ch_lwin = SSH_WINDOW;
        return ssh_send_packet(s, m, 9);
    }
    return SSH_OK;
}

/* handle the current packet; returns SSH_OK or a negative error */
int
ssh_channel_dispatch(struct ssh *s)
{
    const unsigned char *d, *t;
    unsigned long n, tl, code;
    struct rbuf r;
    unsigned char m[1];
    int want;

    rb_init(&r, s->pay + 1, s->paylen - 1);
    switch (s->pay[0]) {
    case SSH_MSG_GLOBAL_REQUEST:
        rb_string(&r, &t);
        want = rb_u8(&r);
        if (want) {
            m[0] = SSH_MSG_REQUEST_FAILURE;
            return ssh_send_packet(s, m, 1);
        }
        return SSH_OK;
    case SSH_MSG_REQUEST_SUCCESS:
    case SSH_MSG_REQUEST_FAILURE:
    case SSH_MSG_CHANNEL_SUCCESS:
    case SSH_MSG_CHANNEL_FAILURE:
        return SSH_OK;
    case SSH_MSG_CHANNEL_OPEN:
        /* we accept no channels from the server (no forwarding) */
        {
            struct sbuf b;
            unsigned long sender;

            rb_string(&r, &t);
            sender = rb_u32(&r);
            sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
            sb_u8(&b, SSH_MSG_CHANNEL_OPEN_FAILURE);
            sb_u32(&b, sender);
            sb_u32(&b, 1);                    /* administratively prohibited */
            sb_cstr(&b, "not supported");
            sb_cstr(&b, "");
            return ssh_send_packet(s, b.p, b.len);
        }
    }

    if (s->pay[0] < SSH_MSG_CHANNEL_OPEN_CONFIRMATION
            || s->pay[0] > SSH_MSG_CHANNEL_FAILURE)
        return ssh_unimplemented(s);
    if (rb_u32(&r) != OUR_CHANNEL || r.err)
        return SSH_ERR_PROTO;

    switch (s->pay[0]) {
    case SSH_MSG_CHANNEL_WINDOW_ADJUST:
        n = rb_u32(&r);
        s->ch_rwin += n;
        if (s->ch_rwin < n)
            s->ch_rwin = 0xFFFFFFFFUL;
        return SSH_OK;
    case SSH_MSG_CHANNEL_DATA:
        n = rb_string(&r, &d);
        if (r.err)
            return SSH_ERR_PROTO;
        plat_output(0, d, n);
        return consume_window(s, n);
    case SSH_MSG_CHANNEL_EXTENDED_DATA:
        code = rb_u32(&r);
        n = rb_string(&r, &d);
        if (r.err)
            return SSH_ERR_PROTO;
        plat_output(code == 1 ? 1 : 0, d, n);
        return consume_window(s, n);
    case SSH_MSG_CHANNEL_EOF:
        s->ch_eof_rcvd = 1;
        return SSH_OK;
    case SSH_MSG_CHANNEL_CLOSE:
        if (!s->ch_closed) {
            s->ch_closed = 1;
            return send_simple(s, SSH_MSG_CHANNEL_CLOSE);
        }
        return SSH_OK;
    case SSH_MSG_CHANNEL_REQUEST:
        tl = rb_string(&r, &t);
        want = rb_u8(&r);
        if (r.err)
            return SSH_ERR_PROTO;
        if (tl == 11 && memcmp(t, "exit-status", 11) == 0) {
            s->exit_status = (long)rb_u32(&r);
        } else if (tl == 11 && memcmp(t, "exit-signal", 11) == 0) {
            n = rb_string(&r, &d);
            ssh_errorf("Remote command killed by signal %.*s",
                (int)(n > 32 ? 32 : n), d);
            s->exit_status = 255;
        }
        if (want)
            return send_simple(s, SSH_MSG_CHANNEL_FAILURE);
        return SSH_OK;
    }
    return SSH_OK;
}

/* wait for the reply to a channel request we sent with want-reply */
static int
request_reply(struct ssh *s)
{
    int rc;

    for (;;) {
        rc = ssh_read_packet(s);
        if (rc != SSH_OK)
            return rc;
        if (s->pay[0] == SSH_MSG_CHANNEL_SUCCESS)
            return 1;
        if (s->pay[0] == SSH_MSG_CHANNEL_FAILURE)
            return 0;
        rc = ssh_channel_dispatch(s);
        if (rc != SSH_OK)
            return rc;
        if (s->ch_closed)
            return SSH_ERR_CLOSED;
    }
}

static void
begin_request(struct ssh *s, struct sbuf *b, const char *type, int want)
{
    sb_init(b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(b, SSH_MSG_CHANNEL_REQUEST);
    sb_u32(b, s->ch_remote);
    sb_cstr(b, type);
    sb_u8(b, want);
}

int
ssh_session_open(struct ssh *s, const char *term, unsigned long cols,
                 unsigned long rows, const char *cmd)
{
    struct sbuf b;
    struct rbuf r;
    int rc;

    sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(&b, SSH_MSG_CHANNEL_OPEN);
    sb_cstr(&b, "session");
    sb_u32(&b, OUR_CHANNEL);
    sb_u32(&b, SSH_WINDOW);
    sb_u32(&b, SSH_CHAN_MAXPKT);
    rc = ssh_send_packet(s, b.p, b.len);
    if (rc != SSH_OK)
        return rc;
    for (;;) {
        rc = ssh_read_packet(s);
        if (rc != SSH_OK)
            return rc;
        if (s->pay[0] == SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
            break;
        if (s->pay[0] == SSH_MSG_CHANNEL_OPEN_FAILURE) {
            ssh_errorf("ssh: the server refused a session channel");
            return SSH_ERR_PROTO;
        }
        rc = ssh_channel_dispatch(s);
        if (rc != SSH_OK)
            return rc;
    }
    rb_init(&r, s->pay + 1, s->paylen - 1);
    rb_u32(&r);                               /* our channel */
    s->ch_remote = rb_u32(&r);
    s->ch_rwin = rb_u32(&r);
    s->ch_rmax = rb_u32(&r);
    if (r.err)
        return SSH_ERR_PROTO;
    if (s->ch_rmax > SSH_PAYLOAD_MAX - 64)
        s->ch_rmax = SSH_PAYLOAD_MAX - 64;
    s->ch_lwin = SSH_WINDOW;
    s->ch_open = 1;

    if (term != NULL) {
        begin_request(s, &b, "pty-req", 1);
        sb_cstr(&b, term);
        sb_u32(&b, cols);
        sb_u32(&b, rows);
        sb_u32(&b, 0);
        sb_u32(&b, 0);
        /* terminal modes: VERASE = DEL, then TTY_OP_END */
        sb_u32(&b, 6);
        sb_u8(&b, 3);
        sb_u32(&b, 127);
        sb_u8(&b, 0);
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc == SSH_OK)
            rc = request_reply(s);
        if (rc < 0)
            return rc;
        if (rc == 0)
            ssh_errorf("ssh: the server refused a terminal (pty-req)");
    }

    if (cmd != NULL) {
        begin_request(s, &b, "exec", 1);
        sb_cstr(&b, cmd);
    } else {
        begin_request(s, &b, "shell", 1);
    }
    rc = ssh_send_packet(s, b.p, b.len);
    if (rc == SSH_OK)
        rc = request_reply(s);
    if (rc < 0)
        return rc;
    if (rc == 0) {
        ssh_errorf("ssh: the server refused to start %s",
            cmd != NULL ? "the command" : "a shell");
        return SSH_ERR_PROTO;
    }
    return SSH_OK;
}

int
ssh_channel_send(struct ssh *s, const unsigned char *p, unsigned long n)
{
    unsigned long chunk;
    struct sbuf b;
    int rc;

    while (n > 0) {
        if (s->ch_closed)
            return SSH_ERR_CLOSED;
        chunk = n;
        if (chunk > s->ch_rwin)
            chunk = s->ch_rwin;
        if (chunk > s->ch_rmax)
            chunk = s->ch_rmax;
        if (chunk == 0) {
            /* window full: wait for WINDOW_ADJUST */
            rc = ssh_pump(s, 1);
            if (rc != SSH_OK)
                return rc;
            continue;
        }
        sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
        sb_u8(&b, SSH_MSG_CHANNEL_DATA);
        sb_u32(&b, s->ch_remote);
        sb_string(&b, p, chunk);
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        s->ch_rwin -= chunk;
        p += chunk;
        n -= chunk;
    }
    return SSH_OK;
}

int
ssh_channel_eof(struct ssh *s)
{
    return send_simple(s, SSH_MSG_CHANNEL_EOF);
}

int
ssh_window_change(struct ssh *s, unsigned long cols, unsigned long rows)
{
    struct sbuf b;

    begin_request(s, &b, "window-change", 0);
    sb_u32(&b, cols);
    sb_u32(&b, rows);
    sb_u32(&b, 0);
    sb_u32(&b, 0);
    return ssh_send_packet(s, b.p, b.len);
}

int
ssh_pump(struct ssh *s, int block)
{
    int r, got;

    if (!block) {
        r = ssh_fill(s);
        if (r != SSH_OK)
            return r;
    }
    got = 0;
    for (;;) {
        r = ssh_next_packet(s, block && !got);
        if (r < 0)
            return r;
        if (r == 0)
            break;
        got = 1;
        r = ssh_channel_dispatch(s);
        if (r != SSH_OK)
            return r;
        if (s->ch_closed)
            return SSH_ERR_CLOSED;
    }
    return s->ch_closed ? SSH_ERR_CLOSED : SSH_OK;
}
