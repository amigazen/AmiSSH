/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * channel.c - connection protocol (RFC 4254): multi-channel table.
 *
 * Incoming data is stored in per-channel receive buffers.  The local
 * window equals the free buffer space, so a slow reader holds the server
 * back.  ssh_channel_open_step is the non-blocking open machine;
 * ssh_session_open is the blocking wrapper used by the static client.
 */

#include "sys.h"
#include "ssh.h"
#include "plat/plat.h"

static struct ssh_channel *
primary_channel(struct ssh *s)
{
    int i;

    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        if (s->chans[i].in_use && s->chans[i].open)
            return &s->chans[i];
    }
    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        if (s->chans[i].in_use)
            return &s->chans[i];
    }
    return NULL;
}

struct ssh_channel *
ssh_channel_by_local(struct ssh *s, unsigned long id)
{
    int i;

    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        if (s->chans[i].in_use && s->chans[i].local_id == id)
            return &s->chans[i];
    }
    return NULL;
}

struct ssh_channel *
ssh_channel_alloc(struct ssh *s)
{
    struct ssh_channel *ch;
    int i;

    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        if (!s->chans[i].in_use) {
            ch = &s->chans[i];
            memset(ch, 0, sizeof(*ch));
            ch->in_use = 1;
            ch->local_id = s->next_chan_id++;
            ch->exit_status = -1;
            ch->rx_size = SSH_CHAN_RX;
            ch->ex_size = SSH_CHAN_RX;
            ch->rx = (unsigned char *)malloc(ch->rx_size);
            ch->ex = (unsigned char *)malloc(ch->ex_size);
            if (ch->rx == NULL || ch->ex == NULL) {
                free(ch->rx);
                free(ch->ex);
                ch->rx = NULL;
                ch->ex = NULL;
                ch->in_use = 0;
                return NULL;
            }
            return ch;
        }
    }
    return NULL;
}

static int
send_simple_ch(struct ssh *s, struct ssh_channel *ch, int type)
{
    unsigned char m[5];

    m[0] = (unsigned char)type;
    put_u32(m + 1, ch->remote_id);
    return ssh_send_packet(s, m, 5);
}

static int
rx_append(struct ssh_channel *ch, int ext, const unsigned char *d,
          unsigned long n)
{
    unsigned char *buf;
    unsigned long *len;
    unsigned long size;

    if (ext) {
        buf = ch->ex;
        len = &ch->ex_len;
        size = ch->ex_size;
    } else {
        buf = ch->rx;
        len = &ch->rx_len;
        size = ch->rx_size;
    }
    if (*len + n > size)
        return SSH_ERR_PROTO;
    memcpy(buf + *len, d, n);
    *len += n;
    return SSH_OK;
}

static int
consume_window(struct ssh *s, struct ssh_channel *ch, unsigned long n)
{
    unsigned char m[9];
    unsigned long free_rx;

    ch->lwin = n > ch->lwin ? 0 : ch->lwin - n;
    free_rx = ch->rx_size - ch->rx_len;
    if (ch->ex_size - ch->ex_len < free_rx)
        free_rx = ch->ex_size - ch->ex_len;
    if (ch->lwin < free_rx / 2 && !ch->closed && free_rx > ch->lwin) {
        m[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
        put_u32(m + 1, ch->remote_id);
        put_u32(m + 5, free_rx - ch->lwin);
        ch->lwin = free_rx;
        return ssh_send_packet(s, m, 9);
    }
    return SSH_OK;
}

static long
chan_read_buf(struct ssh *s, struct ssh_channel *ch, int ext,
              unsigned char *p, unsigned long n)
{
    unsigned char *buf;
    unsigned long *len;
    unsigned long take;
    unsigned char m[9];
    unsigned long free_rx;

    if (ch == NULL)
        return SSH_ERR;
    if (ext) {
        buf = ch->ex;
        len = &ch->ex_len;
    } else {
        buf = ch->rx;
        len = &ch->rx_len;
    }
    if (*len == 0) {
        if (ch->eof_rcvd || ch->closed)
            return 0;
        return SSH_ERR_WOULDBLOCK;
    }
    take = n < *len ? n : *len;
    memcpy(p, buf, take);
    if (take < *len)
        memmove(buf, buf + take, *len - take);
    *len -= take;

    /* top up the window after the application drained data */
    free_rx = ch->rx_size - ch->rx_len;
    if (ch->ex_size - ch->ex_len < free_rx)
        free_rx = ch->ex_size - ch->ex_len;
    if (!ch->closed && free_rx > ch->lwin) {
        m[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
        put_u32(m + 1, ch->remote_id);
        put_u32(m + 5, free_rx - ch->lwin);
        ch->lwin = free_rx;
        if (s != NULL)
            ssh_send_packet(s, m, 9);
    }
    return (long)take;
}

long
ssh_channel_read(struct ssh *s, struct ssh_channel *ch, unsigned char *p,
                 unsigned long n)
{
    return chan_read_buf(s, ch, 0, p, n);
}

long
ssh_channel_read_ext(struct ssh *s, struct ssh_channel *ch, unsigned char *p,
                     unsigned long n)
{
    return chan_read_buf(s, ch, 1, p, n);
}

void
ssh_drain_channels(struct ssh *s)
{
    unsigned char buf[512];
    long n;
    int i;

    for (i = 0; i < SSH_MAX_CHANNELS; i++) {
        if (!s->chans[i].in_use)
            continue;
        for (;;) {
            n = ssh_channel_read(s, &s->chans[i], buf, sizeof(buf));
            if (n <= 0)
                break;
            ssh_hook_output(s, 0, buf, (unsigned long)n);
        }
        for (;;) {
            n = ssh_channel_read_ext(s, &s->chans[i], buf, sizeof(buf));
            if (n <= 0)
                break;
            ssh_hook_output(s, 1, buf, (unsigned long)n);
        }
    }
}

int
ssh_channel_dispatch(struct ssh *s)
{
    struct ssh_channel *ch;
    const unsigned char *d, *t;
    unsigned long n, tl, code, local;
    struct rbuf r;
    unsigned char m[1];
    int want, rc;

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
        return SSH_OK;
    case SSH_MSG_CHANNEL_SUCCESS:
    case SSH_MSG_CHANNEL_FAILURE:
        /* open-step consumes these via the current packet */
        return SSH_OK;
    case SSH_MSG_CHANNEL_OPEN:
        {
            struct sbuf b;
            unsigned long sender;

            rb_string(&r, &t);
            sender = rb_u32(&r);
            sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
            sb_u8(&b, SSH_MSG_CHANNEL_OPEN_FAILURE);
            sb_u32(&b, sender);
            sb_u32(&b, 1);
            sb_cstr(&b, "not supported");
            sb_cstr(&b, "");
            return ssh_send_packet(s, b.p, b.len);
        }
    }

    if (s->pay[0] < SSH_MSG_CHANNEL_OPEN_CONFIRMATION
            || s->pay[0] > SSH_MSG_CHANNEL_FAILURE)
        return ssh_unimplemented(s);

    local = rb_u32(&r);
    if (r.err)
        return SSH_ERR_PROTO;
    ch = ssh_channel_by_local(s, local);
    if (ch == NULL)
        return SSH_ERR_PROTO;

    switch (s->pay[0]) {
    case SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
    case SSH_MSG_CHANNEL_OPEN_FAILURE:
        return SSH_OK;
    case SSH_MSG_CHANNEL_WINDOW_ADJUST:
        n = rb_u32(&r);
        ch->rwin += n;
        if (ch->rwin < n)
            ch->rwin = 0xFFFFFFFFUL;
        return SSH_OK;
    case SSH_MSG_CHANNEL_DATA:
        n = rb_string(&r, &d);
        if (r.err)
            return SSH_ERR_PROTO;
        rc = rx_append(ch, 0, d, n);
        if (rc != SSH_OK)
            return rc;
        return consume_window(s, ch, n);
    case SSH_MSG_CHANNEL_EXTENDED_DATA:
        code = rb_u32(&r);
        n = rb_string(&r, &d);
        if (r.err)
            return SSH_ERR_PROTO;
        rc = rx_append(ch, code == 1 ? 1 : 0, d, n);
        if (rc != SSH_OK)
            return rc;
        return consume_window(s, ch, n);
    case SSH_MSG_CHANNEL_EOF:
        ch->eof_rcvd = 1;
        return SSH_OK;
    case SSH_MSG_CHANNEL_CLOSE:
        if (!ch->closed) {
            ch->closed = 1;
            return send_simple_ch(s, ch, SSH_MSG_CHANNEL_CLOSE);
        }
        return SSH_OK;
    case SSH_MSG_CHANNEL_REQUEST:
        tl = rb_string(&r, &t);
        want = rb_u8(&r);
        if (r.err)
            return SSH_ERR_PROTO;
        if (tl == 11 && memcmp(t, "exit-status", 11) == 0) {
            ch->exit_status = (long)rb_u32(&r);
        } else if (tl == 11 && memcmp(t, "exit-signal", 11) == 0) {
            n = rb_string(&r, &d);
            ssh_errorf("Remote command killed by signal %.*s",
                (int)(n > 32 ? 32 : n), d);
            ch->exit_status = 255;
        }
        if (want)
            return send_simple_ch(s, ch, SSH_MSG_CHANNEL_FAILURE);
        return SSH_OK;
    }
    return SSH_OK;
}

static void
begin_request(struct ssh *s, struct ssh_channel *ch, struct sbuf *b,
              const char *type, int want)
{
    sb_init(b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(b, SSH_MSG_CHANNEL_REQUEST);
    sb_u32(b, ch->remote_id);
    sb_cstr(b, type);
    sb_u8(b, want);
}

/* Non-blocking wait for CHANNEL_SUCCESS / FAILURE on the open channel. */
static int
wait_chan_reply(struct ssh *s)
{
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
        if (s->pay[0] == SSH_MSG_CHANNEL_SUCCESS)
            return 1;
        if (s->pay[0] == SSH_MSG_CHANNEL_FAILURE)
            return 0;
        rc = ssh_channel_dispatch(s);
        if (rc != SSH_OK)
            return rc;
        if (s->chop != NULL && s->chop->closed)
            return SSH_ERR_CLOSED;
    }
}

int
ssh_channel_open_start(struct ssh *s, struct ssh_channel *ch,
                       const char *term, unsigned long cols,
                       unsigned long rows, const char *cmd,
                       const char *subsystem)
{
    struct sbuf b;
    int rc;

    if (ch == NULL)
        return SSH_ERR;
    s->chop = ch;
    ch->chop_state = SSH_CHOP_WAIT_OPEN;
    /* Subsystem channels never get a pty. */
    ch->want_pty = (term != NULL && subsystem == NULL);
    ch->want_subsys = subsystem != NULL;
    ch->cols = cols;
    ch->rows = rows;
    ch->term[0] = 0;
    if (term != NULL && subsystem == NULL) {
        strncpy(ch->term, term, sizeof(ch->term) - 1);
        ch->term[sizeof(ch->term) - 1] = 0;
    }
    ch->cmd[0] = 0;
    if (cmd != NULL && subsystem == NULL) {
        strncpy(ch->cmd, cmd, sizeof(ch->cmd) - 1);
        ch->cmd[sizeof(ch->cmd) - 1] = 0;
    }
    ch->subsystem[0] = 0;
    if (subsystem != NULL) {
        strncpy(ch->subsystem, subsystem, sizeof(ch->subsystem) - 1);
        ch->subsystem[sizeof(ch->subsystem) - 1] = 0;
    }

    sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
    sb_u8(&b, SSH_MSG_CHANNEL_OPEN);
    sb_cstr(&b, "session");
    sb_u32(&b, ch->local_id);
    sb_u32(&b, SSH_WINDOW);
    sb_u32(&b, SSH_CHAN_MAXPKT);
    rc = ssh_send_packet(s, b.p, b.len);
    return rc;
}

int
ssh_channel_open_step(struct ssh *s)
{
    struct ssh_channel *ch;
    struct sbuf b;
    struct rbuf r;
    int rc;

    ch = s->chop;
    if (ch == NULL)
        return SSH_OK;

    rc = ssh_flush(s);
    if (rc == SSH_ERR_WOULDBLOCK)
        return SSH_ERR_WOULDBLOCK;
    if (rc != SSH_OK)
        return rc;

    switch (ch->chop_state) {
    case SSH_CHOP_WAIT_OPEN:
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
        rb_u32(&r);
        ch->remote_id = rb_u32(&r);
        ch->rwin = rb_u32(&r);
        ch->rmax = rb_u32(&r);
        if (r.err)
            return SSH_ERR_PROTO;
        if (ch->rmax > SSH_PAYLOAD_MAX - 64)
            ch->rmax = SSH_PAYLOAD_MAX - 64;
        ch->lwin = SSH_WINDOW;
        ch->open = 1;
        ch->chop_state = ch->want_pty ? SSH_CHOP_PTY : SSH_CHOP_START;
        /* fall through */
    case SSH_CHOP_PTY:
        if (ch->chop_state == SSH_CHOP_PTY) {
            begin_request(s, ch, &b, "pty-req", 1);
            sb_cstr(&b, ch->term);
            sb_u32(&b, ch->cols);
            sb_u32(&b, ch->rows);
            sb_u32(&b, 0);
            sb_u32(&b, 0);
            sb_u32(&b, 6);
            sb_u8(&b, 3);
            sb_u32(&b, 127);
            sb_u8(&b, 0);
            rc = ssh_send_packet(s, b.p, b.len);
            if (rc != SSH_OK)
                return rc;
            ch->chop_state = SSH_CHOP_WAIT_PTY;
        }
        /* fall through */
    case SSH_CHOP_WAIT_PTY:
        if (ch->chop_state == SSH_CHOP_WAIT_PTY) {
            rc = wait_chan_reply(s);
            if (rc == SSH_ERR_WOULDBLOCK)
                return SSH_ERR_WOULDBLOCK;
            if (rc < 0)
                return rc;
            if (rc == 0)
                ssh_errorf("ssh: the server refused a terminal (pty-req)");
            ch->chop_state = SSH_CHOP_START;
        }
        /* fall through */
    case SSH_CHOP_START:
        if (ch->want_subsys) {
            begin_request(s, ch, &b, "subsystem", 1);
            sb_cstr(&b, ch->subsystem);
        } else if (ch->cmd[0] != 0) {
            begin_request(s, ch, &b, "exec", 1);
            sb_cstr(&b, ch->cmd);
        } else {
            begin_request(s, ch, &b, "shell", 1);
        }
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        ch->chop_state = SSH_CHOP_WAIT_START;
        /* fall through */
    case SSH_CHOP_WAIT_START:
        rc = wait_chan_reply(s);
        if (rc == SSH_ERR_WOULDBLOCK)
            return SSH_ERR_WOULDBLOCK;
        if (rc < 0)
            return rc;
        if (rc == 0) {
            if (ch->want_subsys)
                ssh_errorf("ssh: the server refused subsystem %s",
                    ch->subsystem);
            else
                ssh_errorf("ssh: the server refused to start %s",
                    ch->cmd[0] != 0 ? "the command" : "a shell");
            return SSH_ERR_PROTO;
        }
        ch->chop_state = SSH_CHOP_DONE;
        s->chop = NULL;
        return SSH_OK;
    case SSH_CHOP_DONE:
        return SSH_OK;
    default:
        return SSH_ERR;
    }
}

static int
channel_open_block(struct ssh *s, struct ssh_channel *ch)
{
    int r;

    for (;;) {
        r = ssh_channel_open_step(s);
        if (r == SSH_OK && (s->chop == NULL || ch->chop_state == SSH_CHOP_DONE))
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
ssh_session_open(struct ssh *s, const char *term, unsigned long cols,
                 unsigned long rows, const char *cmd)
{
    struct ssh_channel *ch;
    int r;

    ch = ssh_channel_alloc(s);
    if (ch == NULL)
        return SSH_ERR_MEM;
    r = ssh_channel_open_start(s, ch, term, cols, rows, cmd, NULL);
    if (r != SSH_OK)
        return r;
    return channel_open_block(s, ch);
}

int
ssh_subsystem_open(struct ssh *s, const char *name)
{
    struct ssh_channel *ch;
    int r;

    if (name == NULL || name[0] == 0)
        return SSH_ERR;
    ch = ssh_channel_alloc(s);
    if (ch == NULL)
        return SSH_ERR_MEM;
    r = ssh_channel_open_start(s, ch, NULL, 0, 0, NULL, name);
    if (r != SSH_OK)
        return r;
    return channel_open_block(s, ch);
}

int
ssh_channel_write(struct ssh *s, struct ssh_channel *ch,
                  const unsigned char *p, unsigned long n)
{
    unsigned long chunk;
    struct sbuf b;
    int rc;

    if (ch == NULL)
        return SSH_ERR;
    while (n > 0) {
        if (ch->closed)
            return SSH_ERR_CLOSED;
        chunk = n;
        if (chunk > ch->rwin)
            chunk = ch->rwin;
        if (chunk > ch->rmax)
            chunk = ch->rmax;
        if (chunk == 0)
            return SSH_ERR_WOULDBLOCK;
        sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
        sb_u8(&b, SSH_MSG_CHANNEL_DATA);
        sb_u32(&b, ch->remote_id);
        sb_string(&b, p, chunk);
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        ch->rwin -= chunk;
        p += chunk;
        n -= chunk;
    }
    return SSH_OK;
}

int
ssh_channel_send(struct ssh *s, const unsigned char *p, unsigned long n)
{
    struct ssh_channel *ch;
    unsigned long chunk;
    struct sbuf b;
    int rc;

    ch = primary_channel(s);
    if (ch == NULL)
        return SSH_ERR_CLOSED;
    while (n > 0) {
        if (ch->closed)
            return SSH_ERR_CLOSED;
        chunk = n;
        if (chunk > ch->rwin)
            chunk = ch->rwin;
        if (chunk > ch->rmax)
            chunk = ch->rmax;
        if (chunk == 0) {
            rc = ssh_pump(s, 1);
            if (rc != SSH_OK)
                return rc;
            continue;
        }
        sb_init(&b, s->tbuf, SSH_PAYLOAD_MAX);
        sb_u8(&b, SSH_MSG_CHANNEL_DATA);
        sb_u32(&b, ch->remote_id);
        sb_string(&b, p, chunk);
        rc = ssh_send_packet(s, b.p, b.len);
        if (rc != SSH_OK)
            return rc;
        ch->rwin -= chunk;
        p += chunk;
        n -= chunk;
    }
    return SSH_OK;
}

int
ssh_channel_eof_ch(struct ssh *s, struct ssh_channel *ch)
{
    if (ch == NULL || ch->eof_sent)
        return SSH_OK;
    ch->eof_sent = 1;
    return send_simple_ch(s, ch, SSH_MSG_CHANNEL_EOF);
}

int
ssh_channel_eof(struct ssh *s)
{
    return ssh_channel_eof_ch(s, primary_channel(s));
}

int
ssh_channel_close_ch(struct ssh *s, struct ssh_channel *ch)
{
    if (ch == NULL || ch->closed)
        return SSH_OK;
    ch->closed = 1;
    return send_simple_ch(s, ch, SSH_MSG_CHANNEL_CLOSE);
}

int
ssh_window_change_ch(struct ssh *s, struct ssh_channel *ch,
                     unsigned long cols, unsigned long rows)
{
    struct sbuf b;

    if (ch == NULL)
        return SSH_ERR;
    begin_request(s, ch, &b, "window-change", 0);
    sb_u32(&b, cols);
    sb_u32(&b, rows);
    sb_u32(&b, 0);
    sb_u32(&b, 0);
    return ssh_send_packet(s, b.p, b.len);
}

int
ssh_window_change(struct ssh *s, unsigned long cols, unsigned long rows)
{
    return ssh_window_change_ch(s, primary_channel(s), cols, rows);
}

int
ssh_pump(struct ssh *s, int block)
{
    struct ssh_channel *ch;
    int r, got;

    if (!block) {
        r = ssh_fill(s);
        if (r == SSH_ERR_WOULDBLOCK)
            r = SSH_OK;
        if (r != SSH_OK) {
            ssh_drain_channels(s);
            return r;
        }
    }
    got = 0;
    for (;;) {
        r = ssh_next_packet(s, block && !got);
        if (r < 0) {
            ssh_drain_channels(s);
            return r;
        }
        if (r == 0)
            break;
        got = 1;
        r = ssh_channel_dispatch(s);
        if (r != SSH_OK) {
            ssh_drain_channels(s);
            return r;
        }
        ch = primary_channel(s);
        if (ch != NULL && ch->closed) {
            ssh_drain_channels(s);
            return SSH_ERR_CLOSED;
        }
    }
    ssh_drain_channels(s);
    ch = primary_channel(s);
    return (ch != NULL && ch->closed) ? SSH_ERR_CLOSED : SSH_OK;
}
