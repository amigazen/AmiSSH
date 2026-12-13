/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * ssh.h - Sesshin / AmiSSH protocol core (RFC 4253 transport, 4252 auth,
 * 4254 connection).  Portable C89: no Amiga or POSIX headers here.
 *
 * The core is pull-based: ssh_process / ssh_connect_step / ssh_auth_step
 * may return SSH_ERR_WOULDBLOCK.  Blocking wrappers (ssh_handshake,
 * ssh_auth, ssh_session_open) loop with blocking plat I/O for the static
 * SSH binary and host/emulator tests.
 */
#ifndef SSH_SSH_H
#define SSH_SSH_H

#include "buf.h"
#include "crypto/ssh_crypto.h"

#define AMISSH_VERSION "SSH-2.0-Sesshin_0.1"

/* message numbers */
#define SSH_MSG_DISCONNECT              1
#define SSH_MSG_IGNORE                  2
#define SSH_MSG_UNIMPLEMENTED           3
#define SSH_MSG_DEBUG                   4
#define SSH_MSG_SERVICE_REQUEST         5
#define SSH_MSG_SERVICE_ACCEPT          6
#define SSH_MSG_EXT_INFO                7
#define SSH_MSG_KEXINIT                 20
#define SSH_MSG_NEWKEYS                 21
#define SSH_MSG_KEX_ECDH_INIT           30
#define SSH_MSG_KEX_ECDH_REPLY          31
#define SSH_MSG_USERAUTH_REQUEST        50
#define SSH_MSG_USERAUTH_FAILURE        51
#define SSH_MSG_USERAUTH_SUCCESS        52
#define SSH_MSG_USERAUTH_BANNER         53
#define SSH_MSG_USERAUTH_INFO_REQUEST   60
#define SSH_MSG_USERAUTH_INFO_RESPONSE  61
#define SSH_MSG_GLOBAL_REQUEST          80
#define SSH_MSG_REQUEST_SUCCESS         81
#define SSH_MSG_REQUEST_FAILURE         82
#define SSH_MSG_CHANNEL_OPEN            90
#define SSH_MSG_CHANNEL_OPEN_CONFIRMATION 91
#define SSH_MSG_CHANNEL_OPEN_FAILURE    92
#define SSH_MSG_CHANNEL_WINDOW_ADJUST   93
#define SSH_MSG_CHANNEL_DATA            94
#define SSH_MSG_CHANNEL_EXTENDED_DATA   95
#define SSH_MSG_CHANNEL_EOF             96
#define SSH_MSG_CHANNEL_CLOSE           97
#define SSH_MSG_CHANNEL_REQUEST         98
#define SSH_MSG_CHANNEL_SUCCESS         99
#define SSH_MSG_CHANNEL_FAILURE         100

/* RFC 4253: implementations must accept packets of 35000 bytes */
#define SSH_MAX_PACKET   35000UL
#define SSH_IBUF_SIZE    (SSH_MAX_PACKET + 64)
#define SSH_OBUF_SIZE    (SSH_MAX_PACKET + 64)
#define SSH_OUTQ_SIZE    (SSH_MAX_PACKET + 64)
#define SSH_PAYLOAD_MAX  32768UL

/* channel table and per-stream receive buffer (window = buffer size) */
#define SSH_MAX_CHANNELS 4
/* Larger window for SFTP/SCP bulk transfers (still fits one SSH packet). */
#define SSH_CHAN_RX      32768UL
#define SSH_WINDOW       SSH_CHAN_RX
#define SSH_CHAN_MAXPKT  16384UL

/* error codes (negative) */
#define SSH_OK               0
#define SSH_ERR             -1
#define SSH_ERR_NET         -2
#define SSH_ERR_PROTO       -3
#define SSH_ERR_HOSTKEY     -4
#define SSH_ERR_AUTH        -5
#define SSH_ERR_CLOSED      -6
#define SSH_ERR_MEM         -7
#define SSH_ERR_WOULDBLOCK  -8

/* connection / KEX / auth / channel-open state machines */
#define SSH_CS_NEW            0
#define SSH_CS_VER_SENT       1
#define SSH_CS_VER_DONE       2
#define SSH_CS_KEX            3
#define SSH_CS_DONE           4

#define SSH_KEX_IDLE          0
#define SSH_KEX_WAIT_INIT     1
#define SSH_KEX_SEND_ECDH     2
#define SSH_KEX_WAIT_REPLY    3
#define SSH_KEX_SEND_NEWKEYS  4
#define SSH_KEX_WAIT_NEWKEYS  5
#define SSH_KEX_DONE          6

#define SSH_AS_IDLE           0
#define SSH_AS_SERVICE        1
#define SSH_AS_WAIT_SERVICE   2
#define SSH_AS_NONE           3
#define SSH_AS_WAIT_NONE      4
#define SSH_AS_PUBKEY         5
#define SSH_AS_WAIT_PUBKEY    6
#define SSH_AS_KBD            7
#define SSH_AS_WAIT_KBD       8
#define SSH_AS_KBD_REPLY      9
#define SSH_AS_PASSWORD       10
#define SSH_AS_WAIT_PASSWORD  11
#define SSH_AS_DONE           12

#define SSH_CHOP_IDLE         0
#define SSH_CHOP_WAIT_OPEN    1
#define SSH_CHOP_PTY          2
#define SSH_CHOP_WAIT_PTY     3
#define SSH_CHOP_START        4
#define SSH_CHOP_WAIT_START   5
#define SSH_CHOP_DONE         6

/* session hooks: replace plat_log / plat_output / plat_prompt / known_hosts */
struct ssh_hooks {
    void (*log)(void *ctx, const char *msg);
    void (*output)(void *ctx, int ext, const unsigned char *p,
                   unsigned long n);
    long (*prompt)(void *ctx, const char *prompt, char *buf,
                   unsigned long len, int echo);
    const char *(*known_hosts)(void *ctx);
    void *ctx;
};

struct ssh_channel {
    int in_use;
    unsigned long local_id;
    unsigned long remote_id;
    unsigned long rwin;         /* what we may still send */
    unsigned long rmax;         /* server's max packet */
    unsigned long lwin;         /* what the server may still send */
    int open;
    int eof_rcvd;
    int eof_sent;
    int closed;
    long exit_status;
    /* receive rings: data is stored here; window is topped up on read */
    unsigned char *rx;
    unsigned long rx_len;
    unsigned long rx_size;
    unsigned char *ex;
    unsigned long ex_len;
    unsigned long ex_size;
    /* open-in-progress */
    int chop_state;
    char term[64];
    unsigned long cols, rows;
    char cmd[256];              /* empty = shell; else exec */
    char subsystem[64];         /* if set, subsystem request (not exec/shell) */
    int want_pty;
    int want_subsys;
};

struct ssh;

struct ssh {
    void *conn;                 /* platform connection handle */
    const char *host;
    unsigned long port;
    int verbose;
    struct ssh_hooks hooks;
    long sock_fd;               /* copy of conn as long, for GetSocket */

    /* version strings without CR LF */
    char v_c[256];
    char v_s[256];

    /* receive: bytes [0, ilen) of ibuf; a packet being processed is at 0 */
    unsigned char *ibuf;
    unsigned long ilen;
    unsigned long iused;        /* bytes of the current packet to drop */
    unsigned char *obuf;        /* one-packet build scratch */
    unsigned char *outq;        /* pending ciphertext to send */
    unsigned long outq_len;
    unsigned long outq_sent;
    unsigned char *tbuf;        /* scratch for building payloads */
    unsigned char *pay;         /* payload of the current packet */
    unsigned long paylen;
    unsigned long seq_in, seq_out;
    SC_CIPHER *cin, *cout;      /* NULL: no encryption yet */

    /* key exchange */
    unsigned char *kex_c;
    unsigned long kex_c_len;
    unsigned char *kex_s;
    unsigned long kex_s_len;
    int strict_kex;
    int kex_done;
    int kex_hash;
    unsigned char session_id[SC_MAXHASH];
    unsigned long sid_len;
    char alg_kex[64], alg_hk[64], alg_c2s[64], alg_s2c[64];
    char hk_pref[200];
    unsigned char *hostkey;
    unsigned long hostkey_len;
    int (*hostkey_cb)(struct ssh *s, const unsigned char *blob,
                      unsigned long len);

    /* KEX state machine scratch (resume across WOULDBLOCK) */
    int conn_state;
    int kex_state;
    int kex_rekey;              /* 1 if server started this KEX */
    SC_KEX *kex_kx;
    unsigned char kex_qc[65];
    unsigned long kex_qclen;
    unsigned char kex_kenc[40];
    unsigned long kex_klen;
    unsigned char kex_hash_h[SC_MAXHASH];
    unsigned long kex_hlen;
    unsigned char *kex_ks;
    unsigned long kex_kslen;

    /* authentication */
    char user[64];
    char banner_shown;
    char methods[256];
    int auth_state;
    char auth_password[256];
    int auth_have_password;
    struct ssh_key **auth_keys;
    int auth_nkeys;
    int auth_key_i;
    int auth_tries;
    int auth_used_pw;
    int auth_kbd_count;
    int auth_kbd_i;

    /* channels */
    struct ssh_channel chans[SSH_MAX_CHANNELS];
    unsigned long next_chan_id;
    struct ssh_channel *chop;   /* channel being opened (state machine) */

    char last_error[200];
};

/* lifetime */
struct ssh *ssh_new(void *conn, const char *host, unsigned long port);
void ssh_free(struct ssh *s);
void ssh_set_hooks(struct ssh *s, const struct ssh_hooks *h);
void ssh_logf(struct ssh *s, const char *fmt, ...);
void ssh_errorf(const char *fmt, ...);
void ssh_hook_log(struct ssh *s, const char *msg);
void ssh_hook_output(struct ssh *s, int ext, const unsigned char *p,
                     unsigned long n);
long ssh_hook_prompt(struct ssh *s, const char *prompt, char *buf,
                     unsigned long len, int echo);
const char *ssh_hook_known_hosts(struct ssh *s);

/* transport.c — non-blocking primitives and blocking wrappers */
int ssh_flush(struct ssh *s);           /* drain outq; may WOULDBLOCK */
int ssh_flush_block(struct ssh *s);     /* drain outq with blocking send */
int ssh_want_write(struct ssh *s);      /* 1 if outq has pending data */
int ssh_fill(struct ssh *s);            /* one non-blocking recv */
int ssh_fill_block(struct ssh *s);      /* blocking recv for wrappers */
int ssh_process(struct ssh *s);         /* flush + fill + dispatch */
int ssh_connect_step(struct ssh *s);    /* version + KEX state machine */
int ssh_handshake(struct ssh *s);       /* blocking connect wrapper */
int ssh_read_packet(struct ssh *s);     /* blocking; handles transport */
int ssh_next_packet(struct ssh *s, int block);
int ssh_unimplemented(struct ssh *s);
int ssh_poll_packet(struct ssh *s);
int ssh_send_packet(struct ssh *s, const unsigned char *p, unsigned long n);
int ssh_service_request(struct ssh *s, const char *name);
int ssh_disconnect(struct ssh *s, unsigned long reason, const char *msg);

/* hostkeys.c */
int hostkey_check(struct ssh *s, const unsigned char *blob, unsigned long len);
int hostkey_fingerprint(const unsigned char *blob, unsigned long len,
                        char *out, unsigned long olen);
int hostkey_append(struct ssh *s, const unsigned char *blob, unsigned long len);

/* auth.c */
struct ssh_key;
int ssh_auth_start(struct ssh *s, const char *user, const char *password,
                   struct ssh_key **keys, int nkeys);
int ssh_auth_step(struct ssh *s);
int ssh_auth(struct ssh *s, const char *user, const char *password,
             struct ssh_key **keys, int nkeys);

/* channel.c */
struct ssh_channel *ssh_channel_alloc(struct ssh *s);
struct ssh_channel *ssh_channel_by_local(struct ssh *s, unsigned long id);
int ssh_channel_open_start(struct ssh *s, struct ssh_channel *ch,
                           const char *term, unsigned long cols,
                           unsigned long rows, const char *cmd,
                           const char *subsystem);
int ssh_channel_open_step(struct ssh *s);
int ssh_session_open(struct ssh *s, const char *term, unsigned long cols,
                     unsigned long rows, const char *cmd);
int ssh_subsystem_open(struct ssh *s, const char *name);
long ssh_channel_read(struct ssh *s, struct ssh_channel *ch,
                      unsigned char *p, unsigned long n);
long ssh_channel_read_ext(struct ssh *s, struct ssh_channel *ch,
                          unsigned char *p, unsigned long n);
int ssh_channel_write(struct ssh *s, struct ssh_channel *ch,
                      const unsigned char *p, unsigned long n);
int ssh_channel_send(struct ssh *s, const unsigned char *p, unsigned long n);
int ssh_channel_eof(struct ssh *s);
int ssh_channel_eof_ch(struct ssh *s, struct ssh_channel *ch);
int ssh_channel_close_ch(struct ssh *s, struct ssh_channel *ch);
int ssh_window_change(struct ssh *s, unsigned long cols, unsigned long rows);
int ssh_window_change_ch(struct ssh *s, struct ssh_channel *ch,
                         unsigned long cols, unsigned long rows);
int ssh_pump(struct ssh *s, int block);
int ssh_channel_dispatch(struct ssh *s);
void ssh_drain_channels(struct ssh *s);

#endif
