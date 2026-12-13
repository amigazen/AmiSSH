/*
 * ssh.h - AmiSSH protocol core (RFC 4253 transport, 4252 auth, 4254
 * connection).  Portable C89: no Amiga or POSIX headers here.
 */
#ifndef SSH_SSH_H
#define SSH_SSH_H

#include "buf.h"
#include "../crypto/ssh_crypto.h"

#define AMISSH_VERSION "SSH-2.0-AmiSSH_0.1"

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
#define SSH_PAYLOAD_MAX  32768UL

/* channel window: what we grant the server */
#define SSH_WINDOW       65536UL
#define SSH_CHAN_MAXPKT  16384UL

/* error codes (negative) */
#define SSH_OK            0
#define SSH_ERR          -1
#define SSH_ERR_NET      -2
#define SSH_ERR_PROTO    -3
#define SSH_ERR_HOSTKEY  -4
#define SSH_ERR_AUTH     -5
#define SSH_ERR_CLOSED   -6
#define SSH_ERR_MEM      -7

struct ssh {
    void *conn;                 /* platform connection handle */
    const char *host;
    unsigned long port;
    int verbose;

    /* version strings without CR LF */
    char v_c[256];
    char v_s[256];

    /* receive: bytes [0, ilen) of ibuf; a packet being processed is at 0 */
    unsigned char *ibuf;
    unsigned long ilen;
    unsigned long iused;        /* bytes of the current packet to drop */
    unsigned char *obuf;
    unsigned char *tbuf;        /* scratch for building payloads */
    unsigned char *pay;        /* payload of the current packet */
    unsigned long paylen;
    unsigned long seq_in, seq_out;
    SC_CIPHER *cin, *cout;      /* NULL: no encryption yet */

    /* key exchange */
    unsigned char *kex_c;       /* our KEXINIT payload */
    unsigned long kex_c_len;
    unsigned char *kex_s;       /* the server's */
    unsigned long kex_s_len;
    int strict_kex;
    int kex_done;               /* first key exchange completed */
    int kex_hash;               /* SC_SHA256 */
    unsigned char session_id[SC_MAXHASH];
    unsigned long sid_len;
    char alg_kex[64], alg_hk[64], alg_c2s[64], alg_s2c[64];
    char hk_pref[200];          /* host key algorithms we offer */
    unsigned char *hostkey;     /* server host key blob from the first KEX */
    unsigned long hostkey_len;

    /* authentication */
    char user[64];
    char banner_shown;

    /* the session channel */
    unsigned long ch_remote;    /* server's channel id */
    unsigned long ch_rwin;      /* what we may still send */
    unsigned long ch_rmax;      /* server's max packet */
    unsigned long ch_lwin;      /* what the server may still send */
    int ch_open;
    int ch_eof_rcvd;
    int ch_closed;
    long exit_status;
    int (*hostkey_cb)(struct ssh *s, const unsigned char *blob,
                      unsigned long len);
};

/* lifetime */
struct ssh *ssh_new(void *conn, const char *host, unsigned long port);
void ssh_free(struct ssh *s);
void ssh_logf(struct ssh *s, const char *fmt, ...);
void ssh_errorf(const char *fmt, ...);

/* transport.c */
int ssh_handshake(struct ssh *s);   /* version exchange + first KEX */
int ssh_read_packet(struct ssh *s); /* blocking; handles transport msgs */
int ssh_next_packet(struct ssh *s, int block);
int ssh_unimplemented(struct ssh *s);
int ssh_poll_packet(struct ssh *s); /* 1 if a whole packet is buffered */
int ssh_send_packet(struct ssh *s, const unsigned char *p, unsigned long n);
int ssh_fill(struct ssh *s);        /* one recv into ibuf */
int ssh_service_request(struct ssh *s, const char *name);
int ssh_disconnect(struct ssh *s, unsigned long reason, const char *msg);

/* hostkeys.c */
int hostkey_check(struct ssh *s, const unsigned char *blob, unsigned long len);
int hostkey_fingerprint(const unsigned char *blob, unsigned long len,
                        char *out, unsigned long olen);

/* auth.c */
struct ssh_key;
int ssh_auth(struct ssh *s, const char *user, const char *password,
             struct ssh_key **keys, int nkeys);

/* channel.c */
int ssh_session_open(struct ssh *s, const char *term, unsigned long cols,
                     unsigned long rows, const char *cmd);
int ssh_channel_send(struct ssh *s, const unsigned char *p, unsigned long n);
int ssh_channel_eof(struct ssh *s);
int ssh_window_change(struct ssh *s, unsigned long cols, unsigned long rows);
/* process buffered/incoming packets; block = wait for at least one.
 * Returns 0 while the session lives, SSH_ERR_CLOSED when it ended. */
int ssh_pump(struct ssh *s, int block);
/* handle the current packet if it is a connection protocol message */
int ssh_channel_dispatch(struct ssh *s);

#endif
