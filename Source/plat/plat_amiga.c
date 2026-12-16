/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * plat_amiga.c - AmigaOS 3.x front end and platform layer for AmiSSH.
 *
 *   SSH DEST/A,-P=PORT/K/N,L=USER/K,I=IDENTITY/K,T=TERM/K,K=KNOWNHOSTS/K,
 *       V=VERBOSE/S,REV=REVERSE/S,CMD/F
 *
 *   SSH tim@host.example.com
 *   SSH host P=2222 V
 *   SSH host REV                 reverse pens (text 0 on cell 1, window >1)
 *   SSH host CMD uname -a        (no terminal; output to stdout)
 *
 * Runs in the Shell window it was started from: raw mode via SetMode(),
 * keyboard input read asynchronously with a DOS ACTION_READ packet whose
 * reply port signal sits in the WaitSelect() mask next to the socket.
 * The whole session runs on a private 96 KB stack (StackSwap), so the
 * crypto needs nothing from the Shell's stack size.
 *
 * Plain AmigaOS only: exec, dos, bsdsocket.library.  The C library
 * functions come from AmiTLS's atls_mbedtls_libc.c plus a few below.
 */
#include <exec/types.h>
#include <exec/memory.h>
#include <exec/execbase.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/rdargs.h>
#include <dos/var.h>

#include <proto/exec.h>
#include <proto/dos.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/errno.h>
#include <netinet/in.h>
#include <netdb.h>
#include <proto/bsdsocket.h>

#include "core/sys.h"
#include "core/ssh.h"
#include "core/keyfile.h"
#include "term/vtfilter.h"
#include "plat.h"
#include "con_clip.h"
#include "dest.h"

/* P=PORT=-P: ReadArgs matches keywords case-insensitively, so -P and -p
 * both work (SSH host -p 2222), as does P=2222 and PORT=2222. */
#define TEMPLATE "DEST/A,P=PORT=-P/K/N,L=USER/K,I=IDENTITY/K,T=TERM/K," \
                 "K=KNOWNHOSTS/K,V=VERBOSE/S,REV=REVERSE/S,CMD/F"
enum { A_DEST, A_PORT, A_USER, A_ID, A_TERM, A_KH, A_VERBOSE, A_REVERSE,
       A_CMD, A_N };

#define MAIN_STACK (96UL * 1024UL)
#define CSI "\x9b"
/* aSRE: CLOSEWINDOW, SIZEWINDOW, REFRESHWINDOW, CHANGEWINDOW (zoom) */
#define RAW_ON     CSI "11;12;13;21{"
#define RAW_OFF    CSI "2;4;11;12;13;21}"
#define RAW_ON_LEN  13
#define RAW_OFF_LEN 17

static const char version[] = "$VER: SSH 0.1 (13.12.2026) Sesshin";

struct ExecBase *SysBase = NULL;
struct DosLibrary *DOSBase = NULL;
struct Library *SocketBase = NULL;

/* from AmiTLS mbedtls_port/atls_stack.s and atls_mbedtls_platform.c */
LONG atls_stack_call(struct StackSwapStruct *sss, LONG (*fn)(APTR), APTR arg);
VOID atls_mb_platform_cleanup(VOID);

static LONG args[A_N];
static int interactive = 0;
static int raw_mode = 0;
static int reverse_wanted = 0;
static int reverse_applied = 0;
static int have_window = 0;

#define BREAK_MASK (SIGBREAKF_CTRL_C | SIGBREAKF_CTRL_D \
                    | SIGBREAKF_CTRL_E | SIGBREAKF_CTRL_F)
static char kh_file[256];
static struct vt vt;
static struct keymap km;

/* the whole program already runs on a big stack */
long
sc_stack_call(long (*fn)(void *), void *arg)
{
    return fn(arg);
}

/* ------------------------------------------------------------------ */
/* Console                                                             */
/* ------------------------------------------------------------------ */

static void
con_write(const void *p, unsigned long n)
{
    Write(Output(), (APTR)p, (LONG)n);
}

static void
vt_emit(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    con_write(p, n);
}

static void
vt_clip(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    con_clip_set(p, n);
}

static void
set_raw(int on)
{
    if (on != raw_mode) {
        if (SetMode(Input(), on ? 1 : 0) && on)
            have_window = (IoErr() == 1);
        raw_mode = on;
    }
}

/* Pen swap (not SGR 7): text pen 0 on cell pen 1, window bg >1, then
 * CUP+ED to fill.  aSDSS (CSI SP s) makes those pens the SGR 0 default.
 * Digit SGR and >n are separate writes; mixed parameters dropped 7. */
static void
apply_reverse(int on)
{
    if (!reverse_wanted || !have_window)
        return;
    if (on == reverse_applied)
        return;
    if (on) {
        con_write(CSI "41;30m", 7);
        con_write(CSI ">1m", 4);
        con_write(CSI "H", 2);
        con_write(CSI "J", 2);
        con_write(CSI " s", 3);
    } else {
        con_write(CSI "40;31m", 7);
        con_write(CSI ">0m", 4);
        con_write(CSI "H", 2);
        con_write(CSI "J", 2);
        con_write(CSI " s", 3);
        con_write(CSI "0m", 3);
    }
    reverse_applied = on;
}

void
plat_log(const char *msg)
{
    vt_flush(&vt);
    con_write(msg, strlen(msg));
}

void
plat_output(int ext, const unsigned char *p, unsigned long n)
{
    (void)ext;                  /* AmigaOS 3.x: one console stream */
    if (interactive)
        vt_write(&vt, p, n);
    else
        con_write(p, n);
}

/* read a line; with echo off the console is switched to raw mode and
 * Backspace is handled here */
long
plat_prompt(const char *prompt, char *buf, unsigned long len, int echo)
{
    BPTR in = Input();
    unsigned long n;
    int was_raw;
    char c;

    con_write(prompt, strlen(prompt));
    was_raw = raw_mode;
    if (!echo)
        set_raw(1);
    n = 0;
    for (;;) {
        if (Read(in, &c, 1) != 1) {
            n = 0;
            break;
        }
        if (c == '\r' || c == '\n')
            break;
        if (c == 3) {                     /* Ctrl-C */
            set_raw(was_raw);
            con_write("\n", 1);
            return -1;
        }
        if (c == 8 || c == 127) {
            if (n > 0) {
                n--;
                if (echo && raw_mode)
                    con_write("\b \b", 3);
            }
            continue;
        }
        if (n + 1 < len) {
            buf[n++] = c;
            if (echo && raw_mode)
                con_write(&c, 1);
        }
    }
    buf[n] = 0;
    set_raw(was_raw);
    if (!echo)
        con_write("\n", 1);
    return (long)n;
}

/* ------------------------------------------------------------------ */
/* Network                                                             */
/* ------------------------------------------------------------------ */

long
plat_send_nb(void *conn, const unsigned char *p, unsigned long n)
{
    LONG w;

    w = send((LONG)conn, (APTR)p, (LONG)n, 0);
    if (w > 0)
        return (long)w;
    if (w == 0)
        return -1;
    /* bsdsocket: would-block when the socket is non-blocking */
    if (Errno() == EWOULDBLOCK)
        return PLAT_EAGAIN;
    return -1;
}

long
plat_recv_nb(void *conn, unsigned char *p, unsigned long n)
{
    LONG r;

    r = recv((LONG)conn, (APTR)p, (LONG)n, 0);
    if (r >= 0)
        return (long)r;
    if (Errno() == EWOULDBLOCK)
        return PLAT_EAGAIN;
    return -1;
}

int
plat_send(void *conn, const unsigned char *p, unsigned long n)
{
    long w;

    while (n > 0) {
        w = plat_send_nb(conn, p, n);
        if (w == PLAT_EAGAIN)
            continue;
        if (w <= 0)
            return -1;
        p += (unsigned long)w;
        n -= (unsigned long)w;
    }
    return 0;
}

long
plat_recv(void *conn, unsigned char *p, unsigned long n)
{
    long r;

    for (;;) {
        r = plat_recv_nb(conn, p, n);
        if (r != PLAT_EAGAIN)
            return r;
    }
}

static LONG
tcp_connect(const char *host, unsigned long port)
{
    struct sockaddr_in sa;
    struct hostent *he;
    LONG fd;

    he = gethostbyname((STRPTR)host);
    if (he == NULL || he->h_addrtype != AF_INET) {
        ssh_errorf("ssh: unknown host %s", host);
        return -1;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        ssh_errorf("ssh: no socket");
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = (UWORD)port;
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        ssh_errorf("ssh: connect to %s port %lu failed (error %ld)", host,
            port, (long)Errno());
        CloseSocket(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------------------ */
/* Files                                                               */
/* ------------------------------------------------------------------ */

unsigned char *
plat_readfile(const char *name, unsigned long *len)
{
    unsigned char *b;
    BPTR fh;
    LONG size;

    fh = Open((STRPTR)name, MODE_OLDFILE);
    if (fh == 0)
        return NULL;
    Seek(fh, 0, OFFSET_END);
    size = Seek(fh, 0, OFFSET_BEGINNING);
    b = size >= 0 ? (unsigned char *)malloc((unsigned long)size + 1) : NULL;
    if (b != NULL && Read(fh, b, size) != size) {
        free(b);
        b = NULL;
    }
    Close(fh);
    if (b != NULL) {
        b[size] = 0;
        *len = (unsigned long)size;
    }
    return b;
}

int
plat_appendfile(const char *name, const char *data, unsigned long len)
{
    char dir[256];
    char *slash;
    BPTR fh, lock;
    LONG w;

    /* make the directory (ENVARC:ssh) on first use */
    strncpy(dir, name, sizeof(dir) - 1);
    dir[sizeof(dir) - 1] = 0;
    slash = strrchr(dir, '/');
    if (slash != NULL) {
        *slash = 0;
        lock = Lock((STRPTR)dir, SHARED_LOCK);
        if (lock == 0)
            lock = CreateDir((STRPTR)dir);
        if (lock != 0)
            UnLock(lock);
    }
    fh = Open((STRPTR)name, MODE_READWRITE);
    if (fh == 0)
        return -1;
    Seek(fh, 0, OFFSET_END);
    w = Write(fh, (APTR)data, (LONG)len);
    Close(fh);
    return w == (LONG)len ? 0 : -1;
}

const char *
plat_known_hosts(void)
{
    return kh_file;
}

/* ------------------------------------------------------------------ */
/* Interactive session                                                 */
/* ------------------------------------------------------------------ */

/* window size via the window status request (CSI 0 SP q) */
static void
query_size(void)
{
    con_write(CSI "0 q", 4);
}

static void
initial_size(void)
{
    unsigned char buf[64], out[512];
    LONG n, got;
    int flags;

    query_size();
    got = 0;
    while (WaitForChar(Input(), 500000)) {
        n = Read(Input(), buf, sizeof(buf));
        if (n <= 0)
            break;
        km_feed(&km, buf, (unsigned long)n, out, &flags);
        if (flags & KM_RESIZED)
            break;
        if (++got > 8)
            break;
    }
}

struct conread {
    struct MsgPort *port;
    struct StandardPacket *sp;
    struct FileHandle *fh;
    unsigned char buf[128];
    int pending;
};

static void
conread_queue(struct conread *c)
{
    struct StandardPacket *sp = c->sp;

    sp->sp_Msg.mn_Node.ln_Name = (char *)&sp->sp_Pkt;
    sp->sp_Pkt.dp_Link = &sp->sp_Msg;
    sp->sp_Pkt.dp_Port = c->port;
    sp->sp_Pkt.dp_Type = ACTION_READ;
    sp->sp_Pkt.dp_Arg1 = c->fh->fh_Arg1;
    sp->sp_Pkt.dp_Arg2 = (LONG)c->buf;
    sp->sp_Pkt.dp_Arg3 = sizeof(c->buf);
    PutMsg(c->fh->fh_Type, &sp->sp_Msg);
    c->pending = 1;
}

/* Discard typeahead so raw-mode leftovers do not reach the Shell. */
static void
con_drain(void)
{
    unsigned char junk[64];
    LONG n;

    while (WaitForChar(Input(), 1)) {
        n = Read(Input(), junk, (LONG)sizeof(junk));
        if (n <= 0)
            break;
    }
}

/* A pending console ACTION_READ cannot be AbortIO'd.  Take a reply that
 * is already waiting first; only poke CSI 6n when the read is still
 * blocked.  Sending 6n when a reply was already queued left the cursor
 * report in the console buffer for the next Shell line. */
static void
conread_finish(struct conread *c)
{
    if (c->pending) {
        if (GetMsg(c->port) == NULL) {
            con_write(CSI "6n", 3);
            WaitPort(c->port);
            GetMsg(c->port);
        }
        c->pending = 0;
    }
    con_drain();
}

/* CON: turns Ctrl-C..F into break signals even in raw mode.  C/D/E go
 * to the pty; F hangs up locally. */
static int
handle_breaks(struct ssh *s, ULONG sigs)
{
    unsigned char c;
    int rc;

    rc = SSH_OK;
    if (sigs & SIGBREAKF_CTRL_C) {
        c = 3;
        rc = ssh_channel_send(s, &c, 1);
        if (rc != SSH_OK)
            return rc;
    }
    if (sigs & SIGBREAKF_CTRL_D) {
        c = 4;
        rc = ssh_channel_send(s, &c, 1);
        if (rc != SSH_OK)
            return rc;
    }
    if (sigs & SIGBREAKF_CTRL_E) {
        c = 5;
        rc = ssh_channel_send(s, &c, 1);
        if (rc != SSH_OK)
            return rc;
    }
    if (sigs & SIGBREAKF_CTRL_F)
        return 1;
    return 0;
}

static int
paste_emit(void *ctx, const unsigned char *p, unsigned long n)
{
    return ssh_channel_send((struct ssh *)ctx, p, n);
}

static int
session_loop(struct ssh *s, LONG sock)
{
    unsigned char out[128 * 8 + 8];
    struct conread cr;
    unsigned long o, k, i;
    ULONG sigs, portsig, brk;
    fd_set rfds;
    LONG n;
    int rc, flags, at_bol, tilde;

    memset(&cr, 0, sizeof(cr));
    cr.fh = (struct FileHandle *)BADDR(Input());
    cr.port = CreateMsgPort();
    cr.sp = (struct StandardPacket *)AllocVec(sizeof(struct StandardPacket),
        MEMF_PUBLIC | MEMF_CLEAR);
    if (cr.port == NULL || cr.sp == NULL || cr.fh->fh_Type == NULL) {
        rc = SSH_ERR_MEM;
        goto out;
    }
    portsig = 1UL << cr.port->mp_SigBit;
    conread_queue(&cr);
    at_bol = 1;
    tilde = 0;
    rc = SSH_OK;
    for (;;) {
        vt_flush(&vt);
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        /* User mask is the console reply only.  BREAK_MASK is Roadshow's
         * default SBTC_BREAKMASK: putting it in both makes Ctrl-C
         * ambiguous, and WaitSelect returns -1/EINTR for Ctrl-C. */
        sigs = portsig;
        n = WaitSelect(sock + 1, &rfds, NULL, NULL, NULL, &sigs);
        if (n < 0) {
            if (Errno() != EINTR) {
                rc = SSH_ERR_NET;
                break;
            }
            n = 0;
            sigs = 0;
        }
        if (n > 0 && FD_ISSET(sock, &rfds)) {
            rc = ssh_pump(s, 0);
            if (rc != SSH_OK)
                break;
        }
        brk = SetSignal(0, BREAK_MASK);
        if (brk & BREAK_MASK) {
            rc = handle_breaks(s, brk);
            if (rc == 1) {
                plat_log("\n*** Break: connection closed.\n");
                rc = SSH_OK;
                break;
            }
            if (rc != SSH_OK)
                break;
        }
        if ((sigs & portsig) && GetMsg(cr.port) != NULL) {
            cr.pending = 0;
            n = cr.sp->sp_Pkt.dp_Res1;
            if (n <= 0) {
                if (cr.sp->sp_Pkt.dp_Res2 == ERROR_BREAK) {
                    conread_queue(&cr);
                    continue;
                }
                break;
            }
            o = km_feed(&km, cr.buf, (unsigned long)n, out, &flags);
            /* ~. after a line end disconnects */
            k = 0;
            for (i = 0; i < o; i++) {
                if (tilde) {
                    tilde = 0;
                    if (out[i] == '.') {
                        plat_log("\nConnection closed.\n");
                        goto out;
                    }
                    if (out[i] != '~')
                        out[k++] = '~';
                } else if (at_bol && out[i] == '~') {
                    tilde = 1;
                    continue;
                }
                at_bol = out[i] == '\r' || out[i] == '\n';
                out[k++] = out[i];
            }
            if (flags & KM_CLOSE) {
                plat_log("\nConnection closed.\n");
                goto out;
            }
            if (k > 0) {
                rc = ssh_channel_send(s, out, k);
                if (rc != SSH_OK)
                    break;
            }
            if (flags & KM_PASTE) {
                rc = con_clip_paste(paste_emit, s);
                if (rc != SSH_OK)
                    break;
            }
            if (flags & KM_REQUERY)
                query_size();
            if (flags & KM_RESIZED) {
                rc = ssh_window_change(s, km.cols, km.rows);
                if (rc != SSH_OK)
                    break;
            }
            conread_queue(&cr);
        }
    }
out:
    vt_flush(&vt);
    /* Stop resize reports before finishing the read (avoids a late CSI). */
    con_write(RAW_OFF, RAW_OFF_LEN);
    con_write(CSI " p", 3);
    apply_reverse(0);
    if (cr.port != NULL && cr.sp != NULL)
        conread_finish(&cr);
    if (cr.sp != NULL)
        FreeVec(cr.sp);
    if (cr.port != NULL)
        DeleteMsgPort(cr.port);
    return rc == SSH_ERR_CLOSED ? SSH_OK : rc;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static long
ssh_main(void *unused)
{
    char user[64], host[128], idfile[256];
    const char *dest, *at, *term, *cmd;
    struct ssh_key *keys[3];
    unsigned long port, suffix_port;
    int nkeys, rc, i;
    struct ssh *s;
    LONG sock;
    static const char *defkeys[2] = {
        "ENVARC:ssh/id_ecdsa", "ENVARC:ssh/id_rsa"
    };

    (void)unused;
    dest = (const char *)args[A_DEST];
    port = args[A_PORT] ? *(LONG *)args[A_PORT] : 22;
    cmd = (const char *)args[A_CMD];
    if (cmd != NULL && cmd[0] == 0)
        cmd = NULL;
    interactive = cmd == NULL;
    reverse_wanted = interactive && args[A_REVERSE] != 0;
    term = args[A_TERM] ? (const char *)args[A_TERM] : "xterm";
    strncpy(kh_file, args[A_KH] ? (const char *)args[A_KH]
        : "ENVARC:ssh/known_hosts", sizeof(kh_file) - 1);

    user[0] = 0;
    at = strrchr(dest, '@');
    if (at != NULL) {
        i = (int)(at - dest);
        if (i >= (int)sizeof(user))
            i = sizeof(user) - 1;
        memcpy(user, dest, (unsigned long)i);
        user[i] = 0;
        dest = at + 1;
    }
    if (args[A_USER])
        strncpy(user, (const char *)args[A_USER], sizeof(user) - 1);
    if (user[0] == 0 && GetVar("USER", user, sizeof(user), 0) <= 0
            && GetVar("LOGNAME", user, sizeof(user), 0) <= 0) {
        ssh_errorf("ssh: no user name: use user@host, USER=name or "
            "SetEnv USER name");
        return RETURN_ERROR;
    }
    memset(host, 0, sizeof(host));
    strncpy(host, dest, sizeof(host) - 1);
    /* host:port or [v6]:port; an explicit P=/-P wins */
    if (dest_split_port(host, &suffix_port) && args[A_PORT] == 0)
        port = suffix_port;

    vt_init(&vt, vt_emit, NULL);
    vt.reverse = reverse_wanted;
    vt.clip = vt_clip;
    km_init(&km, &vt);

    if (sc_init() != 0) {
        ssh_errorf("ssh: crypto initialisation failed");
        return RETURN_FAIL;
    }
    nkeys = 0;
    if (args[A_ID]) {
        strncpy(idfile, (const char *)args[A_ID], sizeof(idfile) - 1);
        keys[0] = key_load(idfile, 0);
        if (keys[0] != NULL)
            nkeys = 1;
    } else {
        for (i = 0; i < 2; i++) {
            keys[nkeys] = key_load(defkeys[i], 1);
            if (keys[nkeys] != NULL)
                nkeys++;
        }
    }

    SocketBase = OpenLibrary("bsdsocket.library", 4);
    if (SocketBase == NULL) {
        ssh_errorf("ssh: no TCP/IP stack (bsdsocket.library)");
        rc = RETURN_FAIL;
        goto done;
    }
    sock = tcp_connect(host, port);
    if (sock < 0) {
        rc = RETURN_ERROR;
        goto done;
    }
    s = ssh_new((void *)sock, host, port);
    if (s == NULL) {
        CloseSocket(sock);
        rc = RETURN_FAIL;
        goto done;
    }
    s->verbose = args[A_VERBOSE] != 0;
    rc = ssh_handshake(s);
    if (rc == SSH_OK)
        rc = ssh_auth(s, user, NULL, keys, nkeys);
    if (rc == SSH_OK && interactive) {
        set_raw(1);
        vt.reverse = reverse_wanted && have_window;
        vt.npens = have_window ? con_screen_pens() : 8;
        apply_reverse(1);
        initial_size();
    }
    if (rc == SSH_OK)
        rc = ssh_session_open(s, interactive ? term : NULL, km.cols, km.rows,
            cmd);
    if (rc == SSH_OK && interactive) {
        con_write(RAW_ON, RAW_ON_LEN);
        rc = session_loop(s, sock);
        /* RAW_OFF / cursor-on / drain happen inside session_loop before SetMode */
    } else if (rc == SSH_OK) {
        ssh_channel_eof(s);
        do {
            rc = ssh_pump(s, 1);
        } while (rc == SSH_OK);
        if (rc == SSH_ERR_CLOSED)
            rc = SSH_OK;
    }
    apply_reverse(0);
    set_raw(0);
    if (rc == SSH_OK) {
        long st = s->chans[0].exit_status;
        rc = st > 0 ? (int)st : RETURN_OK;
    } else {
        rc = RETURN_ERROR;
    }
    ssh_free(s);
    CloseSocket(sock);
done:
    for (i = 0; i < nkeys; i++)
        key_free(keys[i]);
    if (SocketBase != NULL)
        CloseLibrary(SocketBase);
    sc_done();
    return rc;
}

/* called by amissh_start.s */
LONG
amiga_main(VOID)
{
    struct StackSwapStruct sss;
    struct RDArgs *rd;
    APTR stack;
    LONG rc;

    SysBase = *(struct ExecBase **)4L;
    DOSBase = (struct DosLibrary *)OpenLibrary("dos.library", 37);
    if (DOSBase == NULL)
        return RETURN_FAIL;
    (void)version;
    memset(args, 0, sizeof(args));
    rd = ReadArgs((STRPTR)TEMPLATE, args, NULL);
    if (rd == NULL) {
        PrintFault(IoErr(), (STRPTR)"SSH");
        CloseLibrary((struct Library *)DOSBase);
        return RETURN_ERROR;
    }
    rc = RETURN_FAIL;
    stack = AllocVec(MAIN_STACK, MEMF_ANY);
    if (stack != NULL) {
        sss.stk_Lower = stack;
        sss.stk_Upper = (ULONG)stack + MAIN_STACK;
        sss.stk_Pointer = (APTR)sss.stk_Upper;
        rc = atls_stack_call(&sss, (LONG (*)(APTR))ssh_main, NULL);
        FreeVec(stack);
    } else {
        PrintFault(ERROR_NO_FREE_STORE, (STRPTR)"SSH");
    }
    apply_reverse(0);
    set_raw(0);
    atls_mb_platform_cleanup();
    FreeArgs(rd);
    CloseLibrary((struct Library *)DOSBase);
    return rc;
}
