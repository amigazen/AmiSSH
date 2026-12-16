/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * ssh_amiga_lib.c - Sesshin SSH CLI wired to amissh.library.
 *
 * Same ReadArgs / console / VT behaviour as the standalone plat_amiga.c,
 * but the protocol core lives in amissh.library (OpenLibrary).  Build with:
 *
 *   make -C Source -f makefile.ac wired
 *
 * Produces Source/obj-acNNNN/SSH-amissh.  Requires amissh.library on LIBS:.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/execbase.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/rdargs.h>
#include <dos/var.h>
#include <utility/tagitem.h>

#include <proto/exec.h>
#include <proto/dos.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>        /* FIONBIO */
#include <sys/errno.h>
#include <netinet/in.h>
#include <netdb.h>
#include <proto/bsdsocket.h>

#include <libraries/amissh.h>
#include <proto/amissh.h>

#include "core/sys.h"
#include "term/vtfilter.h"
#include "con_clip.h"
#include "dest.h"

/* P=PORT=-P: keywords are case-insensitive, so -P and -p both work. */
#define TEMPLATE "DEST/A,-P=PORT/K/N,L=USER/K,I=IDENTITY/K,T=TERM/K," \
                 "K=KNOWNHOSTS/K,V=VERBOSE/S,REV=REVERSE/S,CMD/F"
enum { A_DEST, A_PORT, A_USER, A_ID, A_TERM, A_KH, A_VERBOSE, A_REVERSE,
       A_CMD, A_N };

#define CSI "\x9b"
#define RAW_ON     CSI "11;12;13;21{"
#define RAW_OFF    CSI "2;4;11;12;13;21}"
#define RAW_ON_LEN  13
#define RAW_OFF_LEN 17

static const char version[] = "$VER: SSH 0.1 (13.12.2026) Sesshin/amissh";

struct ExecBase *SysBase = NULL;
struct DosLibrary *DOSBase = NULL;
struct Library *SocketBase = NULL;
struct Library *AmiSshBase = NULL;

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

static void
cli_log(void *ctx, const char *msg)
{
    (void)ctx;
    vt_flush(&vt);
    con_write(msg, strlen(msg));
}

static void
cli_output(void *ctx, int ext, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    (void)ext;
    if (interactive)
        vt_write(&vt, p, n);
    else
        con_write(p, n);
}

static long
cli_prompt(void *ctx, const char *prompt, char *buf, unsigned long len,
           int echo)
{
    unsigned char line[256];
    unsigned long n;
    LONG r;

    (void)ctx;
    con_write(prompt, strlen(prompt));
    if (!echo)
        set_raw(1);
    n = 0;
    for (;;) {
        r = Read(Input(), line, 1);
        if (r <= 0)
            break;
        if (line[0] == '\r' || line[0] == '\n')
            break;
        if ((line[0] == 8 || line[0] == 127) && n > 0) {
            n--;
            if (echo)
                con_write("\b \b", 3);
            continue;
        }
        if (n + 1 < len && line[0] >= 32) {
            buf[n++] = (char)line[0];
            if (echo)
                con_write(line, 1);
        }
    }
    buf[n] = 0;
    if (!echo)
        con_write("\n", 1);
    return (long)n;
}

static void
cli_errorf(const char *fmt, ...)
{
    /* dos.library VPrintf: no vsnprintf in the wired binary. */
    va_list ap;

    va_start(ap, fmt);
    VPrintf((STRPTR)fmt, ap);
    va_end(ap);
    PutStr("\n");
}

static LONG
tcp_connect(const char *host, unsigned long port)
{
    struct sockaddr_in sa;
    struct hostent *he;
    LONG fd, nb;

    he = gethostbyname((STRPTR)host);
    if (he == NULL || he->h_addrtype != AF_INET) {
        cli_errorf("ssh: unknown host %s", host);
        return -1;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        cli_errorf("ssh: no socket");
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = (UWORD)port;
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        cli_errorf("ssh: connect to %s port %lu failed (error %ld)", host,
            port, (long)Errno());
        CloseSocket(fd);
        return -1;
    }
    nb = 1;
    IoctlSocket(fd, FIONBIO, (char *)&nb);
    return fd;
}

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

/* Take an already-queued reply first; only CSI 6n if still blocked.
 * Otherwise the cursor report leaks into the Shell typeahead. */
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

static LONG
ssh_wait_process(struct SSHSession *s, ULONG extrasigs, ULONG *got)
{
    LONG sock;
    fd_set rfds, wfds;
    ULONG sigs;
    LONG n;

    sock = SshGetSocket(s);
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    sigs = extrasigs;
    if (SshWantWrite(s)) {
        FD_ZERO(&wfds);
        FD_SET(sock, &wfds);
        n = WaitSelect(sock + 1, &rfds, &wfds, NULL, NULL, &sigs);
    } else {
        n = WaitSelect(sock + 1, &rfds, NULL, NULL, NULL, &sigs);
    }
    if (n < 0) {
        /* Ctrl-C is SBTC_BREAKMASK: -1/EINTR, mask contents undefined.
         * Session loops pass got and treat EINTR as a signal wakeup;
         * connect/auth pass NULL and still abort. */
        if (Errno() == EINTR && got != NULL) {
            *got = 0;
            return SSHERR_WOULDBLOCK;
        }
        return SSHERR_NET;
    }
    if (got != NULL)
        *got = sigs;
    return SshProcess(s);
}

static LONG
run_until_ok(struct SSHSession *s, LONG (*step)(void *), void *arg)
{
    LONG r;

    for (;;) {
        r = step(arg);
        if (r != SSHERR_WOULDBLOCK)
            return r;
        r = ssh_wait_process(s, 0, NULL);
        if (r != SSHERR_OK && r != SSHERR_WOULDBLOCK)
            return r;
    }
}

static LONG
step_connect(void *arg)
{
    return SshConnect((struct SSHSession *)arg);
}

struct auth_arg {
    struct SSHSession *s;
    struct TagItem *tags;
};

static LONG
step_auth(void *arg)
{
    struct auth_arg *a = (struct auth_arg *)arg;
    return SshAuthA(a->s, a->tags);
}

static void
drain_channel(struct SSHSession *s, struct SSHChannel *ch)
{
    unsigned char buf[512];
    LONG n;

    (void)s;
    for (;;) {
        n = SshChannelRead(ch, buf, (LONG)sizeof(buf));
        if (n <= 0)
            break;
        cli_output(NULL, 0, buf, (unsigned long)n);
    }
    for (;;) {
        n = SshChannelReadExt(ch, buf, (LONG)sizeof(buf));
        if (n <= 0)
            break;
        cli_output(NULL, 1, buf, (unsigned long)n);
    }
}

static LONG
lib_send(struct SSHChannel *ch, const unsigned char *p, unsigned long n)
{
    LONG rc;

    rc = SshChannelWrite(ch, (APTR)p, (LONG)n);
    if (rc == SSHERR_WOULDBLOCK)
        return SSHERR_OK;
    if (rc < 0)
        return rc;
    return SSHERR_OK;
}

static LONG
handle_breaks(struct SSHChannel *ch, ULONG sigs)
{
    unsigned char c;
    LONG rc;

    rc = SSHERR_OK;
    if (sigs & SIGBREAKF_CTRL_C) {
        c = 3;
        rc = lib_send(ch, &c, 1);
        if (rc != SSHERR_OK)
            return rc;
    }
    if (sigs & SIGBREAKF_CTRL_D) {
        c = 4;
        rc = lib_send(ch, &c, 1);
        if (rc != SSHERR_OK)
            return rc;
    }
    if (sigs & SIGBREAKF_CTRL_E) {
        c = 5;
        rc = lib_send(ch, &c, 1);
        if (rc != SSHERR_OK)
            return rc;
    }
    if (sigs & SIGBREAKF_CTRL_F)
        return 1;
    return 0;
}

static int
paste_emit(void *ctx, const unsigned char *p, unsigned long n)
{
    return (int)lib_send((struct SSHChannel *)ctx, p, n);
}

static LONG
session_loop(struct SSHSession *s, struct SSHChannel *ch)
{
    unsigned char out[128 * 8 + 8];
    struct conread cr;
    unsigned long o, k, i;
    ULONG sigs, portsig, brk;
    LONG n, rc, sock;
    int flags, at_bol, tilde;

    memset(&cr, 0, sizeof(cr));
    cr.fh = (struct FileHandle *)BADDR(Input());
    cr.port = CreateMsgPort();
    cr.sp = (struct StandardPacket *)AllocVec(sizeof(struct StandardPacket),
        MEMF_PUBLIC | MEMF_CLEAR);
    if (cr.port == NULL || cr.sp == NULL || cr.fh->fh_Type == NULL) {
        rc = SSHERR_MEM;
        goto out;
    }
    portsig = 1UL << cr.port->mp_SigBit;
    conread_queue(&cr);
    at_bol = 1;
    tilde = 0;
    rc = SSHERR_OK;
    sock = SshGetSocket(s);
    for (;;) {
        vt_flush(&vt);
        rc = ssh_wait_process(s, portsig, &sigs);
        if (rc == SSHERR_CLOSED) {
            rc = SSHERR_OK;
            break;
        }
        if (rc != SSHERR_OK && rc != SSHERR_WOULDBLOCK)
            break;
        drain_channel(s, ch);
        brk = SetSignal(0, BREAK_MASK);
        if (brk & BREAK_MASK) {
            rc = handle_breaks(ch, brk);
            if (rc == 1) {
                cli_log(NULL, "\n*** Break: connection closed.\n");
                rc = SSHERR_OK;
                break;
            }
            if (rc != SSHERR_OK)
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
            k = 0;
            for (i = 0; i < o; i++) {
                if (tilde) {
                    tilde = 0;
                    if (out[i] == '.') {
                        cli_log(NULL, "\nConnection closed.\n");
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
                cli_log(NULL, "\nConnection closed.\n");
                goto out;
            }
            if (k > 0) {
                rc = SshChannelWrite(ch, out, (LONG)k);
                if (rc < 0 && rc != SSHERR_WOULDBLOCK)
                    break;
                if (rc == SSHERR_WOULDBLOCK)
                    rc = SSHERR_OK;
            }
            if (flags & KM_PASTE) {
                rc = con_clip_paste(paste_emit, ch);
                if (rc != SSHERR_OK)
                    break;
            }
            if (flags & KM_REQUERY)
                query_size();
            if (flags & KM_RESIZED) {
                rc = SshChannelWindowChange(ch, km.cols, km.rows);
                if (rc != SSHERR_OK)
                    break;
            }
            conread_queue(&cr);
        }
        (void)sock;
    }
out:
    vt_flush(&vt);
    con_write(RAW_OFF, RAW_OFF_LEN);
    con_write(CSI " p", 3);
    apply_reverse(0);
    if (cr.port != NULL && cr.sp != NULL)
        conread_finish(&cr);
    if (cr.sp != NULL)
        FreeVec(cr.sp);
    if (cr.port != NULL)
        DeleteMsgPort(cr.port);
    return rc == SSHERR_CLOSED ? SSHERR_OK : rc;
}

static long
ssh_main(void *unused)
{
    char user[64], host[128], idfile[256];
    const char *dest, *at, *term, *cmd;
    unsigned long port, suffix_port;
    LONG sock, rc, st;
    int i;
    struct SSHSession *s;
    struct SSHChannel *ch;
    struct TagItem otags[12];
    struct TagItem atags[5];
    struct TagItem ctags[6];
    struct auth_arg aa;
    static const char *defkeys[2] = {
        "ENVARC:ssh/id_ecdsa", "ENVARC:ssh/id_rsa"
    };

    (void)unused;
    s = NULL;
    ch = NULL;
    sock = -1;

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
        cli_errorf("ssh: no user name: use user@host, USER=name or "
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

    AmiSshBase = OpenLibrary(AMISSHNAME, AMISSHVERSION);
    if (AmiSshBase == NULL) {
        cli_errorf("ssh: no %s", AMISSHNAME);
        return RETURN_FAIL;
    }
    SocketBase = OpenLibrary("bsdsocket.library", 4);
    if (SocketBase == NULL) {
        cli_errorf("ssh: no TCP/IP stack (bsdsocket.library)");
        rc = RETURN_FAIL;
        goto done;
    }

    sock = tcp_connect(host, port);
    if (sock < 0) {
        rc = RETURN_ERROR;
        goto done;
    }

    i = 0;
    otags[i].ti_Tag = SSHA_Host;
    otags[i++].ti_Data = (ULONG)host;
    otags[i].ti_Tag = SSHA_Port;
    otags[i++].ti_Data = port;
    otags[i].ti_Tag = SSHA_User;
    otags[i++].ti_Data = (ULONG)user;
    otags[i].ti_Tag = SSHA_Socket;
    otags[i++].ti_Data = (ULONG)sock;
    otags[i].ti_Tag = SSHA_SocketBase;
    otags[i++].ti_Data = (ULONG)SocketBase;
    otags[i].ti_Tag = SSHA_KnownHosts;
    otags[i++].ti_Data = (ULONG)kh_file;
    otags[i].ti_Tag = SSHA_Verbose;
    otags[i++].ti_Data = args[A_VERBOSE] ? 1 : 0;
    otags[i].ti_Tag = SSHA_LogFn;
    otags[i++].ti_Data = (ULONG)cli_log;
    otags[i].ti_Tag = SSHA_PromptFn;
    otags[i++].ti_Data = (ULONG)cli_prompt;
    otags[i].ti_Tag = SSHA_OutputFn;
    otags[i++].ti_Data = (ULONG)cli_output;
    otags[i].ti_Tag = TAG_DONE;
    otags[i].ti_Data = 0;

    s = SshOpenA(otags);
    if (s == NULL) {
        cli_errorf("ssh: SshOpen failed");
        rc = RETURN_FAIL;
        goto done;
    }

    rc = run_until_ok(s, step_connect, s);
    if (rc != SSHERR_OK)
        goto fail;

    i = 0;
    if (args[A_ID]) {
        strncpy(idfile, (const char *)args[A_ID], sizeof(idfile) - 1);
        atags[i].ti_Tag = SSHA_IdentityFile;
        atags[i++].ti_Data = (ULONG)idfile;
    } else {
        atags[i].ti_Tag = SSHA_IdentityFile;
        atags[i++].ti_Data = (ULONG)defkeys[0];
        atags[i].ti_Tag = SSHA_IdentityFile;
        atags[i++].ti_Data = (ULONG)defkeys[1];
    }
    atags[i].ti_Tag = TAG_DONE;
    atags[i].ti_Data = 0;
    aa.s = s;
    aa.tags = atags;
    rc = run_until_ok(s, step_auth, &aa);
    if (rc != SSHERR_OK)
        goto fail;

    if (interactive) {
        set_raw(1);
        vt.reverse = reverse_wanted && have_window;
        vt.npens = have_window ? con_screen_pens() : 8;
        apply_reverse(1);
        initial_size();
    }

    i = 0;
    if (interactive) {
        ctags[i].ti_Tag = SSHA_Term;
        ctags[i++].ti_Data = (ULONG)term;
        ctags[i].ti_Tag = SSHA_Cols;
        ctags[i++].ti_Data = km.cols;
        ctags[i].ti_Tag = SSHA_Rows;
        ctags[i++].ti_Data = km.rows;
    }
    if (cmd != NULL) {
        ctags[i].ti_Tag = SSHA_Command;
        ctags[i++].ti_Data = (ULONG)cmd;
    }
    ctags[i].ti_Tag = TAG_DONE;
    ctags[i].ti_Data = 0;

    ch = SshChannelOpenA(s, ctags);
    if (ch == NULL) {
        rc = SSHERR_FAIL;
        goto fail;
    }
    while (!SshChannelReady(ch)) {
        rc = ssh_wait_process(s, 0, NULL);
        if (rc != SSHERR_OK && rc != SSHERR_WOULDBLOCK)
            goto fail;
    }

    if (interactive) {
        con_write(RAW_ON, RAW_ON_LEN);
        rc = session_loop(s, ch);
    } else {
        SshChannelSendEOF(ch);
        do {
            rc = ssh_wait_process(s, 0, NULL);
            drain_channel(s, ch);
        } while (rc == SSHERR_OK || rc == SSHERR_WOULDBLOCK);
        if (rc == SSHERR_CLOSED)
            rc = SSHERR_OK;
    }

    apply_reverse(0);
    set_raw(0);
    if (rc == SSHERR_OK) {
        st = SshChannelExitStatus(ch);
        rc = st > 0 ? st : RETURN_OK;
    } else {
        rc = RETURN_ERROR;
    }
    goto done;

fail:
    apply_reverse(0);
    set_raw(0);
    rc = RETURN_ERROR;
done:
    if (ch != NULL)
        SshChannelClose(ch);
    if (s != NULL)
        SshClose(s);
    if (sock >= 0)
        CloseSocket(sock);
    if (SocketBase != NULL)
        CloseLibrary(SocketBase);
    if (AmiSshBase != NULL)
        CloseLibrary(AmiSshBase);
    return rc;
}

LONG
amiga_main(VOID)
{
    struct RDArgs *rd;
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
    /* Crypto stack lives in amissh.library; the CLI needs only a modest
     * Shell stack for WaitSelect and VT. */
    rc = ssh_main(NULL);
    apply_reverse(0);
    set_raw(0);
    FreeArgs(rd);
    CloseLibrary((struct Library *)DOSBase);
    return rc;
}
