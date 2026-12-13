/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amissh_funcs.c - Public LVOs and plain C API for amissh.library.
 *
 * Each LVO binds the session's SocketBase into the plat layer, then
 * drives the portable core.  Emulator tests call the assh_* helpers
 * directly (m68krun cannot LoadSeg a library).
 */

#include <exec/types.h>
#include <exec/semaphores.h>
#include <utility/tagitem.h>
#include <proto/exec.h>

#include <libraries/amissh.h>
#include "compiler.h"
#include "private/amisshbase.h"
#include "private/assh_internal.h"
#include "amissh_funcs.h"
#include "plat/plat.h"
#include "core/sys.h"
#include "crypto/ssh_crypto.h"

/* Defined here so emulator tests can link without StartUp.o. */
struct AmiSshBase *AmiSshBase = NULL;

/* Bound by assh_session_bind_io for bsdsocket pragmas in assh_plat.c. */
struct Library *SocketBase = NULL;

VOID
assh_session_bind_io(struct SSHSession *s)
{
    if (s != NULL && s->ss_SocketBase != NULL)
        SocketBase = s->ss_SocketBase;
}

VOID
assh_conn_inc(struct AmiSshBase *base)
{
    if (base == NULL)
        return;
    ObtainSemaphore(&base->asb_TaskSema);
    base->asb_ConnCount++;
    ReleaseSemaphore(&base->asb_TaskSema);
}

VOID
assh_conn_dec(struct AmiSshBase *base)
{
    if (base == NULL)
        return;
    ObtainSemaphore(&base->asb_TaskSema);
    if (base->asb_ConnCount > 0)
        base->asb_ConnCount--;
    ReleaseSemaphore(&base->asb_TaskSema);
}

static ULONG
tag_ulong(struct TagItem *t, ULONG tag, ULONG def)
{
    while (t != NULL && t->ti_Tag != TAG_DONE) {
        if (t->ti_Tag == TAG_IGNORE) {
            t++;
            continue;
        }
        if (t->ti_Tag == TAG_MORE) {
            t = (struct TagItem *)t->ti_Data;
            continue;
        }
        if (t->ti_Tag == TAG_SKIP) {
            t += 1 + t->ti_Data;
            continue;
        }
        if (t->ti_Tag == tag)
            return t->ti_Data;
        t++;
    }
    return def;
}

static STRPTR
tag_str(struct TagItem *t, ULONG tag)
{
    return (STRPTR)tag_ulong(t, tag, 0);
}

static const char *
sess_known_hosts(void *ctx)
{
    struct SSHSession *s = (struct SSHSession *)ctx;
    if (s->ss_KnownHosts[0] != 0)
        return s->ss_KnownHosts;
    return "ENVARC:ssh/known_hosts";
}

static void
sess_log(void *ctx, const char *msg)
{
    struct SSHSession *s = (struct SSHSession *)ctx;

    if (s->ss_LogFn != NULL)
        s->ss_LogFn(s->ss_HookCtx, msg);
    else
        plat_log(msg);
}

static void
sess_output(void *ctx, int ext, const unsigned char *p, unsigned long n)
{
    struct SSHSession *s = (struct SSHSession *)ctx;

    if (s->ss_OutputFn != NULL)
        s->ss_OutputFn(s->ss_HookCtx, ext, p, n);
    else
        plat_output(ext, p, n);
}

static long
sess_prompt(void *ctx, const char *prompt, char *buf, unsigned long len,
            int echo)
{
    struct SSHSession *s = (struct SSHSession *)ctx;

    if (s->ss_PromptFn != NULL)
        return s->ss_PromptFn(s->ss_HookCtx, prompt, buf, len, echo);
    return plat_prompt(prompt, buf, len, echo);
}

static void
sess_install_hooks(struct SSHSession *s)
{
    struct ssh_hooks h;

    memset(&h, 0, sizeof(h));
    h.ctx = s;
    h.known_hosts = sess_known_hosts;
    h.log = sess_log;
    h.output = sess_output;
    h.prompt = sess_prompt;
    ssh_set_hooks(s->ss_Core, &h);
}

struct SSHSession *
assh_open(struct AmiSshBase *base, struct TagItem *tags)
{
    struct SSHSession *s;
    STRPTR host, user, kh;
    LONG sock;
    ULONG port, verbose;
    struct Library *sbase;
    APTR errp;

    host = tag_str(tags, SSHA_Host);
    user = tag_str(tags, SSHA_User);
    sock = (LONG)tag_ulong(tags, SSHA_Socket, (ULONG)-1);
    port = tag_ulong(tags, SSHA_Port, 22);
    verbose = tag_ulong(tags, SSHA_Verbose, 0);
    kh = tag_str(tags, SSHA_KnownHosts);
    sbase = (struct Library *)tag_ulong(tags, SSHA_SocketBase, 0);
    errp = (APTR)tag_ulong(tags, SSHA_ErrnoPtr, 0);

    if (host == NULL || sock < 0)
        return NULL;

    if (sc_init() != 0)
        return NULL;

    s = (struct SSHSession *)calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    strncpy(s->ss_Host, host, sizeof(s->ss_Host) - 1);
    if (user != NULL)
        strncpy(s->ss_User, user, sizeof(s->ss_User) - 1);
    if (kh != NULL)
        strncpy(s->ss_KnownHosts, kh, sizeof(s->ss_KnownHosts) - 1);
    s->ss_Socket = sock;
    s->ss_SocketBase = sbase;
    s->ss_ErrnoPtr = errp;
    s->ss_Base = base;
    s->ss_LogFn = (void (*)(void *, const char *))
        tag_ulong(tags, SSHA_LogFn, 0);
    s->ss_PromptFn = (long (*)(void *, const char *, char *, unsigned long, int))
        tag_ulong(tags, SSHA_PromptFn, 0);
    s->ss_OutputFn = (void (*)(void *, int, const unsigned char *, unsigned long))
        tag_ulong(tags, SSHA_OutputFn, 0);
    s->ss_HookCtx = (void *)tag_ulong(tags, SSHA_HookCtx, 0);

    s->ss_Core = ssh_new((void *)sock, s->ss_Host, port);
    if (s->ss_Core == NULL) {
        free(s);
        return NULL;
    }
    s->ss_Core->verbose = verbose ? 1 : 0;
    s->ss_Core->sock_fd = sock;
    sess_install_hooks(s);
    if (base != NULL)
        assh_conn_inc(base);
    return s;
}

VOID
assh_close(struct SSHSession *s)
{
    int i;

    if (s == NULL)
        return;
    for (i = 0; i < s->ss_NKeys; i++)
        key_free(s->ss_Keys[i]);
    if (s->ss_Base != NULL)
        assh_conn_dec(s->ss_Base);
    ssh_free(s->ss_Core);
    free(s);
}

LONG
assh_connect(struct SSHSession *s)
{
    LONG r;

    if (s == NULL || s->ss_Core == NULL)
        return SSHERR_FAIL;
    assh_session_bind_io(s);
    r = ssh_connect_step(s->ss_Core);
    s->ss_LastError = r;
    return r;
}

LONG
assh_auth(struct SSHSession *s, struct TagItem *tags)
{
    STRPTR pw, id;
    struct ssh_key *k;
    LONG r;

    if (s == NULL || s->ss_Core == NULL)
        return SSHERR_FAIL;
    assh_session_bind_io(s);

    if (s->ss_Core->auth_state == SSH_AS_DONE)
        return SSHERR_OK;

    if (s->ss_Core->auth_state == SSH_AS_IDLE) {
        struct TagItem *t;

        pw = tag_str(tags, SSHA_Password);
        /* SSHA_IdentityFile may be repeated (OpenSSH-style). */
        for (t = tags; t != NULL && t->ti_Tag != TAG_DONE; t++) {
            if (t->ti_Tag == TAG_MORE) {
                t = (struct TagItem *)t->ti_Data;
                if (t == NULL)
                    break;
                t--;
                continue;
            }
            if (t->ti_Tag == SSHA_IdentityFile && s->ss_NKeys < 4) {
                id = (STRPTR)t->ti_Data;
                if (id != NULL) {
                    k = key_load(id, 1);
                    if (k != NULL)
                        s->ss_Keys[s->ss_NKeys++] = k;
                }
            }
        }
        if (s->ss_User[0] == 0) {
            STRPTR u = tag_str(tags, SSHA_User);
            if (u != NULL)
                strncpy(s->ss_User, u, sizeof(s->ss_User) - 1);
        }
        r = ssh_auth_start(s->ss_Core, s->ss_User, pw, s->ss_Keys,
            s->ss_NKeys);
        if (r != SSH_OK) {
            s->ss_LastError = r;
            return r;
        }
    }
    r = ssh_auth_step(s->ss_Core);
    s->ss_LastError = r;
    return r;
}

LONG
assh_process(struct SSHSession *s)
{
    LONG r;

    if (s == NULL || s->ss_Core == NULL)
        return SSHERR_FAIL;
    assh_session_bind_io(s);
    r = ssh_process(s->ss_Core);
    s->ss_LastError = r;
    return r;
}

static struct SSHChannel *
assh_wrap_channel(struct SSHSession *s, struct ssh_channel *c)
{
    struct SSHChannel *ch;

    if (c == NULL)
        return NULL;
    ch = (struct SSHChannel *)calloc(1, sizeof(*ch));
    if (ch == NULL)
        return NULL;
    ch->sc_Session = s;
    ch->sc_Chan = c;
    return ch;
}

struct SSHChannel *
assh_channel_open(struct SSHSession *s, struct TagItem *tags)
{
    struct SSHChannel *ch;
    struct ssh_channel *c;
    STRPTR term, cmd, subsys;
    ULONG cols, rows;
    LONG r;
    int i;

    if (s == NULL || s->ss_Core == NULL)
        return NULL;
    assh_session_bind_io(s);

    term = tag_str(tags, SSHA_Term);
    cmd = tag_str(tags, SSHA_Command);
    subsys = tag_str(tags, SSHA_Subsystem);
    cols = tag_ulong(tags, SSHA_Cols, 80);
    rows = tag_ulong(tags, SSHA_Rows, 24);

    /* resume an in-progress open */
    if (s->ss_Core->chop != NULL) {
        r = ssh_channel_open_step(s->ss_Core);
        if (r == SSH_ERR_WOULDBLOCK)
            return NULL;
        if (r != SSH_OK)
            return NULL;
        c = s->ss_Core->chop;
        if (c == NULL) {
            c = NULL;
            for (i = 0; i < SSH_MAX_CHANNELS; i++) {
                if (s->ss_Core->chans[i].in_use
                        && s->ss_Core->chans[i].open)
                    c = &s->ss_Core->chans[i];
            }
        }
        return assh_wrap_channel(s, c);
    }

    c = ssh_channel_alloc(s->ss_Core);
    if (c == NULL)
        return NULL;
    r = ssh_channel_open_start(s->ss_Core, c, term, cols, rows, cmd, subsys);
    if (r != SSH_OK)
        return NULL;
    r = ssh_channel_open_step(s->ss_Core);
    if (r == SSH_ERR_WOULDBLOCK)
        return assh_wrap_channel(s, c);
    if (r != SSH_OK)
        return NULL;
    return assh_wrap_channel(s, c);
}

LONG
assh_channel_read(struct SSHChannel *ch, APTR buf, LONG len)
{
    long n;

    if (ch == NULL || ch->sc_Chan == NULL || len <= 0)
        return SSHERR_FAIL;
    assh_session_bind_io(ch->sc_Session);
    n = ssh_channel_read(ch->sc_Session->ss_Core, ch->sc_Chan,
        (unsigned char *)buf, (unsigned long)len);
    return (LONG)n;
}

LONG
assh_channel_read_ext(struct SSHChannel *ch, APTR buf, LONG len)
{
    long n;

    if (ch == NULL || ch->sc_Chan == NULL || len <= 0)
        return SSHERR_FAIL;
    assh_session_bind_io(ch->sc_Session);
    n = ssh_channel_read_ext(ch->sc_Session->ss_Core, ch->sc_Chan,
        (unsigned char *)buf, (unsigned long)len);
    return (LONG)n;
}

LONG
assh_channel_write(struct SSHChannel *ch, APTR buf, LONG len)
{
    int r;

    if (ch == NULL || ch->sc_Chan == NULL || len < 0)
        return SSHERR_FAIL;
    assh_session_bind_io(ch->sc_Session);
    r = ssh_channel_write(ch->sc_Session->ss_Core, ch->sc_Chan,
        (const unsigned char *)buf, (unsigned long)len);
    if (r == SSH_OK)
        return len;
    return (LONG)r;
}

LONG
assh_channel_eof(struct SSHChannel *ch)
{
    if (ch == NULL)
        return SSHERR_FAIL;
    assh_session_bind_io(ch->sc_Session);
    return (LONG)ssh_channel_eof_ch(ch->sc_Session->ss_Core, ch->sc_Chan);
}

LONG
assh_channel_exit_status(struct SSHChannel *ch)
{
    if (ch == NULL || ch->sc_Chan == NULL)
        return -1;
    return (LONG)ch->sc_Chan->exit_status;
}

LONG
assh_channel_ready(struct SSHChannel *ch)
{
    if (ch == NULL || ch->sc_Chan == NULL)
        return 0;
    if (!ch->sc_Chan->open)
        return 0;
    if (ch->sc_Chan->chop_state != SSH_CHOP_DONE
            && ch->sc_Chan->chop_state != SSH_CHOP_IDLE)
        return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* LVO trampolines                                                     */
/* ------------------------------------------------------------------ */

struct SSHSession * __ASM__ __SAVE_DS__
SshOpenA(__REG__(a6, struct AmiSshBase *base),
         __REG__(a0, struct TagItem *tags))
{
    AmiSshBase = base;
    return assh_open(base, tags);
}

VOID __ASM__ __SAVE_DS__
SshClose(__REG__(a6, struct AmiSshBase *base),
         __REG__(a0, struct SSHSession *s))
{
    (void)base;
    assh_close(s);
}

LONG __ASM__ __SAVE_DS__
SshConnect(__REG__(a6, struct AmiSshBase *base),
           __REG__(a0, struct SSHSession *s))
{
    (void)base;
    return assh_connect(s);
}

LONG __ASM__ __SAVE_DS__
SshAuthA(__REG__(a6, struct AmiSshBase *base),
         __REG__(a0, struct SSHSession *s),
         __REG__(a1, struct TagItem *tags))
{
    (void)base;
    return assh_auth(s, tags);
}

LONG __ASM__ __SAVE_DS__
SshGetSocket(__REG__(a6, struct AmiSshBase *base),
             __REG__(a0, struct SSHSession *s))
{
    (void)base;
    return s != NULL ? s->ss_Socket : -1;
}

LONG __ASM__ __SAVE_DS__
SshWantWrite(__REG__(a6, struct AmiSshBase *base),
             __REG__(a0, struct SSHSession *s))
{
    (void)base;
    if (s == NULL || s->ss_Core == NULL)
        return 0;
    return ssh_want_write(s->ss_Core) ? 1 : 0;
}

LONG __ASM__ __SAVE_DS__
SshProcess(__REG__(a6, struct AmiSshBase *base),
           __REG__(a0, struct SSHSession *s))
{
    (void)base;
    return assh_process(s);
}

struct SSHChannel * __ASM__ __SAVE_DS__
SshChannelOpenA(__REG__(a6, struct AmiSshBase *base),
                __REG__(a0, struct SSHSession *s),
                __REG__(a1, struct TagItem *tags))
{
    (void)base;
    return assh_channel_open(s, tags);
}

LONG __ASM__ __SAVE_DS__
SshChannelRead(__REG__(a6, struct AmiSshBase *base),
               __REG__(a0, struct SSHChannel *ch),
               __REG__(a1, APTR buf),
               __REG__(d0, LONG len))
{
    (void)base;
    return assh_channel_read(ch, buf, len);
}

LONG __ASM__ __SAVE_DS__
SshChannelReadExt(__REG__(a6, struct AmiSshBase *base),
                  __REG__(a0, struct SSHChannel *ch),
                  __REG__(a1, APTR buf),
                  __REG__(d0, LONG len))
{
    (void)base;
    return assh_channel_read_ext(ch, buf, len);
}

LONG __ASM__ __SAVE_DS__
SshChannelWrite(__REG__(a6, struct AmiSshBase *base),
                __REG__(a0, struct SSHChannel *ch),
                __REG__(a1, APTR buf),
                __REG__(d0, LONG len))
{
    (void)base;
    return assh_channel_write(ch, buf, len);
}

LONG __ASM__ __SAVE_DS__
SshChannelSendEOF(__REG__(a6, struct AmiSshBase *base),
                  __REG__(a0, struct SSHChannel *ch))
{
    (void)base;
    return assh_channel_eof(ch);
}

LONG __ASM__ __SAVE_DS__
SshChannelClose(__REG__(a6, struct AmiSshBase *base),
                __REG__(a0, struct SSHChannel *ch))
{
    LONG r;

    (void)base;
    if (ch == NULL)
        return SSHERR_FAIL;
    assh_session_bind_io(ch->sc_Session);
    r = ssh_channel_close_ch(ch->sc_Session->ss_Core, ch->sc_Chan);
    free(ch);
    return r;
}

LONG __ASM__ __SAVE_DS__
SshChannelExitStatus(__REG__(a6, struct AmiSshBase *base),
                     __REG__(a0, struct SSHChannel *ch))
{
    (void)base;
    return assh_channel_exit_status(ch);
}

LONG __ASM__ __SAVE_DS__
SshChannelWindowChange(__REG__(a6, struct AmiSshBase *base),
                       __REG__(a0, struct SSHChannel *ch),
                       __REG__(d0, ULONG cols),
                       __REG__(d1, ULONG rows))
{
    (void)base;
    if (ch == NULL)
        return SSHERR_FAIL;
    assh_session_bind_io(ch->sc_Session);
    return (LONG)ssh_window_change_ch(ch->sc_Session->ss_Core, ch->sc_Chan,
        cols, rows);
}

STRPTR __ASM__ __SAVE_DS__
SshGetErrorString(__REG__(a6, struct AmiSshBase *base),
                  __REG__(d0, LONG code))
{
    static char buf[64];

    (void)base;
    switch (code) {
    case SSHERR_OK: return (STRPTR)"OK";
    case SSHERR_NET: return (STRPTR)"network error";
    case SSHERR_PROTO: return (STRPTR)"protocol error";
    case SSHERR_HOSTKEY: return (STRPTR)"host key verification failed";
    case SSHERR_AUTH: return (STRPTR)"authentication failed";
    case SSHERR_CLOSED: return (STRPTR)"connection closed";
    case SSHERR_MEM: return (STRPTR)"out of memory";
    case SSHERR_WOULDBLOCK: return (STRPTR)"would block";
    default:
        strcpy(buf, "error");
        return (STRPTR)buf;
    }
}

LONG __ASM__ __SAVE_DS__
SshHostKeyFingerprint(__REG__(a6, struct AmiSshBase *base),
                      __REG__(a0, struct SSHSession *s),
                      __REG__(a1, STRPTR out),
                      __REG__(d0, ULONG olen))
{
    (void)base;
    if (s == NULL || s->ss_Core == NULL || s->ss_Core->hostkey == NULL
            || out == NULL)
        return SSHERR_FAIL;
    return hostkey_fingerprint(s->ss_Core->hostkey, s->ss_Core->hostkey_len,
        out, olen) == 0 ? SSHERR_OK : SSHERR_FAIL;
}

LONG __ASM__ __SAVE_DS__
SshKnownHostsAdd(__REG__(a6, struct AmiSshBase *base),
                 __REG__(a0, struct SSHSession *s))
{
    (void)base;
    if (s == NULL || s->ss_Core == NULL || s->ss_Core->hostkey == NULL)
        return SSHERR_FAIL;
    return (LONG)hostkey_append(s->ss_Core, s->ss_Core->hostkey,
        s->ss_Core->hostkey_len);
}

LONG __ASM__ __SAVE_DS__
SshChannelReady(__REG__(a6, struct AmiSshBase *base),
                __REG__(a0, struct SSHChannel *ch))
{
    (void)base;
    return assh_channel_ready(ch);
}
