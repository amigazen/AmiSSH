/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * scp_amiga.c - Sesshin SCP CLI using SFTP (wired to amissh.library).
 *
 *   make -C Source -f makefile.ac scp
 *
 *   SCP [RECURSIVE] [PRESERVE] [PORT=] [USER=] [IDENTITY=] [VERBOSE]
 *       SRC/A/M DEST/A
 *
 * SRC/DEST are local Amiga paths or host:path.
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
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netdb.h>
#include <proto/bsdsocket.h>

#include <libraries/amissh.h>
#include <proto/amissh.h>

#include "core/sys.h"
#include "core/sftp.h"
#include "amissh_sftp_io.h"

#define TEMPLATE "SRC/A/M,DEST/A,R=RECURSIVE/S,P=PRESERVE/S," \
                 "-P=PORT/K/N,L=USER/K,I=IDENTITY/K,K=KNOWNHOSTS/K,V=VERBOSE/S"

enum {
    A_SRC, A_DEST, A_REC, A_PRES, A_PORT, A_USER, A_ID, A_KH, A_VERBOSE, A_N
};

static const char version[] = "$VER: SCP 0.1 (13.12.2026) Sesshin/amissh";

struct ExecBase *SysBase = NULL;
struct DosLibrary *DOSBase = NULL;
struct Library *SocketBase = NULL;
struct Library *AmiSshBase = NULL;

static LONG args[A_N];
static char kh_file[256];
static char idfile[256];
static int recursive;
static int raw_mode;
static const char *defkeys[2] = {
    "ENVARC:ssh/id_ecdsa",
    "ENVARC:ssh/id_rsa"
};

struct endpoint {
    int remote;
    char host[128];
    char user[64];
    char path[SFTP_PATH_MAX];
};

static void
con_write(const void *p, unsigned long n)
{
    Write(Output(), (APTR)p, (LONG)n);
}

static void
set_raw(int on)
{
    if (on != raw_mode) {
        SetMode(Input(), on ? 1 : 0);
        raw_mode = on;
    }
}

static void
cli_errorf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    VPrintf((STRPTR)fmt, ap);
    va_end(ap);
    PutStr("\n");
}

static void
cli_log(void *ctx, const char *msg)
{
    (void)ctx;
    if (msg != NULL)
        PutStr((STRPTR)msg);
}

/* Same no-echo path as SSH: raw console, no character echo for passwords. */
static long
cli_prompt(void *ctx, const char *prompt, char *buf, unsigned long len,
           int echo)
{
    unsigned char line[1];
    unsigned long n;
    LONG r;
    int was_raw;

    (void)ctx;
    con_write(prompt, strlen(prompt));
    was_raw = raw_mode;
    if (!echo)
        set_raw(1);
    n = 0;
    for (;;) {
        r = Read(Input(), line, 1);
        if (r <= 0)
            break;
        if (line[0] == '\r' || line[0] == '\n')
            break;
        if (line[0] == 3) {
            set_raw(was_raw);
            con_write("\n", 1);
            return -1;
        }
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
    set_raw(was_raw);
    if (!echo)
        con_write("\n", 1);
    return (long)n;
}

static int
parse_endpoint(const char *arg, struct endpoint *ep)
{
    const char *colon, *at;
    unsigned long n, un;

    memset(ep, 0, sizeof(*ep));
    colon = strrchr(arg, ':');
    if (colon == NULL || colon == arg || strchr(arg, ':') != colon) {
        ep->remote = 0;
        strncpy(ep->path, arg, sizeof(ep->path) - 1);
        return 0;
    }
    ep->remote = 1;
    n = (unsigned long)(colon - arg);
    at = (const char *)memchr(arg, '@', n);
    if (at != NULL) {
        un = (unsigned long)(at - arg);
        if (un >= sizeof(ep->user))
            un = sizeof(ep->user) - 1;
        memcpy(ep->user, arg, un);
        ep->user[un] = 0;
        arg = at + 1;
        n = (unsigned long)(colon - arg);
    }
    if (n >= sizeof(ep->host))
        n = sizeof(ep->host) - 1;
    memcpy(ep->host, arg, n);
    ep->host[n] = 0;
    strncpy(ep->path, colon[1] ? colon + 1 : ".", sizeof(ep->path) - 1);
    return 0;
}

static const char *
base_name(const char *p)
{
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, ':');
    const char *s = p;

    if (s1 != NULL && s1 + 1 > s)
        s = s1 + 1;
    if (s2 != NULL && s2 + 1 > s)
        s = s2 + 1;
    return s;
}

static void
join_path(char *out, unsigned long olen, const char *dir, const char *name)
{
    unsigned long n = (unsigned long)strlen(dir);

    if (n > 0 && (dir[n - 1] == '/' || dir[n - 1] == ':'))
        strncpy(out, dir, olen - 1);
    else {
        strncpy(out, dir, olen - 1);
        out[olen - 1] = 0;
        if (strlen(out) + 1 < olen)
            strcat(out, "/");
    }
    out[olen - 1] = 0;
    if (strlen(out) + strlen(name) < olen)
        strcat(out, name);
}

static LONG
tcp_connect(const char *host, unsigned long port)
{
    struct sockaddr_in sa;
    struct hostent *he;
    LONG fd, nb;

    he = gethostbyname((STRPTR)host);
    if (he == NULL || he->h_addrtype != AF_INET)
        return -1;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = (UWORD)port;
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        CloseSocket(fd);
        return -1;
    }
    nb = 1;
    IoctlSocket(fd, FIONBIO, (char *)&nb);
    return fd;
}

static LONG
ssh_wait(struct SSHSession *s)
{
    fd_set rfds, wfds;
    LONG sock, n;
    ULONG sigs;

    sock = SshGetSocket(s);
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    sigs = 0;
    if (SshWantWrite(s)) {
        FD_ZERO(&wfds);
        FD_SET(sock, &wfds);
        n = WaitSelect(sock + 1, &rfds, &wfds, NULL, NULL, &sigs);
    } else {
        n = WaitSelect(sock + 1, &rfds, NULL, NULL, NULL, &sigs);
    }
    if (n < 0)
        return SSHERR_NET;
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
        r = ssh_wait(s);
        if (r != SSHERR_OK && r != SSHERR_WOULDBLOCK)
            return r;
    }
}

static LONG step_connect(void *arg)
{
    return SshConnect((struct SSHSession *)arg);
}

struct auth_arg {
    struct SSHSession *s;
    struct TagItem *tags;
};

static LONG step_auth(void *arg)
{
    struct auth_arg *a = (struct auth_arg *)arg;
    return SshAuthA(a->s, a->tags);
}

struct dos_sink { BPTR fh; };
struct dos_src { BPTR fh; };

static int
sink_dos(void *ctx, const unsigned char *p, unsigned long n)
{
    struct dos_sink *d = (struct dos_sink *)ctx;
    return Write(d->fh, (APTR)p, (LONG)n) == (LONG)n ? 0 : -1;
}

static int
source_dos(void *ctx, unsigned char *p, unsigned long n, unsigned long *got)
{
    struct dos_src *d = (struct dos_src *)ctx;
    LONG r = Read(d->fh, (APTR)p, (LONG)n);
    if (r < 0)
        return -1;
    *got = (unsigned long)r;
    return 0;
}

static int
put_file(struct sftp *sf, const char *local, const char *remote)
{
    struct dos_src src;
    int rc;

    src.fh = Open((STRPTR)local, MODE_OLDFILE);
    if (src.fh == 0) {
        cli_errorf("scp: cannot open %s", local);
        return -1;
    }
    rc = sftp_put(sf, remote, source_dos, &src, NULL);
    Close(src.fh);
    if (rc != SSH_OK) {
        cli_errorf("scp: upload %s failed", local);
        return -1;
    }
    return 0;
}

static int
get_file(struct sftp *sf, const char *remote, const char *local)
{
    struct dos_sink sink;
    int rc;

    sink.fh = Open((STRPTR)local, MODE_NEWFILE);
    if (sink.fh == 0) {
        cli_errorf("scp: cannot create %s", local);
        return -1;
    }
    rc = sftp_get(sf, remote, sink_dos, &sink, NULL);
    Close(sink.fh);
    if (rc != SSH_OK) {
        DeleteFile((STRPTR)local);
        cli_errorf("scp: download %s failed", remote);
        return -1;
    }
    return 0;
}

static int
put_dir(struct sftp *sf, const char *local, const char *remote)
{
    struct FileInfoBlock *fib;
    BPTR lock;
    char lpath[SFTP_PATH_MAX], rpath[SFTP_PATH_MAX];
    int rc;

    (void)sftp_mkdir(sf, remote, 0755);
    lock = Lock((STRPTR)local, ACCESS_READ);
    if (lock == 0)
        return -1;
    fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    if (fib == NULL) {
        UnLock(lock);
        return -1;
    }
    rc = 0;
    if (Examine(lock, fib)) {
        while (ExNext(lock, fib)) {
            if (strcmp(fib->fib_FileName, ".") == 0
                    || strcmp(fib->fib_FileName, "..") == 0)
                continue;
            join_path(lpath, sizeof(lpath), local, fib->fib_FileName);
            join_path(rpath, sizeof(rpath), remote, fib->fib_FileName);
            if (fib->fib_DirEntryType > 0) {
                if (!recursive) {
                    cli_errorf("scp: omitting directory %s", lpath);
                    continue;
                }
                if (put_dir(sf, lpath, rpath) != 0)
                    rc = -1;
            } else {
                if (put_file(sf, lpath, rpath) != 0)
                    rc = -1;
            }
        }
    }
    FreeDosObject(DOS_FIB, fib);
    UnLock(lock);
    return rc;
}

static int
get_dir(struct sftp *sf, const char *remote, const char *local)
{
    char handle[SFTP_HANDLE_MAX], lpath[SFTP_PATH_MAX], rpath[SFTP_PATH_MAX];
    unsigned long hlen;
    struct sftp_name names[16];
    int got, i, rc, r;
    BPTR lock;

    lock = CreateDir((STRPTR)local);
    if (lock != 0)
        UnLock(lock);
    rc = sftp_opendir(sf, remote, handle, &hlen);
    if (rc != SSH_OK)
        return -1;
    r = 0;
    for (;;) {
        rc = sftp_readdir(sf, handle, hlen, names, 16, &got);
        if (rc == SSH_FX_EOF)
            break;
        if (rc != SSH_OK) {
            r = -1;
            break;
        }
        for (i = 0; i < got; i++) {
            if (strcmp(names[i].filename, ".") == 0
                    || strcmp(names[i].filename, "..") == 0)
                continue;
            join_path(lpath, sizeof(lpath), local, names[i].filename);
            join_path(rpath, sizeof(rpath), remote, names[i].filename);
            if (names[i].attrs.permissions & 0040000UL) {
                if (!recursive) {
                    cli_errorf("scp: omitting directory %s", rpath);
                    continue;
                }
                if (get_dir(sf, rpath, lpath) != 0)
                    r = -1;
            } else if (get_file(sf, rpath, lpath) != 0) {
                r = -1;
            }
        }
    }
    sftp_closedir(sf, handle, hlen);
    return r;
}

static int
copy_one(struct sftp *sf, int to_remote, const char *local, const char *remote)
{
    struct sftp_attrs a;
    BPTR lock;
    struct FileInfoBlock *fib;
    int isdir;

    if (to_remote) {
        lock = Lock((STRPTR)local, ACCESS_READ);
        if (lock == 0) {
            cli_errorf("scp: %s not found", local);
            return -1;
        }
        fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
        isdir = 0;
        if (fib != NULL && Examine(lock, fib))
            isdir = fib->fib_DirEntryType > 0;
        if (fib != NULL)
            FreeDosObject(DOS_FIB, fib);
        UnLock(lock);
        if (isdir) {
            if (!recursive) {
                cli_errorf("scp: -r required for %s", local);
                return -1;
            }
            return put_dir(sf, local, remote);
        }
        return put_file(sf, local, remote);
    }
    if (sftp_stat(sf, remote, &a) != SSH_OK) {
        cli_errorf("scp: remote %s missing", remote);
        return -1;
    }
    if (a.permissions & 0040000UL) {
        if (!recursive) {
            cli_errorf("scp: -r required for %s", remote);
            return -1;
        }
        return get_dir(sf, remote, local);
    }
    return get_file(sf, remote, local);
}

static LONG
scp_main(VOID)
{
    struct TagItem otags[16], atags[8], ctags[4];
    struct SSHSession *s;
    struct SSHChannel *ch;
    struct amissh_sftp_ctx xctx;
    struct sftp_transport xf;
    struct sftp *sf;
    struct auth_arg aa;
    struct endpoint src[16], dst, *rep;
    STRPTR *srcvec;
    char user[64], destpath[SFTP_PATH_MAX];
    unsigned long port;
    LONG sock, rc, i, nsrc, nremote;
    int j;

    s = NULL;
    ch = NULL;
    sf = NULL;
    sock = -1;
    recursive = args[A_REC] ? 1 : 0;
    port = args[A_PORT] ? (unsigned long)*(LONG *)args[A_PORT] : 22;
    strncpy(kh_file, args[A_KH] ? (const char *)args[A_KH]
        : "ENVARC:ssh/known_hosts", sizeof(kh_file) - 1);

    srcvec = (STRPTR *)args[A_SRC];
    nsrc = 0;
    if (srcvec != NULL) {
        while (srcvec[nsrc] != NULL && nsrc < 16) {
            parse_endpoint((const char *)srcvec[nsrc], &src[nsrc]);
            nsrc++;
        }
    }
    parse_endpoint((const char *)args[A_DEST], &dst);
    if (nsrc < 1) {
        PutStr("scp: need SRC and DEST\n");
        return RETURN_ERROR;
    }

    nremote = dst.remote ? 1 : 0;
    for (j = 0; j < (int)nsrc; j++) {
        if (src[j].remote)
            nremote++;
    }
    if (nremote == 0) {
        PutStr("scp: no remote host in operands\n");
        return RETURN_ERROR;
    }
    if (src[0].remote && dst.remote) {
        PutStr("scp: remote-to-remote not supported\n");
        return RETURN_ERROR;
    }

    rep = dst.remote ? &dst : &src[0];
    user[0] = 0;
    if (rep->user[0])
        strncpy(user, rep->user, sizeof(user) - 1);
    if (args[A_USER])
        strncpy(user, (const char *)args[A_USER], sizeof(user) - 1);
    if (user[0] == 0 && GetVar("USER", user, sizeof(user), 0) <= 0) {
        cli_errorf("scp: no user name");
        return RETURN_ERROR;
    }

    AmiSshBase = OpenLibrary(AMISSHNAME, AMISSHVERSION);
    if (AmiSshBase == NULL) {
        cli_errorf("scp: no %s", AMISSHNAME);
        return RETURN_FAIL;
    }
    SocketBase = OpenLibrary("bsdsocket.library", 4);
    if (SocketBase == NULL) {
        rc = RETURN_FAIL;
        goto done;
    }
    sock = tcp_connect(rep->host, port);
    if (sock < 0) {
        cli_errorf("scp: connect to %s failed", rep->host);
        rc = RETURN_ERROR;
        goto done;
    }

    i = 0;
    otags[i].ti_Tag = SSHA_Host;
    otags[i++].ti_Data = (ULONG)rep->host;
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
    otags[i].ti_Tag = TAG_DONE;
    otags[i].ti_Data = 0;

    s = SshOpenA(otags);
    if (s == NULL)
        goto fail;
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

    i = 0;
    ctags[i].ti_Tag = SSHA_Subsystem;
    ctags[i++].ti_Data = (ULONG)"sftp";
    ctags[i].ti_Tag = TAG_DONE;
    ctags[i].ti_Data = 0;
    ch = SshChannelOpenA(s, ctags);
    if (ch == NULL)
        goto fail;
    while (!SshChannelReady(ch)) {
        rc = ssh_wait(s);
        if (rc != SSHERR_OK && rc != SSHERR_WOULDBLOCK)
            goto fail;
    }

    amissh_sftp_bind(&xf, &xctx, s, ch);
    sf = sftp_new(&xf);
    if (sf == NULL || sftp_init(sf) != SSH_OK)
        goto fail;

    rc = RETURN_OK;
    if (!dst.remote) {
        for (j = 0; j < (int)nsrc; j++) {
            const char *local = dst.path;
            char localbuf[SFTP_PATH_MAX];
            if (nsrc > 1) {
                join_path(localbuf, sizeof(localbuf), dst.path,
                    base_name(src[j].path));
                local = localbuf;
            }
            if (copy_one(sf, 0, local, src[j].path) != 0)
                rc = RETURN_ERROR;
        }
    } else {
        for (j = 0; j < (int)nsrc; j++) {
            strncpy(destpath, dst.path, sizeof(destpath) - 1);
            destpath[sizeof(destpath) - 1] = 0;
            {
                struct sftp_attrs a;
                if (nsrc > 1 || (sftp_stat(sf, dst.path, &a) == SSH_OK
                        && (a.permissions & 0040000UL))) {
                    join_path(destpath, sizeof(destpath), dst.path,
                        base_name(src[j].path));
                }
            }
            if (copy_one(sf, 1, src[j].path, destpath) != 0)
                rc = RETURN_ERROR;
        }
    }
    goto done;

fail:
    rc = RETURN_ERROR;
done:
    if (sf != NULL)
        sftp_free(sf);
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
        PrintFault(IoErr(), (STRPTR)"SCP");
        CloseLibrary((struct Library *)DOSBase);
        return RETURN_ERROR;
    }
    rc = scp_main();
    FreeArgs(rd);
    CloseLibrary((struct Library *)DOSBase);
    return rc;
}
