/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * sftp_amiga.c - Sesshin SFTP CLI (wired to amissh.library).
 *
 *   make -C Source -f makefile.ac sftp
 *
 *   SFTP host [BATCH=script] [USER=] [PORT=] [IDENTITY=] [VERBOSE]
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

/* P=PORT=-P: keywords are case-insensitive, so -P and -p both work. */
#define TEMPLATE "HOST/A,-P=PORT/K/N,L=USER/K,I=IDENTITY/K," \
                 "K=KNOWNHOSTS/K,V=VERBOSE/S,B=BATCH/K"

enum { A_HOST, A_PORT, A_USER, A_ID, A_KH, A_VERBOSE, A_BATCH, A_N };

static const char version[] = "$VER: SFTP 0.1 (13.12.2026) Sesshin/amissh";

struct ExecBase *SysBase = NULL;
struct DosLibrary *DOSBase = NULL;
struct Library *SocketBase = NULL;
struct Library *AmiSshBase = NULL;

static LONG args[A_N];
static char remote_cwd[SFTP_PATH_MAX];
static char kh_file[256];
static char idfile[256];
static int raw_mode;
static const char *defkeys[2] = {
    "ENVARC:ssh/id_ecdsa",
    "ENVARC:ssh/id_rsa"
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

static LONG
tcp_connect(const char *host, unsigned long port)
{
    struct sockaddr_in sa;
    struct hostent *he;
    LONG fd, nb;

    he = gethostbyname((STRPTR)host);
    if (he == NULL || he->h_addrtype != AF_INET) {
        cli_errorf("sftp: unknown host %s", host);
        return -1;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        cli_errorf("sftp: no socket");
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = (UWORD)port;
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        cli_errorf("sftp: connect failed");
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
join_remote(char *out, unsigned long olen, const char *path)
{
    if (path == NULL || path[0] == 0)
        path = ".";
    if (path[0] == '/') {
        strncpy(out, path, olen - 1);
        out[olen - 1] = 0;
        return;
    }
    if (remote_cwd[0] == 0 || (remote_cwd[0] == '/' && remote_cwd[1] == 0)) {
        out[0] = '/';
        strncpy(out + 1, path, olen - 2);
        out[olen - 1] = 0;
    } else {
        strncpy(out, remote_cwd, olen - 1);
        out[olen - 1] = 0;
        if (strlen(out) + 1 + strlen(path) < olen) {
            strcat(out, "/");
            strcat(out, path);
        }
    }
}

struct dos_sink {
    BPTR fh;
};

static int
sink_dos(void *ctx, const unsigned char *p, unsigned long n)
{
    struct dos_sink *d = (struct dos_sink *)ctx;
    LONG w;

    w = Write(d->fh, (APTR)p, (LONG)n);
    return w == (LONG)n ? 0 : -1;
}

struct dos_src {
    BPTR fh;
};

static int
source_dos(void *ctx, unsigned char *p, unsigned long n, unsigned long *got)
{
    struct dos_src *d = (struct dos_src *)ctx;
    LONG r;

    r = Read(d->fh, (APTR)p, (LONG)n);
    if (r < 0)
        return -1;
    *got = (unsigned long)r;
    return 0;
}

static int
cmd_ls(struct sftp *sf, const char *path)
{
    char full[SFTP_PATH_MAX], handle[SFTP_HANDLE_MAX];
    unsigned long hlen;
    struct sftp_name names[16];
    int got, i, rc;

    join_remote(full, sizeof(full), path);
    rc = sftp_opendir(sf, full, handle, &hlen);
    if (rc != SSH_OK) {
        PutStr("sftp: ls failed\n");
        return -1;
    }
    for (;;) {
        rc = sftp_readdir(sf, handle, hlen, names, 16, &got);
        if (rc == SSH_FX_EOF)
            break;
        if (rc != SSH_OK) {
            sftp_closedir(sf, handle, hlen);
            return -1;
        }
        for (i = 0; i < got; i++) {
            PutStr(names[i].longname[0] ? names[i].longname
                : names[i].filename);
            PutStr("\n");
        }
    }
    return sftp_closedir(sf, handle, hlen) == SSH_OK ? 0 : -1;
}

static int
cmd_get(struct sftp *sf, const char *remote, const char *local)
{
    char full[SFTP_PATH_MAX];
    struct dos_sink sink;
    int rc;

    join_remote(full, sizeof(full), remote);
    if (local == NULL || local[0] == 0)
        local = remote;
    sink.fh = Open((STRPTR)local, MODE_NEWFILE);
    if (sink.fh == 0) {
        cli_errorf("sftp: cannot create %s", local);
        return -1;
    }
    rc = sftp_get(sf, full, sink_dos, &sink, NULL);
    Close(sink.fh);
    if (rc != SSH_OK) {
        DeleteFile((STRPTR)local);
        PutStr("sftp: get failed\n");
        return -1;
    }
    return 0;
}

static int
cmd_put(struct sftp *sf, const char *local, const char *remote)
{
    char full[SFTP_PATH_MAX];
    struct dos_src src;
    int rc;

    if (remote == NULL || remote[0] == 0)
        remote = local;
    join_remote(full, sizeof(full), remote);
    src.fh = Open((STRPTR)local, MODE_OLDFILE);
    if (src.fh == 0) {
        cli_errorf("sftp: cannot open %s", local);
        return -1;
    }
    rc = sftp_put(sf, full, source_dos, &src, NULL);
    Close(src.fh);
    if (rc != SSH_OK) {
        PutStr("sftp: put failed\n");
        return -1;
    }
    return 0;
}

static int
run_line(struct sftp *sf, char *line)
{
    char *cmd, *a1, *a2, *p;

    while (*line == ' ' || *line == '\t')
        line++;
    if (*line == 0 || *line == '#')
        return 0;
    cmd = line;
    p = line;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
        p++;
    if (*p)
        *p++ = 0;
    while (*p == ' ' || *p == '\t')
        p++;
    a1 = (*p) ? p : NULL;
    a2 = NULL;
    if (a1 != NULL) {
        p = a1;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        if (*p) {
            *p++ = 0;
            while (*p == ' ' || *p == '\t')
                p++;
            if (*p) {
                a2 = p;
                while (*p && *p != '\n' && *p != '\r')
                    p++;
                *p = 0;
            }
        }
    }
    if (strcmp(cmd, "bye") == 0 || strcmp(cmd, "quit") == 0
            || strcmp(cmd, "exit") == 0)
        return 1;
    if (strcmp(cmd, "pwd") == 0) {
        PutStr("Remote working directory: ");
        PutStr(remote_cwd);
        PutStr("\n");
        return 0;
    }
    if (strcmp(cmd, "cd") == 0) {
        char full[SFTP_PATH_MAX], real[SFTP_PATH_MAX];
        join_remote(full, sizeof(full), a1 ? a1 : ".");
        if (sftp_realpath(sf, full, real, sizeof(real)) != SSH_OK)
            PutStr("sftp: cd failed\n");
        else
            strncpy(remote_cwd, real, sizeof(remote_cwd) - 1);
        return 0;
    }
    if (strcmp(cmd, "ls") == 0 || strcmp(cmd, "dir") == 0) {
        cmd_ls(sf, a1);
        return 0;
    }
    if (strcmp(cmd, "get") == 0) {
        if (a1 == NULL)
            PutStr("usage: get remote [local]\n");
        else
            cmd_get(sf, a1, a2);
        return 0;
    }
    if (strcmp(cmd, "put") == 0) {
        if (a1 == NULL)
            PutStr("usage: put local [remote]\n");
        else
            cmd_put(sf, a1, a2);
        return 0;
    }
    if (strcmp(cmd, "mkdir") == 0) {
        char full[SFTP_PATH_MAX];
        if (a1 == NULL)
            return 0;
        join_remote(full, sizeof(full), a1);
        if (sftp_mkdir(sf, full, 0755) != SSH_OK)
            PutStr("sftp: mkdir failed\n");
        return 0;
    }
    if (strcmp(cmd, "rm") == 0) {
        char full[SFTP_PATH_MAX];
        if (a1 == NULL)
            return 0;
        join_remote(full, sizeof(full), a1);
        if (sftp_remove(sf, full) != SSH_OK)
            PutStr("sftp: rm failed\n");
        return 0;
    }
    if (strcmp(cmd, "rmdir") == 0) {
        char full[SFTP_PATH_MAX];
        if (a1 == NULL)
            return 0;
        join_remote(full, sizeof(full), a1);
        if (sftp_rmdir(sf, full) != SSH_OK)
            PutStr("sftp: rmdir failed\n");
        return 0;
    }
    if (strcmp(cmd, "rename") == 0 || strcmp(cmd, "mv") == 0) {
        char f1[SFTP_PATH_MAX], f2[SFTP_PATH_MAX];
        if (a1 == NULL || a2 == NULL) {
            PutStr("usage: rename old new\n");
            return 0;
        }
        join_remote(f1, sizeof(f1), a1);
        join_remote(f2, sizeof(f2), a2);
        if (sftp_rename(sf, f1, f2) != SSH_OK)
            PutStr("sftp: rename failed\n");
        return 0;
    }
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        PutStr("commands: ls cd pwd get put mkdir rm rmdir rename bye\n");
        return 0;
    }
    PutStr("sftp: unknown command\n");
    return 0;
}

static LONG
sftp_main(VOID)
{
    struct TagItem otags[16], atags[8], ctags[4];
    struct SSHSession *s;
    struct SSHChannel *ch;
    struct amissh_sftp_ctx xctx;
    struct sftp_transport xf;
    struct sftp *sf;
    struct auth_arg aa;
    const char *host, *batch;
    char user[64], hostbuf[128], *at, line[256];
    unsigned long port;
    LONG sock, rc, i;
    BPTR bfh;

    s = NULL;
    ch = NULL;
    sf = NULL;
    sock = -1;

    host = (const char *)args[A_HOST];
    port = args[A_PORT] ? (unsigned long)*(LONG *)args[A_PORT] : 22;
    batch = args[A_BATCH] ? (const char *)args[A_BATCH] : NULL;
    strncpy(kh_file, args[A_KH] ? (const char *)args[A_KH]
        : "ENVARC:ssh/known_hosts", sizeof(kh_file) - 1);

    user[0] = 0;
    strncpy(hostbuf, host, sizeof(hostbuf) - 1);
    host = hostbuf;
    at = strrchr(hostbuf, '@');
    if (at != NULL) {
        *at = 0;
        strncpy(user, hostbuf, sizeof(user) - 1);
        host = at + 1;
    }
    if (args[A_USER])
        strncpy(user, (const char *)args[A_USER], sizeof(user) - 1);
    if (user[0] == 0 && GetVar("USER", user, sizeof(user), 0) <= 0) {
        cli_errorf("sftp: no user name");
        return RETURN_ERROR;
    }

    AmiSshBase = OpenLibrary(AMISSHNAME, AMISSHVERSION);
    if (AmiSshBase == NULL) {
        cli_errorf("sftp: no %s", AMISSHNAME);
        return RETURN_FAIL;
    }
    SocketBase = OpenLibrary("bsdsocket.library", 4);
    if (SocketBase == NULL) {
        cli_errorf("sftp: no bsdsocket.library");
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
    otags[i].ti_Tag = TAG_DONE;
    otags[i].ti_Data = 0;

    s = SshOpenA(otags);
    if (s == NULL) {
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
    if (sf == NULL || sftp_init(sf) != SSH_OK) {
        PutStr("sftp: protocol init failed\n");
        goto fail;
    }
    if (sftp_realpath(sf, ".", remote_cwd, sizeof(remote_cwd)) != SSH_OK)
        strncpy(remote_cwd, ".", sizeof(remote_cwd) - 1);

    if (batch != NULL) {
        bfh = Open((STRPTR)batch, MODE_OLDFILE);
        if (bfh == 0) {
            cli_errorf("sftp: cannot open batch %s", batch);
            goto fail;
        }
        while (FGets(bfh, line, sizeof(line)) != NULL) {
            if (run_line(sf, line))
                break;
        }
        Close(bfh);
    } else {
        PutStr("Connected to ");
        PutStr((STRPTR)host);
        PutStr(".\n");
        for (;;) {
            PutStr("sftp> ");
            Flush(Output());
            if (FGets(Input(), line, sizeof(line)) == NULL)
                break;
            if (run_line(sf, line))
                break;
        }
    }
    rc = RETURN_OK;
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
        PrintFault(IoErr(), (STRPTR)"SFTP");
        CloseLibrary((struct Library *)DOSBase);
        return RETURN_ERROR;
    }
    rc = sftp_main();
    FreeArgs(rd);
    CloseLibrary((struct Library *)DOSBase);
    return rc;
}
