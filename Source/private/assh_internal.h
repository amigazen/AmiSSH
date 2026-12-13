/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * assh_internal.h - private session/channel wrappers for amissh.library.
 */
#ifndef ASSH_PRIVATE_ASSH_INTERNAL_H
#define ASSH_PRIVATE_ASSH_INTERNAL_H

#include "core/ssh.h"
#include "core/keyfile.h"

struct AmiSshBase;

struct SshTaskState
{
    struct Node     sts_Node;
    struct Task    *sts_Task;
    ULONG           sts_RefCount;
    struct Library *sts_SocketBase;
    APTR            sts_ErrnoPtr;
};

/* Public handles are thin wrappers around the portable core. */
struct SSHSession
{
    struct ssh     *ss_Core;
    struct AmiSshBase *ss_Base;
    struct Library *ss_SocketBase;
    APTR            ss_ErrnoPtr;
    LONG            ss_Socket;
    char            ss_Host[128];
    char            ss_User[64];
    char            ss_KnownHosts[256];
    struct ssh_key *ss_Keys[4];
    int             ss_NKeys;
    LONG            ss_LastError;
    /* optional C hooks from SSHA_*Fn tags */
    void          (*ss_LogFn)(void *ctx, const char *msg);
    void          (*ss_OutputFn)(void *ctx, int ext, const unsigned char *p,
                                 unsigned long n);
    long          (*ss_PromptFn)(void *ctx, const char *prompt, char *buf,
                                 unsigned long len, int echo);
    void           *ss_HookCtx;
};

struct SSHChannel
{
    struct SSHSession  *sc_Session;
    struct ssh_channel *sc_Chan;
};

struct AmiSshBase;
LONG assh_task_attach(struct AmiSshBase *base, struct Library *sock,
                      APTR errno_ptr);
VOID assh_task_detach(struct AmiSshBase *base);
struct SshTaskState *assh_task_current(struct AmiSshBase *base);
VOID assh_session_bind_io(struct SSHSession *s);
VOID assh_conn_inc(struct AmiSshBase *base);
VOID assh_conn_dec(struct AmiSshBase *base);
BOOL assh_expunge_blocked(struct AmiSshBase *base);

#endif
