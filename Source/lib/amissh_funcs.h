/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amissh_funcs.h - LVO prototypes for amissh.library (FuncTab order).
 */
#ifndef ASSH_AMISSH_FUNCS_H
#define ASSH_AMISSH_FUNCS_H

#include <libraries/amissh.h>
#include "compiler.h"
#include "private/amisshbase.h"

struct SSHSession * __ASM__ __SAVE_DS__ SshOpenA(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct TagItem *tags));
VOID __ASM__ __SAVE_DS__ SshClose(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s));
LONG __ASM__ __SAVE_DS__ SshConnect(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s));
LONG __ASM__ __SAVE_DS__ SshAuthA(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s),
    __REG__(a1, struct TagItem *tags));
LONG __ASM__ __SAVE_DS__ SshGetSocket(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s));
LONG __ASM__ __SAVE_DS__ SshWantWrite(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s));
LONG __ASM__ __SAVE_DS__ SshProcess(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s));
struct SSHChannel * __ASM__ __SAVE_DS__ SshChannelOpenA(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s),
    __REG__(a1, struct TagItem *tags));
LONG __ASM__ __SAVE_DS__ SshChannelRead(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch),
    __REG__(a1, APTR buf),
    __REG__(d0, LONG len));
LONG __ASM__ __SAVE_DS__ SshChannelReadExt(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch),
    __REG__(a1, APTR buf),
    __REG__(d0, LONG len));
LONG __ASM__ __SAVE_DS__ SshChannelWrite(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch),
    __REG__(a1, APTR buf),
    __REG__(d0, LONG len));
LONG __ASM__ __SAVE_DS__ SshChannelSendEOF(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch));
LONG __ASM__ __SAVE_DS__ SshChannelClose(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch));
LONG __ASM__ __SAVE_DS__ SshChannelExitStatus(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch));
LONG __ASM__ __SAVE_DS__ SshChannelWindowChange(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch),
    __REG__(d0, ULONG cols),
    __REG__(d1, ULONG rows));
STRPTR __ASM__ __SAVE_DS__ SshGetErrorString(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(d0, LONG code));
LONG __ASM__ __SAVE_DS__ SshHostKeyFingerprint(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s),
    __REG__(a1, STRPTR out),
    __REG__(d0, ULONG olen));
LONG __ASM__ __SAVE_DS__ SshKnownHostsAdd(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHSession *s));

/*
 * Plain C entry points for emulator tests (no a6).  Same behaviour as
 * the LVOs; the test links these objects directly.
 */
struct SSHSession *assh_open(struct AmiSshBase *base, struct TagItem *tags);
VOID assh_close(struct SSHSession *s);
LONG assh_connect(struct SSHSession *s);
LONG assh_auth(struct SSHSession *s, struct TagItem *tags);
LONG assh_process(struct SSHSession *s);
struct SSHChannel *assh_channel_open(struct SSHSession *s,
                                     struct TagItem *tags);
LONG assh_channel_read(struct SSHChannel *ch, APTR buf, LONG len);
LONG assh_channel_read_ext(struct SSHChannel *ch, APTR buf, LONG len);
LONG assh_channel_write(struct SSHChannel *ch, APTR buf, LONG len);
LONG assh_channel_eof(struct SSHChannel *ch);
LONG assh_channel_exit_status(struct SSHChannel *ch);
LONG assh_channel_ready(struct SSHChannel *ch);

LONG __ASM__ __SAVE_DS__ SshChannelReady(
    __REG__(a6, struct AmiSshBase *base),
    __REG__(a0, struct SSHChannel *ch));

#endif
