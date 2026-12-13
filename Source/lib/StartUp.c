/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * StartUp.c - ROMTag, FuncTab, Init/Open/Close/Expunge for amissh.library.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/libraries.h>
#include <exec/execbase.h>
#include <exec/resident.h>
#include <exec/initializers.h>
#include <exec/lists.h>
#include <exec/semaphores.h>
#include <proto/exec.h>
#include <proto/alib.h>

#include "private/amisshbase.h"
#include "private/assh_build.h"
#include "private/assh_internal.h"
#include "compiler.h"
#include "amissh_funcs.h"

extern ULONG L_OpenLibs(struct AmiSshBase *base);
extern VOID L_CloseLibs(VOID);
extern struct Resident ROMTag;
extern const char ASSH_LibName[];
extern const char ASSH_LibID[];
extern struct MyDataInit DataTab;

extern struct AmiSshBase *AmiSshBase;
struct ExecBase *SysBase = NULL;
struct DosLibrary *DOSBase = NULL;

LONG __ASM__ LibStart(void);
struct AmiSshBase * __ASM__ __SAVE_DS__ InitLib(
    __REG__(a6, struct ExecBase *sysbase),
    __REG__(a0, SEGLISTPTR seglist),
    __REG__(d0, struct AmiSshBase *base));
struct AmiSshBase * __ASM__ __SAVE_DS__ OpenLib(
    __REG__(a6, struct AmiSshBase *base));
BPTR __ASM__ __SAVE_DS__ CloseLib(
    __REG__(a6, struct AmiSshBase *base));
BPTR __ASM__ __SAVE_DS__ ExpungeLib(
    __REG__(a6, struct AmiSshBase *base));
ULONG __ASM__ ExtFuncLib(void);

APTR FuncTab[];

struct InitTable InitTab = {
    (ULONG)sizeof(struct AmiSshBase),
    (APTR *)FuncTab,
    (APTR)&DataTab,
    (APTR)InitLib
};

/* Order must match SDK/SFD/amissh_lib.sfd */
APTR FuncTab[] = {
    (APTR)OpenLib,
    (APTR)CloseLib,
    (APTR)ExpungeLib,
    (APTR)ExtFuncLib,
    (APTR)SshOpenA,
    (APTR)SshClose,
    (APTR)SshConnect,
    (APTR)SshAuthA,
    (APTR)SshGetSocket,
    (APTR)SshWantWrite,
    (APTR)SshProcess,
    (APTR)SshChannelOpenA,
    (APTR)SshChannelRead,
    (APTR)SshChannelReadExt,
    (APTR)SshChannelWrite,
    (APTR)SshChannelSendEOF,
    (APTR)SshChannelClose,
    (APTR)SshChannelExitStatus,
    (APTR)SshChannelWindowChange,
    (APTR)SshGetErrorString,
    (APTR)SshHostKeyFingerprint,
    (APTR)SshKnownHostsAdd,
    (APTR)SshChannelReady,
    (APTR)((LONG)-1)
};

LONG __ASM__ LibStart(void)
{
    return -1;
}

struct AmiSshBase * __ASM__ __SAVE_DS__
InitLib(__REG__(a6, struct ExecBase *sysbase),
        __REG__(a0, SEGLISTPTR seglist),
        __REG__(d0, struct AmiSshBase *base))
{
    AmiSshBase = base;
    base->asb_LibNode.lib_Node.ln_Type = NT_LIBRARY;
    base->asb_LibNode.lib_Flags = LIBF_SUMUSED | LIBF_CHANGED;
    base->asb_LibNode.lib_Version = ASSH_LIB_VERSION;
    base->asb_LibNode.lib_Revision = ASSH_LIB_REVISION;
    base->asb_LibNode.lib_IdString = (STRPTR)ASSH_LibID;
    base->asb_SysBase = sysbase;
    base->asb_SegList = seglist;
    base->asb_LastError = 0;
    if (L_OpenLibs(base) != 0)
        return (struct AmiSshBase *)NULL;
    NewList(&base->asb_TaskList);
    InitSemaphore(&base->asb_GlobalSema);
    InitSemaphore(&base->asb_TaskSema);
    return base;
}

struct AmiSshBase * __ASM__ __SAVE_DS__
OpenLib(__REG__(a6, struct AmiSshBase *base))
{
    AmiSshBase = base;
    base->asb_LibNode.lib_OpenCnt++;
    base->asb_LibNode.lib_Flags &= ~LIBF_DELEXP;
    base->asb_LastError = 0;
    return base;
}

BPTR __ASM__ __SAVE_DS__
CloseLib(__REG__(a6, struct AmiSshBase *base))
{
    base->asb_LibNode.lib_OpenCnt--;
    if (base->asb_LibNode.lib_OpenCnt == 0) {
        if (base->asb_LibNode.lib_Flags & LIBF_DELEXP)
            return ExpungeLib(base);
    }
    return 0;
}

BPTR __ASM__ __SAVE_DS__
ExpungeLib(__REG__(a6, struct AmiSshBase *base))
{
    SEGLISTPTR seg;

    if (base->asb_LibNode.lib_OpenCnt != 0 || assh_expunge_blocked(base)) {
        base->asb_LibNode.lib_Flags |= LIBF_DELEXP;
        return 0;
    }
    seg = base->asb_SegList;
    L_CloseLibs();
    Remove(&base->asb_LibNode.lib_Node);
    FreeMem((APTR)((BYTE *)base - base->asb_LibNode.lib_NegSize),
        base->asb_LibNode.lib_NegSize + base->asb_LibNode.lib_PosSize);
    AmiSshBase = NULL;
    return seg;
}

ULONG __ASM__ ExtFuncLib(void)
{
    return 0;
}
