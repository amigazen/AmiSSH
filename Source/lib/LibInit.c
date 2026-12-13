/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * LibInit.c - ROMTag, DataTab, dos.library open for amissh.library.
 */

#include <exec/types.h>
#include <exec/libraries.h>
#include <exec/execbase.h>
#include <exec/resident.h>
#include <exec/initializers.h>
#include <proto/exec.h>

#include "private/amisshbase.h"
#include "private/assh_build.h"
#include "compiler.h"
#include "crypto/ssh_crypto.h"

extern VOID assh_plat_cleanup(VOID);

#define ASSHLIBNAME "amissh"
#define ASSHLIBVER  " 1.0 (13.12.2026) Sesshin"

const char ASSH_LibName[] = ASSHLIBNAME ".library";
const char ASSH_LibID[]   = ASSHLIBNAME ASSHLIBVER;
const char ASSH_VerString[] = "\0$VER: " ASSHLIBNAME ASSHLIBVER;

extern struct ExecBase *SysBase;
extern struct AmiSshBase *AmiSshBase;
extern struct DosLibrary *DOSBase;
extern struct InitTable InitTab;

ULONG __SAVE_DS__
L_OpenLibs(struct AmiSshBase *base)
{
    SysBase = *((struct ExecBase **)4);
    DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 37);
    if (DOSBase == NULL)
        return 1;
    if (base != NULL)
        base->asb_DOSBase = (struct Library *)DOSBase;
    return 0;
}

VOID __SAVE_DS__
L_CloseLibs(VOID)
{
    sc_done();
    assh_plat_cleanup();
    if (AmiSshBase != NULL && AmiSshBase->asb_DOSBase != NULL) {
        CloseLibrary(AmiSshBase->asb_DOSBase);
        AmiSshBase->asb_DOSBase = NULL;
    }
    DOSBase = NULL;
}

extern APTR EndResident;

struct Resident ROMTag = {
    RTC_MATCHWORD,
    &ROMTag,
    &EndResident,
    RTF_AUTOINIT,
    ASSH_LIB_VERSION,
    NT_LIBRARY,
    0,
    (APTR)ASSH_LibName,
    (APTR)ASSH_LibID,
    (APTR)&InitTab
};

APTR EndResident;

struct MyDataInit DataTab = {
    0xE000, 8,  NT_LIBRARY,
    0x80,   10, (ULONG)ASSH_LibName,
    0xE000, 14, LIBF_SUMUSED | LIBF_CHANGED,
    0xE000, 20, ASSH_LIB_VERSION,
    0xE000, 22, ASSH_LIB_REVISION,
    0x80,   24, (ULONG)ASSH_LibID,
    (ULONG)0
};
