/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amisshbase.h - amissh.library base (library-private).
 */
#ifndef ASSH_PRIVATE_AMISSHBASE_H
#define ASSH_PRIVATE_AMISSHBASE_H

#ifndef EXEC_TYPES_H
#include <exec/types.h>
#endif
#ifndef DOS_DOS_H
#include <dos/dos.h>          /* BPTR for SEGLISTPTR */
#endif
#ifndef EXEC_LIBRARIES_H
#include <exec/libraries.h>
#endif
#ifndef EXEC_LISTS_H
#include <exec/lists.h>
#endif
#ifndef EXEC_SEMAPHORES_H
#include <exec/semaphores.h>
#endif

#ifdef __VBCC__
#ifndef SEGLISTPTR
#define SEGLISTPTR APTR
#endif
#else
#ifndef SEGLISTPTR
#define SEGLISTPTR BPTR
#endif
#endif

struct AmiSshBase
{
    struct Library          asb_LibNode;
    SEGLISTPTR              asb_SegList;
    struct ExecBase        *asb_SysBase;
    struct Library         *asb_DOSBase;
    struct Library         *asb_UtilityBase;

    struct List             asb_TaskList;
    struct SignalSemaphore  asb_GlobalSema;
    struct SignalSemaphore  asb_TaskSema;

    LONG                    asb_LastError;
    UBYTE                   asb_ErrorString[256];
    ULONG                   asb_ConnCount;
};

#define AMISSH_LIBNAME "amissh.library"

#endif
