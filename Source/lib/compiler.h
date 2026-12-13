/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * compiler.h - AC / VBCC attributes for amissh.library LVOs.
 */
#ifndef ASSH_COMPILER_H
#define ASSH_COMPILER_H

#include <exec/types.h>

#ifndef ASSH_INITTABLE_DEFINED
#define ASSH_INITTABLE_DEFINED 1
struct InitTable
{
    ULONG it_LibSize;
    APTR *it_FuncTable;
    APTR  it_DataTable;
    APTR  it_InitFunc;
};
#endif

struct MyDataInit
{
    ULONG md_Init[19];
};

/*
 * AC (from the AmigaOS NDK clib headers when available) and a plain
 * fallback for the host cross build / emulator link of library objects.
 */
#ifdef __VBCC__
#ifndef SEGLISTPTR
#define SEGLISTPTR APTR
#endif
#undef __SAVE_DS__
#define __SAVE_DS__
#undef __ASM__
#define __ASM__
#define __d0 __reg("d0")
#define __a0 __reg("a0")
#define __a1 __reg("a1")
#define __a2 __reg("a2")
#define __a6 __reg("a6")
#undef __REG__
#define __REG__(r, p) register __ ## r p
#else
#ifndef SEGLISTPTR
#define SEGLISTPTR BPTR
#endif
#ifndef __ASM__
#define __ASM__
#endif
#ifndef __SAVE_DS__
#define __SAVE_DS__
#endif
#ifndef __REG__
#define __REG__(r, p) p
#endif
#endif

#endif
