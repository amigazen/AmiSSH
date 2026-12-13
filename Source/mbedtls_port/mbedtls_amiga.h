/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * mbedtls_amiga.h - Amiga helpers shared by the Mbed TLS port and Sesshin.
 *
 * StackSwap wrapper and platform cleanup used by the AC Amiga build.
 * Copied/adapted from AmiTLS mbedtls_port (same amigazen authorship).
 */
#ifndef AMISSH_MBEDTLS_AMIGA_H
#define AMISSH_MBEDTLS_AMIGA_H

#ifndef EXEC_TYPES_H
#include <exec/types.h>
#endif
#ifndef EXEC_TASKS_H
#include <exec/tasks.h>
#endif

/* atls_stack.s: call fn(arg) on the stack described by sss. */
LONG atls_stack_call(struct StackSwapStruct *sss, LONG (*fn)(APTR), APTR arg);

/* atls_mbedtls_platform.c */
VOID atls_mb_platform_cleanup(VOID);

#endif /* AMISSH_MBEDTLS_AMIGA_H */
