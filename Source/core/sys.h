/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * sys.h - the few C library functions the core uses beyond <string.h>
 * and <stdlib.h>.  On the Amiga they come from AmiTLS's libc shim
 * (atls_mbedtls_libc.c) and plat_amiga.c; AC's <stdio.h> does not
 * declare the C99 ones.
 */
#ifndef SSH_SYS_H
#define SSH_SYS_H

#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#ifdef AMISSH_HOST
#include <stdio.h>
#else
int snprintf(char *buf, size_t cap, const char *fmt, ...);
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
#endif

#endif
