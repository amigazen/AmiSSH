/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * plat.h - everything the portable SSH core needs from the platform.
 *
 * Implemented by plat_posix.c (macOS/Unix host build), plat_amiga.c
 * (bsdsocket.library + AmigaDOS console) and plat_hostnet.c (m68krun
 * emulator test).
 */
#ifndef SSH_PLAT_H
#define SSH_PLAT_H

/* Non-blocking I/O return: bytes transferred, 0 = EOF (recv only),
 * -1 = hard error, -2 = would block. */
#define PLAT_EAGAIN (-2)

/* Send up to n bytes without blocking the whole transfer.
 * Returns bytes sent (>0), PLAT_EAGAIN, or -1. */
long plat_send_nb(void *conn, const unsigned char *p, unsigned long n);
/* Receive up to n bytes.  Returns count, 0 at EOF, PLAT_EAGAIN, or -1. */
long plat_recv_nb(void *conn, unsigned char *p, unsigned long n);

/* Blocking convenience: send all n bytes.  Returns 0, or -1 on error. */
int  plat_send(void *conn, const unsigned char *p, unsigned long n);
/* Blocking convenience: recv at least one byte (or EOF/error). */
long plat_recv(void *conn, unsigned char *p, unsigned long n);

/* Diagnostics (verbose log, errors) to the user's console. */
void plat_log(const char *msg);

/* Session output: ext = 0 stdout, 1 stderr. */
void plat_output(int ext, const unsigned char *p, unsigned long n);

/* Ask the user.  echo = 0 for passwords.  Returns the length, -1 on
 * error/EOF.  The answer has no line end. */
long plat_prompt(const char *prompt, char *buf, unsigned long len, int echo);

/* Files: plat_readfile returns a malloc()ed, 0 terminated buffer or NULL. */
unsigned char *plat_readfile(const char *name, unsigned long *len);
int  plat_appendfile(const char *name, const char *data, unsigned long len);

/* Path of the known_hosts file. */
const char *plat_known_hosts(void);

#ifdef AMISSH_HOST
/* Host build only: set known_hosts path before handshake. */
void plat_set_known_hosts(const char *path);
/* Host build only: when interactive SSH is in raw mode, log LFs as CRLF. */
void plat_set_raw_log(int on);
#endif

#endif
