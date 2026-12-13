/*
 * plat.h - everything the portable SSH core needs from the platform.
 *
 * Implemented by plat_posix.c (macOS/Unix host build), plat_amiga.c
 * (bsdsocket.library + AmigaDOS console) and plat_hostnet.c (m68krun
 * emulator test).
 */
#ifndef SSH_PLAT_H
#define SSH_PLAT_H

/* Send all n bytes; returns 0, or -1 on error.  May block. */
int  plat_send(void *conn, const unsigned char *p, unsigned long n);
/* Receive up to n bytes, blocking until at least one is there.
 * Returns the count, 0 at end of stream, -1 on error. */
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

#endif
