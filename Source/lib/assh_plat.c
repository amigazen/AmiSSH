/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * assh_plat.c - plat_* for amissh.library (bsdsocket via bound SocketBase).
 *
 * The standalone SSH binary uses plat_amiga.c instead.  Emulator library
 * tests use plat_hostnet.c.  This file is linked only into amissh.library.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/tasks.h>
#include <dos/dos.h>
#include <proto/exec.h>
#include <proto/dos.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <proto/bsdsocket.h>

#include "core/sys.h"
#include "plat/plat.h"

extern struct Library *SocketBase;
extern struct DosLibrary *DOSBase;
extern struct ExecBase *SysBase;

/* AmiTLS StackSwap helper — crypto runs on this private stack. */
LONG atls_stack_call(struct StackSwapStruct *sss, LONG (*fn)(APTR), APTR arg);

#define CRYPTO_STACK (96UL * 1024UL)

static APTR crypto_stack;
static struct StackSwapStruct crypto_sss;

long
sc_stack_call(long (*fn)(void *), void *arg)
{
    if (crypto_stack == NULL) {
        crypto_stack = AllocVec(CRYPTO_STACK, MEMF_ANY);
        if (crypto_stack == NULL)
            return -1;
        crypto_sss.stk_Lower = crypto_stack;
        crypto_sss.stk_Upper = (ULONG)crypto_stack + CRYPTO_STACK;
    }
    crypto_sss.stk_Pointer = (APTR)crypto_sss.stk_Upper;
    return atls_stack_call(&crypto_sss, (LONG (*)(APTR))fn, arg);
}

void
assh_plat_cleanup(void)
{
    if (crypto_stack != NULL) {
        FreeVec(crypto_stack);
        crypto_stack = NULL;
    }
}

long
plat_send_nb(void *conn, const unsigned char *p, unsigned long n)
{
    LONG w;

    w = send((LONG)conn, (APTR)p, (LONG)n, 0);
    if (w > 0)
        return (long)w;
    if (w < 0 && Errno() == EWOULDBLOCK)
        return PLAT_EAGAIN;
    return -1;
}

long
plat_recv_nb(void *conn, unsigned char *p, unsigned long n)
{
    LONG r;

    r = recv((LONG)conn, (APTR)p, (LONG)n, 0);
    if (r >= 0)
        return (long)r;
    if (Errno() == EWOULDBLOCK)
        return PLAT_EAGAIN;
    return -1;
}

int
plat_send(void *conn, const unsigned char *p, unsigned long n)
{
    long w;

    while (n > 0) {
        w = plat_send_nb(conn, p, n);
        if (w == PLAT_EAGAIN)
            continue;
        if (w <= 0)
            return -1;
        p += (unsigned long)w;
        n -= (unsigned long)w;
    }
    return 0;
}

long
plat_recv(void *conn, unsigned char *p, unsigned long n)
{
    long r;

    for (;;) {
        r = plat_recv_nb(conn, p, n);
        if (r != PLAT_EAGAIN)
            return r;
    }
}

void
plat_log(const char *msg)
{
    BPTR out;

    out = Output();
    if (out != 0)
        Write(out, (APTR)msg, (LONG)strlen(msg));
}

void
plat_output(int ext, const unsigned char *p, unsigned long n)
{
    BPTR out;

    (void)ext;
    out = Output();
    if (out != 0)
        Write(out, (APTR)p, (LONG)n);
}

long
plat_prompt(const char *prompt, char *buf, unsigned long len, int echo)
{
    (void)prompt;
    (void)buf;
    (void)len;
    (void)echo;
    /* Library clients supply a prompt hook; default refuses. */
    return -1;
}

unsigned char *
plat_readfile(const char *name, unsigned long *len)
{
    unsigned char *b;
    BPTR fh;
    LONG size;

    fh = Open((STRPTR)name, MODE_OLDFILE);
    if (fh == 0)
        return NULL;
    Seek(fh, 0, OFFSET_END);
    size = Seek(fh, 0, OFFSET_BEGINNING);
    b = size >= 0 ? (unsigned char *)malloc((unsigned long)size + 1) : NULL;
    if (b != NULL && Read(fh, b, size) != size) {
        free(b);
        b = NULL;
    }
    Close(fh);
    if (b != NULL) {
        b[size] = 0;
        *len = (unsigned long)size;
    }
    return b;
}

int
plat_appendfile(const char *name, const char *data, unsigned long len)
{
    BPTR fh;
    LONG w;

    fh = Open((STRPTR)name, MODE_READWRITE);
    if (fh == 0)
        fh = Open((STRPTR)name, MODE_NEWFILE);
    if (fh == 0)
        return -1;
    Seek(fh, 0, OFFSET_END);
    w = Write(fh, (APTR)data, (LONG)len);
    Close(fh);
    return w == (LONG)len ? 0 : -1;
}

const char *
plat_known_hosts(void)
{
    return "ENVARC:ssh/known_hosts";
}
