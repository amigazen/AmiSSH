/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * lib_emu_test.c - drive the amissh API on m68krun via hostnet.
 *
 * Linked with amissh_funcs.o + portable core + plat_hostnet (not
 * StartUp / assh_plat).  Entry: lib_emu_run(port, mode).
 */

#include <exec/types.h>
#include <utility/tagitem.h>

#include <libraries/amissh.h>
#include "amissh_funcs.h"
#include "private/assh_internal.h"
#include "core/sys.h"
#include "crypto/ssh_crypto.h"

struct Library;
void *SysBase;
struct Library *HostNetBase;
struct Library *OpenLibrary(char *name, unsigned long version);
#pragma libcall SysBase OpenLibrary 228 0902

long hn_connect(long port);
long hn_close(long fd);
long hn_puts(const char *s);
#pragma libcall HostNetBase hn_connect 1e 001
#pragma libcall HostNetBase hn_close 30 001
#pragma libcall HostNetBase hn_puts 3c 801

extern const char emu_command[];
extern const char emu_user[];

static unsigned long out_bytes;
static int out_quiet;

static LONG
run_until(struct SSHSession *s, LONG (*step)(struct SSHSession *))
{
    LONG r;

    for (;;) {
        r = step(s);
        if (r != SSHERR_WOULDBLOCK)
            return r;
        r = assh_process(s);
        if (r != SSHERR_OK && r != SSHERR_WOULDBLOCK)
            return r;
    }
}

static LONG
connect_step(struct SSHSession *s)
{
    return assh_connect(s);
}

static int auth_use_rsa;

static LONG
auth_step_wrap(struct SSHSession *s)
{
    struct TagItem tags[3];

    tags[0].ti_Tag = SSHA_IdentityFile;
    tags[0].ti_Data = (ULONG)(auth_use_rsa ? "key_rsa" : "key_ecdsa");
    tags[1].ti_Tag = TAG_DONE;
    tags[1].ti_Data = 0;
    return assh_auth(s, tags);
}

long
lib_emu_run(long port, long mode)
{
    struct TagItem otags[8];
    struct TagItem ctags[6];
    struct SSHSession *s;
    struct SSHChannel *ch;
    unsigned char buf[256];
    long fd, rc, n;
    char line[64];

    SysBase = *(void **)4;
    HostNetBase = OpenLibrary("m68krun-hostnet.library", 0);
    if (HostNetBase == NULL)
        return 1001;
    out_quiet = mode >= 10;
    out_bytes = 0;
    auth_use_rsa = (mode % 10) == 1;
    ch = NULL;
    s = NULL;
    if (sc_init() != 0)
        return 1002;

    fd = hn_connect(port);
    if (fd < 0)
        return 1004;

    otags[0].ti_Tag = SSHA_Host;
    otags[0].ti_Data = (ULONG)"127.0.0.1";
    otags[1].ti_Tag = SSHA_Port;
    otags[1].ti_Data = (ULONG)port;
    otags[2].ti_Tag = SSHA_User;
    otags[2].ti_Data = (ULONG)emu_user;
    otags[3].ti_Tag = SSHA_Socket;
    otags[3].ti_Data = (ULONG)fd;
    otags[4].ti_Tag = SSHA_KnownHosts;
    otags[4].ti_Data = (ULONG)"known_hosts";
    otags[5].ti_Tag = SSHA_Verbose;
    otags[5].ti_Data = 1;
    otags[6].ti_Tag = TAG_DONE;
    otags[6].ti_Data = 0;

    s = assh_open(NULL, otags);
    if (s == NULL) {
        hn_close(fd);
        return 1005;
    }

    rc = run_until(s, connect_step);
    if (rc != SSHERR_OK) {
        rc = 1100 - rc;
        goto out;
    }

    rc = run_until(s, auth_step_wrap);
    if (rc != SSHERR_OK) {
        rc = 1200 - rc;
        goto out;
    }

    ctags[0].ti_Tag = SSHA_Command;
    ctags[0].ti_Data = (ULONG)emu_command;
    ctags[1].ti_Tag = SSHA_Cols;
    ctags[1].ti_Data = 80;
    ctags[2].ti_Tag = SSHA_Rows;
    ctags[2].ti_Data = 24;
    ctags[3].ti_Tag = TAG_DONE;
    ctags[3].ti_Data = 0;

    ch = assh_channel_open(s, ctags);
    if (ch == NULL) {
        rc = 1301;
        goto out;
    }
    while (ch->sc_Chan != NULL
            && ch->sc_Chan->chop_state != SSH_CHOP_DONE
            && ch->sc_Chan->chop_state != SSH_CHOP_IDLE) {
        rc = assh_process(s);
        if (rc != SSHERR_OK && rc != SSHERR_WOULDBLOCK) {
            rc = 1300 - rc;
            goto out;
        }
    }
    if (ch->sc_Chan == NULL || !ch->sc_Chan->open) {
        rc = 1302;
        goto out;
    }

    assh_channel_eof(ch);
    for (;;) {
        rc = assh_process(s);
        if (rc == SSHERR_CLOSED)
            break;
        if (rc != SSHERR_OK && rc != SSHERR_WOULDBLOCK) {
            rc = 1400 - rc;
            goto out;
        }
        for (;;) {
            n = assh_channel_read(ch, buf, (LONG)(sizeof(buf) - 1));
            if (n == SSHERR_WOULDBLOCK || n == 0)
                break;
            if (n < 0) {
                rc = 1400 - n;
                goto out;
            }
            out_bytes += (unsigned long)n;
            if (!out_quiet) {
                buf[n] = 0;
                hn_puts((char *)buf);
            }
        }
        if (ch->sc_Chan->closed && ch->sc_Chan->rx_len == 0
                && ch->sc_Chan->ex_len == 0)
            break;
    }

    snprintf(line, sizeof(line), "bytes=%lu\n", out_bytes);
    hn_puts(line);
    rc = assh_channel_exit_status(ch);
out:
    if (ch != NULL)
        free(ch);
    if (s != NULL)
        assh_close(s);
    hn_close(fd);
    return rc;
}
