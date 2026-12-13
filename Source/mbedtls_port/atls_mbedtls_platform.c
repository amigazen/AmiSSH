/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * atls_mbedtls_platform.c - AmigaOS side of what Mbed TLS needs inside
 * amissh.library / Sesshin (no C runtime; atls_mbedtls_libc.c has the
 * string and formatting functions):
 *
 *   calloc/malloc/free     exec AllocVec/FreeVec
 *   time/ms_time           dos DateStamp (Amiga clock, treated as UTC)
 *   get_entropy            timer.device EClock jitter
 *
 * Adapted from AmiTLS mbedtls_port for the Sesshin tree.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/execbase.h>
#include <exec/io.h>
#include <devices/timer.h>
#include <dos/dos.h>

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/timer.h>

#include <stdarg.h>
#include <stddef.h>
#include <time.h>

#include <mbedtls/platform.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/platform_time.h>

#include "mbedtls_amiga.h"

extern struct ExecBase *SysBase;
extern struct DosLibrary *DOSBase;

/* Amiga days start 1978-01-01, 2922 days after the Unix epoch. */
#define ATLS_AMIGA_EPOCH_DAYS 2922L

/* ------------------------------------------------------------------ */
/* Memory                                                              */
/* ------------------------------------------------------------------ */

void *
calloc(size_t n, size_t m)
{
    ULONG size;

    if (n == 0 || m == 0) {
        return NULL;
    }
    if (n > 0xFFFFFFFFUL / m) {
        return NULL;
    }
    size = (ULONG)n * (ULONG)m;
    return AllocVec(size, MEMF_ANY | MEMF_CLEAR);
}

void *
malloc(size_t n)
{
    if (n == 0) {
        return NULL;
    }
    return AllocVec((ULONG)n, MEMF_ANY);
}

void
free(void *p)
{
    if (p != NULL) {
        FreeVec(p);
    }
}

/* AC <assert.h> failure hook: never compiled in (NDEBUG), but resolvable. */
void
_Assert(char *what)
{
    (void)what;
}

/* ------------------------------------------------------------------ */
/* Time                                                                */
/* ------------------------------------------------------------------ */

/*
 * The Amiga clock has no time zone; certificates are checked against it
 * as if it were UTC (as the BearSSL build does).  A clock a few hours off
 * only matters for certificates within hours of their validity limits.
 */
time_t
time(time_t *t)
{
    struct DateStamp ds;
    time_t now;

    if (DOSBase == NULL) {
        now = 0;
    } else {
        DateStamp(&ds);
        now = (time_t)((ds.ds_Days + ATLS_AMIGA_EPOCH_DAYS) * 86400L
            + ds.ds_Minute * 60L + ds.ds_Tick / TICKS_PER_SECOND);
    }
    if (t != NULL) {
        *t = now;
    }
    return now;
}

mbedtls_ms_time_t
mbedtls_ms_time(void)
{
    struct DateStamp ds;
    mbedtls_ms_time_t ms;

    if (DOSBase == NULL) {
        return 0;
    }
    DateStamp(&ds);
    ms = (mbedtls_ms_time_t)(ds.ds_Days + ATLS_AMIGA_EPOCH_DAYS) * 86400000LL;
    ms += (mbedtls_ms_time_t)(ds.ds_Minute * 60000L
        + ds.ds_Tick * (1000L / TICKS_PER_SECOND));
    return ms;
}


/* ------------------------------------------------------------------ */
/* Entropy                                                             */
/* ------------------------------------------------------------------ */

struct Device *TimerBase = NULL;
static struct timerequest *atls_timer_req = NULL;
static ULONG atls_pool[8];

static VOID
atls_timer_open(VOID)
{
    if (TimerBase != NULL || atls_timer_req != NULL) {
        return;
    }
    atls_timer_req = (struct timerequest *)AllocVec(sizeof(*atls_timer_req),
        MEMF_ANY | MEMF_CLEAR);
    if (atls_timer_req == NULL) {
        return;
    }
    if (OpenDevice((STRPTR)TIMERNAME, UNIT_ECLOCK,
            (struct IORequest *)atls_timer_req, 0) != 0) {
        FreeVec(atls_timer_req);
        atls_timer_req = NULL;
        return;
    }
    TimerBase = atls_timer_req->tr_node.io_Device;
}

VOID
atls_mb_platform_cleanup(VOID)
{
    if (atls_timer_req != NULL) {
        if (TimerBase != NULL) {
            CloseDevice((struct IORequest *)atls_timer_req);
        }
        FreeVec(atls_timer_req);
        atls_timer_req = NULL;
    }
    TimerBase = NULL;
}

static ULONG
atls_mix(ULONG h, ULONG v)
{
    h ^= v;
    h *= 0x9E3779B1UL;
    return (h << 13) | (h >> 19);
}

/*
 * MBEDTLS_PSA_DRIVER_GET_ENTROPY.  Each output byte folds 16 samples of
 * EClock timing around a data-dependent busy loop: interrupts, DMA cycle
 * stealing and the other tasks make the low EClock bits unpredictable.
 * The first call also mixes in the date, task and memory state.  The PSA
 * entropy module hashes this before seeding its CTR-DRBG.
 */
int
mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags,
    size_t *estimate_bits, unsigned char *output, size_t output_size)
{
    struct EClockVal ev;
    struct DateStamp ds;
    ULONG h;
    ULONG t0;
    ULONG spin;
    ULONG k;
    size_t i;
    int j;

    (void)flags;
    atls_timer_open();
    h = atls_pool[0];
    if (h == 0) {
        if (DOSBase != NULL) {
            DateStamp(&ds);
            h = atls_mix(h, (ULONG)ds.ds_Days);
            h = atls_mix(h, (ULONG)ds.ds_Minute);
            h = atls_mix(h, (ULONG)ds.ds_Tick);
        }
        h = atls_mix(h, (ULONG)FindTask(NULL));
        h = atls_mix(h, (ULONG)AvailMem(MEMF_ANY));
        h = atls_mix(h, (ULONG)AvailMem(MEMF_ANY | MEMF_LARGEST));
        h = atls_mix(h, (ULONG)SysBase->IdleCount);
        h = atls_mix(h, (ULONG)SysBase->DispCount);
        h = atls_mix(h, (ULONG)&ds);
    }
    for (i = 0; i < output_size; i++) {
        for (j = 0; j < 16; j++) {
            if (TimerBase != NULL) {
                ReadEClock(&ev);
                t0 = ev.ev_lo;
            } else {
                t0 = (ULONG)SysBase->DispCount;
            }
            spin = (h & 15) + 3;
            for (k = 0; k < spin; k++) {
                h = atls_mix(h, k);
            }
            if (TimerBase != NULL) {
                ReadEClock(&ev);
                h = atls_mix(h, ev.ev_lo - t0);
                h = atls_mix(h, ev.ev_hi);
            } else {
                h = atls_mix(h, (ULONG)SysBase->IdleCount ^ t0);
            }
        }
        atls_pool[i & 7] ^= h;
        output[i] = (unsigned char)(h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24));
    }
    atls_pool[0] = h | 1;
    *estimate_bits = output_size * 8;
    return 0;
}

