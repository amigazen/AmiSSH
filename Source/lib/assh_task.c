/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * assh_task.c - per-task SocketBase tracking for amissh.library.
 *
 * Same rules as AmiTLS: never AllocMem under a semaphore; Expunge uses
 * only AttemptSemaphore.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/lists.h>
#include <exec/semaphores.h>
#include <exec/tasks.h>
#include <proto/exec.h>

#include <libraries/amissh.h>
#include "private/amisshbase.h"
#include "private/assh_internal.h"

/* AmiSshBase / SocketBase are owned by StartUp.c and amissh_funcs.c. */
extern struct Library *SocketBase;

static struct SshTaskState *
task_find(struct AmiSshBase *base, struct Task *task)
{
    struct Node *n;
    struct SshTaskState *t;

    for (n = base->asb_TaskList.lh_Head;
            n->ln_Succ != NULL; n = n->ln_Succ) {
        t = (struct SshTaskState *)n;
        if (t->sts_Task == task)
            return t;
    }
    return NULL;
}

LONG
assh_task_attach(struct AmiSshBase *base, struct Library *sock, APTR errno_ptr)
{
    struct Task *task;
    struct SshTaskState *t, *neu;

    if (base == NULL)
        return SSHERR_FAIL;
    task = FindTask(NULL);

    ObtainSemaphore(&base->asb_TaskSema);
    t = task_find(base, task);
    if (t != NULL) {
        t->sts_SocketBase = sock;
        t->sts_ErrnoPtr = errno_ptr;
        t->sts_RefCount++;
        ReleaseSemaphore(&base->asb_TaskSema);
        SocketBase = sock;
        return SSHERR_OK;
    }
    ReleaseSemaphore(&base->asb_TaskSema);

    neu = (struct SshTaskState *)AllocMem(sizeof(*neu), MEMF_CLEAR);
    if (neu == NULL)
        return SSHERR_MEM;
    neu->sts_Task = task;
    neu->sts_SocketBase = sock;
    neu->sts_ErrnoPtr = errno_ptr;
    neu->sts_RefCount = 1;

    ObtainSemaphore(&base->asb_TaskSema);
    if (task_find(base, task) != NULL) {
        ReleaseSemaphore(&base->asb_TaskSema);
        FreeMem(neu, sizeof(*neu));
        return assh_task_attach(base, sock, errno_ptr);
    }
    AddTail(&base->asb_TaskList, &neu->sts_Node);
    ReleaseSemaphore(&base->asb_TaskSema);
    SocketBase = sock;
    return SSHERR_OK;
}

VOID
assh_task_detach(struct AmiSshBase *base)
{
    struct Task *task;
    struct SshTaskState *t;

    if (base == NULL)
        return;
    task = FindTask(NULL);
    ObtainSemaphore(&base->asb_TaskSema);
    t = task_find(base, task);
    if (t != NULL) {
        if (--t->sts_RefCount == 0) {
            Remove(&t->sts_Node);
            FreeMem(t, sizeof(*t));
        }
    }
    ReleaseSemaphore(&base->asb_TaskSema);
}

struct SshTaskState *
assh_task_current(struct AmiSshBase *base)
{
    struct SshTaskState *t;

    if (base == NULL)
        return NULL;
    ObtainSemaphore(&base->asb_TaskSema);
    t = task_find(base, FindTask(NULL));
    ReleaseSemaphore(&base->asb_TaskSema);
    return t;
}

BOOL
assh_expunge_blocked(struct AmiSshBase *base)
{
    struct Node *node;
    BOOL busy;

    if (!AttemptSemaphore(&base->asb_TaskSema))
        return TRUE;
    busy = (BOOL)(base->asb_ConnCount != 0);
    if (!busy) {
        while ((node = RemHead(&base->asb_TaskList)) != NULL)
            FreeMem(node, sizeof(struct SshTaskState));
    }
    ReleaseSemaphore(&base->asb_TaskSema);
    if (busy)
        return TRUE;
    if (!AttemptSemaphore(&base->asb_GlobalSema))
        return TRUE;
    ReleaseSemaphore(&base->asb_GlobalSema);
    return FALSE;
}
