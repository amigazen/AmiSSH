/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * amissh_sftp_io.h - bind sftp_transport to amissh.library.
 */
#ifndef AMISSH_SFTP_IO_H
#define AMISSH_SFTP_IO_H

#include <libraries/amissh.h>
#include "core/sftp.h"

struct amissh_sftp_ctx {
    struct SSHSession *s;
    struct SSHChannel *ch;
};

void amissh_sftp_bind(struct sftp_transport *t, struct amissh_sftp_ctx *ctx,
                      struct SSHSession *s, struct SSHChannel *ch);

#endif
