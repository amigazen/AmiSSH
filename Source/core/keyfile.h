/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * keyfile.h - user private keys (openssh-key-v1).
 */
#ifndef SSH_KEYFILE_H
#define SSH_KEYFILE_H

#include "crypto/ssh_crypto.h"

struct ssh_key {
    char type[32];              /* ssh-rsa, ecdsa-sha2-nistp256 */
    int rsa;
    SC_PRIVKEY *priv;
    unsigned char *pub;         /* public key blob */
    unsigned long publen;
};

/* quiet: say nothing if the file does not exist (default key names) */
struct ssh_key *key_load(const char *file, int quiet);
void key_free(struct ssh_key *k);

#endif
