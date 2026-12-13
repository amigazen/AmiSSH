/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * Stands in for Mbed TLS's include/mbedtls/mbedtls_config.h: the makefiles
 * put Source/crypto/inc ahead of the Mbed TLS include directories, so the
 * AmiSSH configuration is selected without -DMBEDTLS_CONFIG_FILE="...".
 */
#include "config-amissh.h"
