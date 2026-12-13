/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * host_entropy.c - MBEDTLS_PSA_DRIVER_GET_ENTROPY for the host build.
 * (The Amiga build uses AmiTLS's atls_mbedtls_platform.c instead.)
 */
#include <stdlib.h>
#include <psa/crypto.h>
#include <mbedtls/platform.h>

int
mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags,
    size_t *estimate_bits, unsigned char *output, size_t output_size)
{
    (void)flags;
    arc4random_buf(output, output_size);
    *estimate_bits = output_size * 8;
    return 0;
}
