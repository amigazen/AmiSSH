/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 amigazen project
 *
 * crypto-config-amissh.h - TF-PSA-Crypto configuration for AmiSSH.
 *
 * Derived from AmiTLS's crypto-config-amitls.h, minus what only TLS needs
 * (TLS 1.2 PRF, HKDF, ChaCha20-Poly1305, P-384).  What SSH uses:
 *   curve25519-sha256, ecdh-sha2-nistp256           X25519, P-256 ECDH
 *   ecdsa-sha2-nistp256, rsa-sha2-256/512           ECDSA, RSA PKCS#1 v1.5
 *   aes128-gcm@openssh.com, aes256-gcm@openssh.com  AES-GCM
 *   exchange hash, key derivation                   SHA-256/512
 *   hashed known_hosts entries                      HMAC-SHA1
 *   user keys (PEM/PKCS#8 fallback)                 PK parse
 */
#ifndef PSA_CRYPTO_CONFIG_H
#define PSA_CRYPTO_CONFIG_H

#define PSA_WANT_ALG_ECDH                       1
#define PSA_WANT_ALG_ECDSA                      1
#define PSA_WANT_ALG_RSA_PKCS1V15_SIGN          1
#define PSA_WANT_ECC_MONTGOMERY_255             1
#define PSA_WANT_ECC_SECP_R1_256                1

#define PSA_WANT_KEY_TYPE_ECC_PUBLIC_KEY        1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_BASIC    1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_IMPORT   1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_EXPORT   1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE 1
#define PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY        1
#define PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC    1
#define PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_IMPORT   1

#define PSA_WANT_ALG_GCM                        1
#define PSA_WANT_KEY_TYPE_AES                   1

#define PSA_WANT_ALG_SHA_1                      1
#define PSA_WANT_ALG_SHA_256                    1
#define PSA_WANT_ALG_SHA_512                    1
#define PSA_WANT_ALG_HMAC                       1
#define PSA_WANT_KEY_TYPE_HMAC                  1

#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_MD_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_BASE64_C
#define MBEDTLS_PEM_PARSE_C

#define MBEDTLS_PSA_DRIVER_GET_ENTROPY

#ifndef AMISSH_HOST
/* Amiga: AmiTLS's platform layer (atls_mbedtls_platform.c) */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#define MBEDTLS_PLATFORM_GMTIME_R_ALT
#else
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_HAVE_TIME
#endif

#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_ECP_NIST_OPTIM

#endif /* PSA_CRYPTO_CONFIG_H */
