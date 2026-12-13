/*
 * Stands in for Mbed TLS's include/mbedtls/mbedtls_config.h: the makefiles
 * put src/crypto/inc ahead of the Mbed TLS include directories, so the
 * AmiSSH configuration is selected without -DMBEDTLS_CONFIG_FILE="...".
 */
#include "config-amissh.h"
