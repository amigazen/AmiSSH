# mbedcrypto_sources.mk - the Mbed TLS crypto modules AmiSSH links.
#
# Compiled by path from the AmiTLS tree (one Mbed TLS in the source tree):
# AmiTLS's mbedtls_sources.mk minus TLS, X.509 and ChaCha20/Poly1305.

MBEDTLS_SRCDIRS = \
	$(MBDIR)/tf-psa-crypto/core \
	$(MBDIR)/tf-psa-crypto/drivers/builtin/src \
	$(MBDIR)/tf-psa-crypto/extras \
	$(MBDIR)/tf-psa-crypto/platform \
	$(MBDIR)/tf-psa-crypto/utilities

MBEDTLS_NAMES = \
	psa_crypto psa_crypto_client psa_crypto_driver_wrappers_no_static \
	psa_crypto_random psa_crypto_slot_management psa_util \
	aes bignum bignum_core block_cipher ctr_drbg ecdsa ecp ecp_curves \
	entropy entropy_poll gcm psa_crypto_aead psa_crypto_cipher \
	psa_crypto_ecp psa_crypto_hash psa_crypto_mac psa_crypto_rsa \
	psa_util_internal rsa rsa_alt_helpers sha1 sha256 sha512 \
	md pk pk_ecc pk_rsa pk_wrap pkparse \
	platform platform_util \
	asn1parse asn1write base64 constant_time oid pem

MBEDTLS_OBJS = $(addprefix $(OBJDIR)/,$(addsuffix .o,$(MBEDTLS_NAMES)))
