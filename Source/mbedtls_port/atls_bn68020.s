; SPDX-License-Identifier: BSD-2-Clause
; Copyright 2026 amigazen project
;
; atls_bn68020.s - the bignum limb loops for the 68020 build (see atls_bignum.i).
; Assembled from Source/lib_source, so the INCLUDE path starts there.

	MACHINE	68020
ATLS_BN_020	EQU	1

	INCLUDE	"mbedtls_port/atls_bignum.i"

	END
