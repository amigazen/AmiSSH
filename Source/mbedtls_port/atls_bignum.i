; SPDX-License-Identifier: BSD-2-Clause
; Copyright 2026 amigazen project
;
; atls_bignum.i - 680x0 versions of the Mbed TLS bignum_core.c limb loops
;                 and of the P-256 reduction in ecp_curves.c
;
; Included by atls_bn68000.s and atls_bn68020.s, which set ATLS_BN_020.
; Mbed TLS is compiled with -DATLS_ASM_BIGNUM, which leaves out the C
; definitions of these functions (vendor_mbedtls.py adds the #if around them).
;
;   mbedtls_mpi_uint mbedtls_mpi_core_add(X, A, B, limbs)        X = A + B
;   mbedtls_mpi_uint mbedtls_mpi_core_sub(X, A, B, limbs)        X = A - B
;   mbedtls_mpi_uint mbedtls_mpi_core_add_if(X, A, limbs, cond)  X += cond ? A : 0
;   mbedtls_ct_condition_t mbedtls_mpi_core_lt_ct(A, B, limbs)   A < B ? ~0 : 0
;   void mbedtls_mpi_core_cond_assign(X, A, limbs, mask)         X = mask ? A : X
;   void mbedtls_mpi_core_cond_swap(X, Y, limbs, mask)           swap if mask
;   mbedtls_mpi_uint mbedtls_mpi_core_mla(d, d_len, s, s_len, b) d += s * b
;   int mbedtls_ecp_mod_p256_raw(X, X_limbs)       X = X mod p256 (quasi)
;
; C calling convention: arguments on the stack, result in D0, D2-D7/A2-A6
; preserved.  Limbs are 32 bits, least significant first.
;
; Constant time, as the C versions are meant to be: no branch or address
; depends on limb values or on the condition masks.  The carry runs through
; the X flag (addx/subx), and the loops count limbs with dbra, which leaves
; X alone; MBEDTLS_MPI_MAX_LIMBS (10000) keeps counts below 65536.  The
; 68000 mulu.w takes longer for operands with more 1 bits, as the C code's
; multiply helper does on that CPU; the 68020 mulu.l does not.
; A mask is used bit for bit, as mbedtls_ct_if() does: (m & a) | (~m & b).

	SECTION	atls_bignum,CODE

	XDEF	_mbedtls_mpi_core_add
	XDEF	_mbedtls_mpi_core_sub
	XDEF	_mbedtls_mpi_core_add_if
	XDEF	_mbedtls_mpi_core_lt_ct
	XDEF	_mbedtls_mpi_core_cond_assign
	XDEF	_mbedtls_mpi_core_cond_swap
	XDEF	_mbedtls_mpi_core_mla
	XDEF	_mbedtls_ecp_mod_p256_raw

; ---- X = A + B, returns the carry (0 or 1) ---------------------------------
_mbedtls_mpi_core_add:
	movem.l	d2/a2,-(a7)
	movem.l	12(a7),a0-a2		; X, A, B
	move.l	24(a7),d0		; limbs
	moveq	#0,d1
	tst.l	d0
	beq.s	atls_add_ret
	subq.l	#1,d0
	add.l	d1,d1			; X flag = 0
atls_add_loop:
	move.l	(a1)+,d1
	move.l	(a2)+,d2
	addx.l	d2,d1
	move.l	d1,(a0)+
	dbra	d0,atls_add_loop
	moveq	#0,d1
	addx.l	d1,d1
atls_add_ret:
	move.l	d1,d0
	movem.l	(a7)+,d2/a2
	rts

; ---- X = A - B, returns the borrow (0 or 1) --------------------------------
_mbedtls_mpi_core_sub:
	movem.l	d2/a2,-(a7)
	movem.l	12(a7),a0-a2		; X, A, B
	move.l	24(a7),d0		; limbs
	moveq	#0,d1
	tst.l	d0
	beq.s	atls_sub_ret
	subq.l	#1,d0
	add.l	d1,d1			; X flag = 0
atls_sub_loop:
	move.l	(a1)+,d1
	move.l	(a2)+,d2
	subx.l	d2,d1
	move.l	d1,(a0)+
	dbra	d0,atls_sub_loop
	moveq	#0,d1
	addx.l	d1,d1
atls_sub_ret:
	move.l	d1,d0
	movem.l	(a7)+,d2/a2
	rts

; ---- X += cond ? A : 0, returns the carry ----------------------------------
_mbedtls_mpi_core_add_if:
	movem.l	d2-d3,-(a7)
	movem.l	12(a7),a0-a1		; X, A
	move.l	20(a7),d0		; limbs
	move.l	24(a7),d3		; cond
	neg.l	d3			; X flag = (cond != 0)
	subx.l	d3,d3			; mask = cond ? ~0 : 0
	moveq	#0,d1
	tst.l	d0
	beq.s	atls_addif_ret
	subq.l	#1,d0
	add.l	d1,d1			; X flag = 0
atls_addif_loop:
	move.l	(a1)+,d1
	and.l	d3,d1			; and leaves X alone
	move.l	(a0),d2
	addx.l	d1,d2
	move.l	d2,(a0)+
	dbra	d0,atls_addif_loop
	moveq	#0,d1
	addx.l	d1,d1
atls_addif_ret:
	move.l	d1,d0
	movem.l	(a7)+,d2-d3
	rts

; ---- A < B ? ~0 : 0 (the borrow out of A - B) ------------------------------
_mbedtls_mpi_core_lt_ct:
	move.l	d2,-(a7)
	movem.l	8(a7),a0-a1		; A, B
	move.l	16(a7),d0		; limbs
	beq.s	atls_lt_ret		; 0 limbs: equal, D0 = 0
	subq.l	#1,d0
	moveq	#0,d1
	add.l	d1,d1			; X flag = 0
atls_lt_loop:
	move.l	(a0)+,d1
	move.l	(a1)+,d2
	subx.l	d2,d1
	dbra	d0,atls_lt_loop
	subx.l	d0,d0			; -borrow
atls_lt_ret:
	move.l	(a7)+,d2
	rts

; ---- X[i] = (mask & A[i]) | (~mask & X[i]) ---------------------------------
_mbedtls_mpi_core_cond_assign:
	movem.l	d2-d3,-(a7)
	movem.l	12(a7),a0-a1		; X, A
	cmpa.l	a0,a1
	beq.s	atls_ca_ret		; X == A: nothing to do (as the C code)
	move.l	20(a7),d0		; limbs
	beq.s	atls_ca_ret
	move.l	24(a7),d3		; mask
	subq.l	#1,d0
atls_ca_loop:
	move.l	(a1)+,d1
	move.l	(a0),d2
	eor.l	d2,d1
	and.l	d3,d1
	eor.l	d1,d2
	move.l	d2,(a0)+
	dbra	d0,atls_ca_loop
atls_ca_ret:
	movem.l	(a7)+,d2-d3
	rts

; ---- swap X[i] and Y[i] where mask is set ----------------------------------
_mbedtls_mpi_core_cond_swap:
	movem.l	d2-d4,-(a7)
	movem.l	16(a7),a0-a1		; X, Y
	cmpa.l	a0,a1
	beq.s	atls_cs_ret
	move.l	24(a7),d0		; limbs
	beq.s	atls_cs_ret
	move.l	28(a7),d3		; mask
	subq.l	#1,d0
atls_cs_loop:
	move.l	(a0),d1
	move.l	(a1),d2
	move.l	d1,d4
	eor.l	d2,d4
	and.l	d3,d4
	eor.l	d4,d1
	eor.l	d4,d2
	move.l	d1,(a0)+
	move.l	d2,(a1)+
	dbra	d0,atls_cs_loop
atls_cs_ret:
	movem.l	(a7)+,d2-d4
	rts

; ---- d[0..d_len) += s[0..s_len) * b, returns the carry out of d ------------
; As the C code: s_len is cut to d_len, then the carry runs through the
; d_len - s_len limbs above.  Per limb, s*b + c + d < 2^64, so the high
; longword never overflows.

	IFNE	ATLS_BN_020

_mbedtls_mpi_core_mla:
	movem.l	d2-d6/a2-a3,-(a7)	; 28 bytes
	move.l	32(a7),a3		; d
	move.l	36(a7),d5		; d_len
	move.l	40(a7),a2		; s
	move.l	44(a7),d0		; s_len
	move.l	48(a7),d2		; b
	cmp.l	d5,d0
	bls.s	atls_mla_len
	move.l	d5,d0			; s_len = d_len
atls_mla_len:
	sub.l	d0,d5			; excess limbs
	moveq	#0,d3			; carry
	moveq	#0,d6			; zero, for addx
	tst.l	d0
	beq.s	atls_mla_excess
	subq.l	#1,d0
atls_mla_loop:
	move.l	(a2)+,d1
	mulu.l	d2,d4:d1		; d4:d1 = s[i] * b
	add.l	d3,d1
	addx.l	d6,d4
	add.l	d1,(a3)+
	addx.l	d6,d4
	move.l	d4,d3
	dbra	d0,atls_mla_loop
atls_mla_excess:
	tst.l	d5
	beq.s	atls_mla_ret
	subq.l	#1,d5
atls_mla_xloop:
	add.l	d3,(a3)+
	moveq	#0,d3			; moveq leaves X alone
	addx.l	d3,d3
	dbra	d5,atls_mla_xloop
atls_mla_ret:
	move.l	d3,d0
	movem.l	(a7)+,d2-d6/a2-a3
	rts

	ENDC

	IFEQ	ATLS_BN_020

; 68000: s * b from four 16x16 mulu.w products.
;   s = sh:sl, b = bh:bl
;   lo = sl*bl + (sl*bh + sh*bl) << 16
;   hi = sh*bh + (sl*bh + sh*bl) >> 16 (33-bit middle sum) + carry from lo
_mbedtls_mpi_core_mla:
	movem.l	d2-d7/a2-a3,-(a7)	; 32 bytes
	move.l	36(a7),a3		; d
	move.l	40(a7),a0		; d_len (A0: counts only)
	move.l	44(a7),a2		; s
	move.l	48(a7),d0		; s_len
	move.l	52(a7),d2		; b: bl in the low word
	cmp.l	a0,d0
	bls.s	atls_mla_len
	move.l	a0,d0			; s_len = d_len
atls_mla_len:
	suba.l	d0,a0			; excess limbs
	move.l	d2,d6
	swap	d6			; bh in the low word
	moveq	#0,d3			; carry
	tst.l	d0
	beq.s	atls_mla_excess
	subq.l	#1,d0
atls_mla_loop:
	move.l	(a2)+,d1		; s[i]
	move.w	d1,d4
	mulu.w	d2,d4			; p0 = sl*bl
	move.w	d1,d5
	mulu.w	d6,d5			; p1 = sl*bh
	swap	d1
	move.w	d1,d7
	mulu.w	d2,d7			; p2 = sh*bl
	mulu.w	d6,d1			; p3 = sh*bh
	add.l	d7,d5			; mid = p1 + p2, X = bit 32
	moveq	#0,d7
	addx.w	d7,d7
	swap	d7			; bit 32 of mid, at bit 16 of hi
	add.l	d7,d1
	move.l	d5,d7
	clr.w	d7
	swap	d7			; mid >> 16
	add.l	d7,d1			; hi without the carry from lo
	swap	d5
	clr.w	d5			; mid << 16
	add.l	d5,d4			; lo
	moveq	#0,d7			; zero, for addx (moveq leaves X)
	addx.l	d7,d1
	add.l	d3,d4			; + carry in
	addx.l	d7,d1
	add.l	d4,(a3)+		; + d[i]
	addx.l	d7,d1
	move.l	d1,d3			; carry out
	dbra	d0,atls_mla_loop
atls_mla_excess:
	move.l	a0,d5
	tst.l	d5
	beq.s	atls_mla_ret
	subq.l	#1,d5
atls_mla_xloop:
	add.l	d3,(a3)+
	moveq	#0,d3
	addx.l	d3,d3
	dbra	d5,atls_mla_xloop
atls_mla_ret:
	move.l	d3,d0
	movem.l	(a7)+,d2-d7/a2-a3
	rts

	ENDC

; ---- P-256 fast quasi-reduction (ecp_curves.c, FIPS 186-3 D.2.3) ----------
; X is 16 limbs (a 512-bit value); the result, < 2^256, is left in X[0..7]
; and X[8..15] are cleared.  Returns 0, or MBEDTLS_ERR_ECP_BAD_INPUT_DATA
; (PSA_ERROR_INVALID_ARGUMENT, -135) when X_limbs is not 16 or a carry is
; left (the C code's LAST).
; The C code's 64-bit accumulator 'cur' is D1:D0 (D1 signed, small); its
; extract_carry(cur) is D1 itself.  D7 = 0 for addx/subx.

P256ADD	MACRO
	add.l	\1*4(a0),d0
	addx.l	d7,d1
	ENDM

P256SUB	MACRO
	sub.l	\1*4(a0),d0
	subx.l	d7,d1
	ENDM

; NEXT: store chunk \1, load chunk \1+1 and add the signed carry to it
P256NXT	MACRO
	move.l	d0,\1*4(a0)
	move.l	\1*4+4(a0),d0
	move.l	d1,d2			; c, sets N
	smi	d1
	ext.w	d1
	ext.l	d1			; high longword of (int64)c
	add.l	d2,d0
	addx.l	d7,d1
	ENDM

; cur += last_c (D4:D3) / cur -= last_c
P256ADDL	MACRO
	add.l	d3,d0
	addx.l	d4,d1
	ENDM

P256SUBL	MACRO
	sub.l	d3,d0
	subx.l	d4,d1
	ENDM

; RESET: last_c = carry; store chunk 7; load chunk 0
P256RST	MACRO
	move.l	d0,7*4(a0)
	move.l	d1,d3			; last_c
	smi	d4
	ext.w	d4
	ext.l	d4
	move.l	(a0),d0
	moveq	#0,d1
	ENDM

_mbedtls_ecp_mod_p256_raw:
	movem.l	d2-d4/d7,-(a7)		; 16 bytes
	move.l	20(a7),a0		; X
	moveq	#16,d0
	cmp.l	24(a7),d0		; X_limbs
	bne	atls_p256_bad
	moveq	#0,d7
	moveq	#0,d1
	move.l	(a0),d0			; INIT: cur = A0
	P256ADD	8
	P256ADD	9
	P256SUB	11
	P256SUB	12
	P256SUB	13
	P256SUB	14
	P256NXT	0			; A1
	P256ADD	9
	P256ADD	10
	P256SUB	12
	P256SUB	13
	P256SUB	14
	P256SUB	15
	P256NXT	1			; A2
	P256ADD	10
	P256ADD	11
	P256SUB	13
	P256SUB	14
	P256SUB	15
	P256NXT	2			; A3
	P256ADD	11
	P256ADD	11
	P256ADD	12
	P256ADD	12
	P256ADD	13
	P256SUB	15
	P256SUB	8
	P256SUB	9
	P256NXT	3			; A4
	P256ADD	12
	P256ADD	12
	P256ADD	13
	P256ADD	13
	P256ADD	14
	P256SUB	9
	P256SUB	10
	P256NXT	4			; A5
	P256ADD	13
	P256ADD	13
	P256ADD	14
	P256ADD	14
	P256ADD	15
	P256SUB	10
	P256SUB	11
	P256NXT	5			; A6
	P256ADD	14
	P256ADD	14
	P256ADD	15
	P256ADD	15
	P256ADD	14
	P256ADD	13
	P256SUB	8
	P256SUB	9
	P256NXT	6			; A7
	P256ADD	15
	P256ADD	15
	P256ADD	15
	P256ADD	8
	P256SUB	10
	P256SUB	11
	P256SUB	12
	P256SUB	13
; two rounds of X = X0 + c * R, R = 2^224 - 2^192 - 2^96 + 1
	P256RST
	P256ADDL
	P256NXT	0
	P256NXT	1
	P256NXT	2
	P256SUBL
	P256NXT	3
	P256NXT	4
	P256NXT	5
	P256SUBL
	P256NXT	6
	P256ADDL
	P256RST
	P256ADDL
	P256NXT	0
	P256NXT	1
	P256NXT	2
	P256SUBL
	P256NXT	3
	P256NXT	4
	P256NXT	5
	P256SUBL
	P256NXT	6
	P256ADDL
; LAST: store chunk 7; a carry left is an error; clear chunks 8-15
	move.l	d0,7*4(a0)
	tst.l	d1
	bne.s	atls_p256_bad
	lea	8*4(a0),a0
	moveq	#7,d2
atls_p256_clr:
	clr.l	(a0)+
	dbra	d2,atls_p256_clr
	moveq	#0,d0
	movem.l	(a7)+,d2-d4/d7
	rts
atls_p256_bad:
	move.l	#-135,d0		; MBEDTLS_ERR_ECP_BAD_INPUT_DATA (PSA_ERROR_INVALID_ARGUMENT)
	movem.l	(a7)+,d2-d4/d7
	rts
