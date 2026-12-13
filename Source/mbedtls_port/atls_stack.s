; SPDX-License-Identifier: BSD-2-Clause
; Copyright 2026 amigazen project
;
; atls_stack.s - run a C function on a private stack (exec StackSwap)
;
;   LONG atls_stack_call(struct StackSwapStruct *sss, LONG (*fn)(APTR),
;                        APTR arg);
;
; Arguments on the stack (C calling convention), result in D0.  StackSwap
; (exec LVO -732, V37) exchanges the task's stack with the one in sss, and
; the second call swaps back, so the caller's frame is untouched while fn
; runs.  fn follows the Amiga ABI: D2-D7/A2-A6 survive the call, which
; keeps sss (A2), fn (A3) and arg (D2) live across the swaps.
; Set sss->stk_Pointer = sss->stk_Upper before each call.

_LVOStackSwap	EQU	-732

	SECTION	atls_stack,CODE

	XDEF	_atls_stack_call
_atls_stack_call:
	movem.l	d2-d3/a2-a3/a6,-(a7)
	move.l	24(a7),a2
	move.l	28(a7),a3
	move.l	32(a7),d2
	move.l	4,a6
	move.l	a2,a0
	jsr	_LVOStackSwap(a6)
	move.l	d2,-(a7)
	jsr	(a3)
	addq.l	#4,a7
	move.l	d0,d3
	move.l	4,a6
	move.l	a2,a0
	jsr	_LVOStackSwap(a6)
	move.l	d3,d0
	movem.l	(a7)+,d2-d3/a2-a3/a6
	rts

	END
