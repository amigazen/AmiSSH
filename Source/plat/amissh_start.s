; SPDX-License-Identifier: Apache-2.0
; Copyright 2026 amigazen project
;
*
* amissh_start.s - process entry for AmiSSH (CLI only).
*
* Must be first on the ALink FROM line: the first instruction of the
* first code hunk is the AmigaDOS entry point.  No C library start-up:
* amiga_main() opens what it needs and returns the DOS return code in D0.
* Far data (no A4 base); BSS is cleared by LoadSeg.
*
	SECTION	amissh_start,CODE

	XREF	_amiga_main

	movem.l	d2-d7/a2-a6,-(a7)
	jsr	_amiga_main
	movem.l	(a7)+,d2-d7/a2-a6
	rts

	END
