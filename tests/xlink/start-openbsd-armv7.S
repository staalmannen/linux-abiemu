/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD 32-bit arm crt0: argc at sp, the cleanup function in r0;
 * libc's _csu_finish(argv, envp, cleanup) sets environ and __progname,
 * then exit(main(...)).
 */
	.syntax	unified
	.arm
	.text
	.globl _start
_start:
	mov	r7, r0			/* cleanup */
	ldr	r4, [sp]		/* argc */
	add	r5, sp, #4		/* argv */
	add	r6, r5, r4, lsl #2
	add	r6, r6, #4		/* env */
	bic	sp, sp, #7
	mov	r0, r5
	mov	r1, r6
	mov	r2, r7
	bl	_csu_finish
	mov	r0, r4
	mov	r1, r5
	mov	r2, r6
	bl	main
	bl	exit
	.section .note.openbsd.ident, "a", %note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", %progbits
