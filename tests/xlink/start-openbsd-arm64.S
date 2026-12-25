/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD arm64 crt0: argc at sp, the cleanup function in x2; libc's
 * _csu_finish(argv, envp, cleanup) sets environ
 * and __progname, then exit(main(...)).
 */
	.text
	.globl _start
_start:
	mov	x22, x2			/* cleanup */
	ldr	x19, [sp]		/* argc */
	add	x20, sp, #8		/* argv */
	add	x21, x20, x19, lsl #3
	add	x21, x21, #8		/* env */
	mov	x0, x20
	mov	x1, x21
	mov	x2, x22
	bl	_csu_finish
	mov	x0, x19
	mov	x1, x20
	mov	x2, x21
	bl	main
	bl	exit
	.section .note.openbsd.ident, "a", @note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", @progbits
