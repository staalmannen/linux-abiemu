/* SPDX-License-Identifier: GPL-2.0 */
/* FreeBSD arm64 crt1: _start(char **ap, ..., void (*cleanup)(void) in x2) */
	.text
	.globl _start
_start:
	mov	x3, x2			/* cleanup */
	add	x1, x0, #8		/* argv */
	ldr	x0, [x0]		/* argc */
	add	x2, x1, x0, lsl #3
	add	x2, x2, #8		/* env */
	adrp	x4, main
	add	x4, x4, :lo12:main
	b	__libc_start1		/* (argc, argv, env, cleanup, main) */
	.globl environ, __progname
	.data
	.p2align 3
environ:	.quad 0
__progname:	.quad 0
	.section .note.GNU-stack, "", @progbits
