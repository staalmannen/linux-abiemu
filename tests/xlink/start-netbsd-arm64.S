/* SPDX-License-Identifier: GPL-2.0 */
/* NetBSD arm64 crt0 for a dynamic program: libc initialises itself */
	.text
	.globl _start
_start:
	ldr	x0, [sp]		/* argc */
	add	x1, sp, #8		/* argv */
	add	x2, x1, x0, lsl #3
	add	x2, x2, #8		/* env */
	adrp	x3, environ
	str	x2, [x3, :lo12:environ]
	ldr	x4, [x1]
	adrp	x3, __progname
	str	x4, [x3, :lo12:__progname]
	bl	main
	bl	exit
	.globl environ, __progname
	.data
	.p2align 3
environ:	.quad 0
__progname:	.quad 0
	.section .note.netbsd.ident, "a", @note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1001000000
	.section .note.GNU-stack, "", @progbits
