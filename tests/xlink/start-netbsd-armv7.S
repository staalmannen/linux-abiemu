/* SPDX-License-Identifier: GPL-2.0 */
/* NetBSD 32-bit arm crt0 for a dynamic program: libc initialises itself */
	.syntax	unified
	.arm
	.text
	.globl _start
_start:
	ldr	r0, [sp]		/* argc */
	add	r1, sp, #4		/* argv */
	add	r2, r1, r0, lsl #2
	add	r2, r2, #4		/* env */
	ldr	r3, =environ
	str	r2, [r3]
	ldr	r4, [r1]
	ldr	r3, =__progname
	str	r4, [r3]
	bic	sp, sp, #7
	bl	main
	bl	exit
	.ltorg
	.globl environ, __progname
	.data
	.p2align 2
environ:	.long 0
__progname:	.long 0
	.section .note.netbsd.ident, "a", %note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1001000000
	.section .note.GNU-stack, "", %progbits
