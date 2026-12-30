/* SPDX-License-Identifier: GPL-2.0 */
/*
 * FreeBSD 32-bit arm crt1: argc at sp, the cleanup function in r2;
 * __libc_start1(argc, argv, env, cleanup, main), main on the stack.
 */
	.syntax	unified
	.arm
	.text
	.globl _start
_start:
	mov	r3, r2			/* cleanup */
	ldr	r0, [sp]		/* argc */
	add	r1, sp, #4		/* argv */
	add	r2, r1, r0, lsl #2
	add	r2, r2, #4		/* env */
	bic	sp, sp, #7
	sub	sp, sp, #8
	ldr	ip, =main
	str	ip, [sp]
	bl	__libc_start1
	.ltorg
	.globl environ, __progname
	.data
	.p2align 2
environ:	.long 0
__progname:	.long 0
	.section .note.GNU-stack, "", %progbits
