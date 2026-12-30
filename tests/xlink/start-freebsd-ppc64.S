/* SPDX-License-Identifier: GPL-2.0 */
/*
 * FreeBSD powerpc64 (ELFv2) crt1: _start(argc, argv, env, aux, cleanup)
 * in r3-r7, with r12 the entry
 */
	.abiversion 2
	.text
	.globl _start
	.type _start, @function
_start:
	addis	2, 12, .TOC.-_start@ha
	addi	2, 2, .TOC.-_start@l
	.localentry _start, .-_start
	mr	6, 7			/* cleanup */
	addis	7, 2, main@toc@ha
	addi	7, 7, main@toc@l
	stdu	1, -64(1)
	bl	__libc_start1		/* (argc, argv, env, cleanup, main) */
	nop
	.size _start, .-_start
	.globl environ, __progname
	.data
	.p2align 3
environ:	.quad 0
__progname:	.quad 0
	.section .note.GNU-stack, "", @progbits
