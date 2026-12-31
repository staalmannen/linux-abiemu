/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NetBSD 32-bit powerpc crt0 for a dynamic program: _start(argc, argv,
 * envp, obj, cleanup, ps_strings) in r3-r8; libc initialises itself.
 */
	.text
	.globl _start
_start:
	li	0, 0
	stwu	1, -32(1)
	lis	9, environ@ha
	stw	5, environ@l(9)
	lwz	10, 0(4)
	lis	9, __progname@ha
	stw	10, __progname@l(9)
	bl	main
	bl	exit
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
