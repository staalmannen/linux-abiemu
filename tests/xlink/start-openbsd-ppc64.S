/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD powerpc64 (ELFv2) crt0: argc, argv and envp in r3-r5, the
 * cleanup function in r7, r12 the entry; libc's _csu_finish(argv,
 * envp, cleanup) sets environ and __progname, then exit(main(...)).
 */
	.abiversion 2
	.text
	.globl _start
	.type _start, @function
_start:
	addis	2, 12, .TOC.-_start@ha
	addi	2, 2, .TOC.-_start@l
	.localentry _start, .-_start
	mr	14, 3			/* argc */
	mr	15, 4			/* argv */
	mr	16, 5			/* envp */
	stdu	1, -64(1)
	mr	3, 4
	mr	4, 5
	mr	5, 7
	bl	_csu_finish
	nop
	mr	3, 14
	mr	4, 15
	mr	5, 16
	bl	main
	nop
	bl	exit
	nop
	.size _start, .-_start
	.section .note.openbsd.ident, "a", @note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", @progbits
