/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD 32-bit powerpc crt0: argc, argv and envp in r3-r5, ld.so's
 * cleanup function in r7; libc's _csu_finish(argv, envp, cleanup) sets
 * environ and __progname, then exit(main(...)).
 */
	.text
	.globl _start
_start:
	li	0, 0
	stwu	1, -32(1)
	mr	14, 3
	mr	15, 4
	mr	16, 5
	mr	3, 4
	mr	4, 5
	mr	5, 7
	bl	_csu_finish
	mr	3, 14
	mr	4, 15
	mr	5, 16
	bl	main
	bl	exit
	.section .note.openbsd.ident, "a", %note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", %progbits
