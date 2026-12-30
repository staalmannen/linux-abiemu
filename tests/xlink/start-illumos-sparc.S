/* SPDX-License-Identifier: GPL-2.0 */
/*
 * illumos 32-bit SPARC (V8+) crt1 for a dynamic program: argc above
 * the 64-byte register window save area at %sp, a loader's atexit()
 * handler in %g1; libc initialises itself.
 */
	.text
	.globl _start
_start:
	clr	%fp
	ld	[%sp + 64], %l0		/* argc */
	add	%sp, 68, %l1		/* argv */
	sll	%l0, 2, %l2
	add	%l1, %l2, %l2
	add	%l2, 4, %l2		/* env */
	sub	%sp, 96, %sp
	sethi	%hi(_environ), %g2
	st	%l2, [%g2 + %lo(_environ)]
	sethi	%hi(___Argv), %g2
	st	%l1, [%g2 + %lo(___Argv)]
	tst	%g1
	be	1f
	 nop
	call	atexit
	 mov	%g1, %o0
1:	mov	%l0, %o0
	mov	%l1, %o1
	call	main
	 mov	%l2, %o2
	call	exit
	 nop
	.globl _environ, environ, ___Argv
	.data
	.p2align 2
_environ:
environ:	.word 0
___Argv:	.word 0
	.section .note.GNU-stack, "", @progbits
