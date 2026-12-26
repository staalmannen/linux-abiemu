/* SPDX-License-Identifier: GPL-2.0 */
/*
 * illumos sparcv9 crt1 for a dynamic program (no crt1.o in a root
 * without the compiler packages): argc above the register window at
 * %sp + BIAS, a loader's atexit() handler in %g1; libc initialises
 * itself.  _environ and ___Argv are libc's to read.
 */
	.register %g2, #scratch
	.text
	.globl _start
_start:
	clr	%fp
	ldx	[%sp + 2047 + 128], %l0	/* argc */
	add	%sp, 2047 + 136, %l1	/* argv */
	sllx	%l0, 3, %l2
	add	%l1, %l2, %l2
	add	%l2, 8, %l2		/* env */
	sub	%sp, 192, %sp
	sethi	%hi(_environ), %g2
	stx	%l2, [%g2 + %lo(_environ)]
	sethi	%hi(___Argv), %g2
	stx	%l1, [%g2 + %lo(___Argv)]
	brz	%g1, 1f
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
	.p2align 3
_environ:
environ:	.xword 0
___Argv:	.xword 0
	.section .note.GNU-stack, "", @progbits
