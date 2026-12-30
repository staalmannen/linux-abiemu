/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NetBSD sparc64 crt0 for a dynamic program: argc above the register
 * window at %sp + BIAS; libc initialises itself.  A frame of our own
 * first: main() may store its arguments in its caller's frame.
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
	sethi	%hi(environ), %g1
	stx	%l2, [%g1 + %lo(environ)]
	ldx	[%l1], %g2
	sethi	%hi(__progname), %g1
	stx	%g2, [%g1 + %lo(__progname)]
	mov	%l0, %o0
	mov	%l1, %o1
	call	main
	 mov	%l2, %o2
	call	exit
	 nop
	.globl environ, __progname
	.data
	.p2align 3
environ:	.xword 0
__progname:	.xword 0
	.section .note.netbsd.ident, "a", @note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1001000000
	.section .note.GNU-stack, "", @progbits
