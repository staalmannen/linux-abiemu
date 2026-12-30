/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD sparc64 crt0: argc above the register window at %sp + BIAS;
 * libc's _csu_finish(argv, envp, cleanup) sets environ and __progname,
 * then exit(main(...)).  A frame of our own first: the callees may
 * store their arguments in their caller's frame.
 *
 * OpenBSD's ld.so makes the PLT read-only and executable once it is
 * bound, whole pages of it: an 8K aligned .bss keeps the program's
 * data off the PLT's last page (OpenBSD's own linker puts the PLT in a
 * segment of its own).
 */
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
	mov	%l1, %o0
	mov	%l2, %o1
	call	_csu_finish
	 clr	%o2			/* no cleanup function */
	mov	%l0, %o0
	mov	%l1, %o1
	call	main
	 mov	%l2, %o2
	call	exit
	 nop
	.bss
	.p2align 13
	.section .note.openbsd.ident, "a", @note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", @progbits
