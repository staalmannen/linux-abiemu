/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD i386 crt0: argc at %esp, the cleanup function in %edx;
 * libc's _csu_finish(argv, envp, cleanup) sets environ and __progname,
 * then exit(main(...)).
 */
	.text
	.globl _start
_start:
	movl	(%esp), %esi		/* argc */
	leal	4(%esp), %edi		/* argv */
	leal	8(%esp,%esi,4), %ebp	/* env */
	andl	$-16, %esp
	subl	$4, %esp
	pushl	%edx
	pushl	%ebp
	pushl	%edi
	call	_csu_finish
	addl	$12, %esp
	pushl	%ebp
	pushl	%edi
	pushl	%esi
	call	main
	movl	%eax, (%esp)
	call	exit
	hlt
	.section .note.openbsd.ident, "a", @note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", @progbits
