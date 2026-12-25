/* SPDX-License-Identifier: GPL-2.0 */
/*
 * A minimal i386 illumos crt1: the stack holds argc, argv[], envp[];
 * %edx is ld.so.1's exit routine.  The floating point set up comes
 * first, as in illumos' own crt1.
 */
	.text
	.globl _start
_start:
	xorl	%ebp, %ebp
	pushl	%edx
	call	__fpstart
	popl	%edx
	testl	%edx, %edx
	jz	1f
	pushl	%edx
	call	atexit
	popl	%edx
1:	movl	(%esp), %eax		/* argc */
	leal	4(%esp), %ecx		/* argv */
	leal	8(%esp,%eax,4), %edx	/* envp */
	movl	%edx, _environ
	andl	$-16, %esp
	subl	$4, %esp
	pushl	%edx
	pushl	%ecx
	pushl	%eax
	call	main
	movl	%eax, (%esp)
	call	exit
	hlt
	.globl	_environ
	.data
_environ:	.long 0
	.section .note.GNU-stack, "", @progbits
