/* SPDX-License-Identifier: GPL-2.0 */
/*
 * FreeBSD i386 crt1: argc at %esp, the cleanup function in %edx;
 * __libc_start1(argc, argv, env, cleanup, main)
 */
	.text
	.globl _start
_start:
	movl	%esp, %esi
	movl	(%esi), %eax		/* argc */
	leal	4(%esi), %ebx		/* argv */
	leal	8(%esi,%eax,4), %ecx	/* env */
	andl	$-16, %esp
	subl	$12, %esp
	pushl	$main
	pushl	%edx
	pushl	%ecx
	pushl	%ebx
	pushl	%eax
	call	__libc_start1
	hlt
	.globl environ, __progname
	.data
environ:	.long 0
__progname:	.long 0
	.section .note.GNU-stack, "", @progbits
