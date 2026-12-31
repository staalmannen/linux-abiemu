/* SPDX-License-Identifier: GPL-2.0 */
/* NetBSD i386 crt0 for a dynamic program: libc initialises itself */
	.text
	.globl _start
_start:
	movl	(%esp), %eax		/* argc */
	leal	4(%esp), %ebx		/* argv */
	leal	8(%esp,%eax,4), %ecx	/* env */
	movl	%ecx, environ
	movl	(%ebx), %edx
	movl	%edx, __progname
	andl	$-16, %esp
	subl	$4, %esp
	pushl	%ecx
	pushl	%ebx
	pushl	%eax
	call	main
	movl	%eax, (%esp)
	call	exit
	hlt
	.globl environ, __progname
	.data
environ:	.long 0
__progname:	.long 0
	.section .note.netbsd.ident, "a", @note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1001000000
	.section .note.GNU-stack, "", @progbits
