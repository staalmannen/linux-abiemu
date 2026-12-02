/* SPDX-License-Identifier: GPL-2.0 */
/* NetBSD crt0 for a dynamic program: libc initialises itself */
	.text
	.globl _start
_start:
	movq	(%rsp), %rdi		/* argc */
	leaq	8(%rsp), %rsi		/* argv */
	leaq	16(%rsp,%rdi,8), %rdx	/* env */
	movq	%rdx, environ(%rip)
	movq	(%rsi), %rax
	movq	%rax, __progname(%rip)
	andq	$-16, %rsp
	call	main
	movl	%eax, %edi
	call	exit
	hlt
	.globl environ, __progname
	.data
environ:	.quad 0
__progname:	.quad 0
	.section .note.netbsd.ident, "a", @note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1001000000
	.section .note.GNU-stack, "", @progbits
