/* SPDX-License-Identifier: GPL-2.0 */
/* FreeBSD crt1: _start(char **ap, void (*cleanup)(void)) */
	.text
	.globl _start
_start:
	movq	%rsi, %rcx		/* cleanup */
	movq	(%rdi), %r9		/* argc */
	leaq	8(%rdi), %rsi		/* argv */
	leaq	16(%rdi,%r9,8), %rdx	/* env */
	movq	%r9, %rdi
	leaq	main(%rip), %r8
	andq	$-16, %rsp
	call	__libc_start1		/* (argc, argv, env, cleanup, main) */
	hlt
	.globl environ, __progname
	.data
environ:	.quad 0
__progname:	.quad 0
	.section .note.GNU-stack, "", @progbits
