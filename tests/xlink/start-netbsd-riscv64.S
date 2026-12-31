/* SPDX-License-Identifier: GPL-2.0 */
/* NetBSD riscv64 crt0 for a dynamic program: libc initialises itself */
	.text
	.globl _start
_start:
	.option push
	.option norelax
	lla	gp, __global_pointer$
	.option pop
	ld	a0, 0(sp)		/* argc */
	addi	a1, sp, 8		/* argv */
	slli	t0, a0, 3
	add	a2, a1, t0
	addi	a2, a2, 8		/* env */
	lla	t1, environ
	sd	a2, 0(t1)
	ld	t2, 0(a1)
	lla	t1, __progname
	sd	t2, 0(t1)
	call	main
	call	exit
	.globl environ, __progname
	.data
	.p2align 3
environ:	.quad 0
__progname:	.quad 0
	.section .note.netbsd.ident, "a", @note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1101000000
	.section .note.GNU-stack, "", @progbits
