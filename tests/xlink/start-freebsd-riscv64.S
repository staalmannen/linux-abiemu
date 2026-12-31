/* SPDX-License-Identifier: GPL-2.0 */
/* FreeBSD riscv64 crt1: _start(char **ap in a0, obj_main in a1, void (*cleanup)(void) in a2) */
	.text
	.globl _start
_start:
	.option push
	.option norelax
	lla	gp, __global_pointer$
	.option pop
	mv	a3, a2			/* cleanup */
	addi	a1, a0, 8		/* argv */
	ld	a0, 0(a0)		/* argc */
	slli	t0, a0, 3
	add	a2, a1, t0
	addi	a2, a2, 8		/* env */
	lla	a4, main
	tail	__libc_start1		/* (argc, argv, env, cleanup, main) */
	.globl environ, __progname
	.data
	.p2align 3
environ:	.quad 0
__progname:	.quad 0
	.section .note.GNU-stack, "", @progbits
