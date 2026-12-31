/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD riscv64 crt0: argc at sp, the cleanup function in a3; libc's
 * _csu_finish(argv, envp, cleanup) sets environ and __progname, then
 * exit(main(...)).
 */
	.text
	.globl _start
_start:
	.option push
	.option norelax
	lla	gp, __global_pointer$
	.option pop
	mv	s3, a3			/* cleanup */
	ld	s0, 0(sp)		/* argc */
	addi	s1, sp, 8		/* argv */
	slli	t0, s0, 3
	add	s2, s1, t0
	addi	s2, s2, 8		/* env */
	mv	a0, s1
	mv	a1, s2
	mv	a2, s3
	call	_csu_finish
	mv	a0, s0
	mv	a1, s1
	mv	a2, s2
	call	main
	call	exit
	.section .note.openbsd.ident, "a", @note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", @progbits
