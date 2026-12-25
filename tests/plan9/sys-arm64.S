/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Plan 9 arm64 run time for the tests: the system call convention
 * (svc #0 with the number in R0, the arguments on the stack from
 * 8(SP)), _main and a note handler entry.
 */
	.section .text._main, "ax"
	.globl _main
_main:					/* R0 = Tos, 0(SP) = argc */
	adrp	x1, _tos
	str	x0, [x1, :lo12:_tos]
	ldr	x0, [sp]
	add	x1, sp, #8
	mov	x2, sp
	and	x2, x2, #-16
	mov	sp, x2
	bl	main
	mov	x1, #0
	mov	x0, #8			/* EXITS */
	bl	p9sys
	udf	#0

	.text
/* long p9sys(nr, a0, a1, a2, a3, a4, a5) using the AAPCS64 convention */
	.globl p9sys
p9sys:
	sub	sp, sp, #64
	str	x1, [sp, #8]
	str	x2, [sp, #16]
	str	x3, [sp, #24]
	str	x4, [sp, #32]
	str	x5, [sp, #40]
	str	x6, [sp, #48]
	svc	#0
	add	sp, sp, #64
	ret

/* note handler: R0 = ureg, 8(SP) = ureg, 16(SP) = note */
	.weak notehandler
	/* after noted(NSAVE): the Ureg in R0, some of the stack ours */
	.weak aftersave1
	.globl aftersave
aftersave:
	mov	x2, sp
	and	x2, x2, #-16
	mov	sp, x2
	bl	aftersave1
	udf	#0

	.globl notetramp
notetramp:
	ldr	x0, [sp, #8]
	ldr	x1, [sp, #16]
	mov	x2, sp
	and	x2, x2, #-16
	mov	sp, x2
	bl	notehandler
	udf	#0

	.data
	.p2align 3
	.globl _tos
_tos:	.quad 0
	.section .note.GNU-stack, "", @progbits
