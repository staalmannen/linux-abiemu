/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NetBSD mips N32 crt0 for a dynamic program: argc and the 32-bit
 * argv and env pointers at sp, t9 the entry (abicalls); libc
 * initialises itself.
 */
	.abicalls
	.text
	.globl	_start
	.ent	_start
_start:
	.set	noreorder
	.cpsetup $25, $0, _start
	.set	reorder
	lw	$16, 0($29)		/* argc */
	addiu	$17, $29, 4		/* argv */
	sll	$18, $16, 2
	addu	$18, $17, $18
	addiu	$18, $18, 4		/* env */
	addiu	$29, $29, -32
	sw	$18, environ
	lw	$8, 0($17)
	sw	$8, __progname
	move	$4, $16
	move	$5, $17
	move	$6, $18
	jal	main
	move	$4, $2
	jal	exit
	.end	_start
	.globl	environ, __progname
	.data
	.p2align 2
environ:	.word 0
__progname:	.word 0
	.section .note.netbsd.ident, "a", @note
	.p2align 2
	.long 7, 4, 1
	.asciz "NetBSD"
	.p2align 2
	.long 1001000000
	.section .note.GNU-stack, "", @progbits
