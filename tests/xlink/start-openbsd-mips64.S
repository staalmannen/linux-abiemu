/* SPDX-License-Identifier: GPL-2.0 */
/*
 * OpenBSD mips64 (n64) crt0: argc at sp, t9 the entry (abicalls);
 * libc's _csu_finish(argv, envp, cleanup) sets environ and
 * __progname, then exit(main(...)).
 */
	.abicalls
	.text
	.globl	_start
	.ent	_start
_start:
	.set	noreorder
	.cpsetup $25, $0, _start
	.set	reorder
	ld	$16, 0($29)		/* argc */
	daddiu	$17, $29, 8		/* argv */
	dsll	$18, $16, 3
	daddu	$18, $17, $18
	daddiu	$18, $18, 8		/* env */
	daddiu	$29, $29, -32
	move	$4, $17
	move	$5, $18
	move	$6, $0			/* no cleanup function */
	jal	_csu_finish
	move	$4, $16
	move	$5, $17
	move	$6, $18
	jal	main
	move	$4, $2
	jal	exit
	.end	_start
	.section .note.openbsd.ident, "a", @note
	.p2align 2
	.long 8, 4, 1
	.asciz "OpenBSD"
	.p2align 2
	.long 0
	.section .note.GNU-stack, "", @progbits
