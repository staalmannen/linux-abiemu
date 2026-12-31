/* SPDX-License-Identifier: GPL-2.0 */
/*
 * abiemu core - the trap #0 vector on m68k, see m68k.c
 *
 * Entered as system_call is: supervisor mode on the task's kernel
 * stack, the exception frame on it, the user's registers untouched.
 */
#include <linux/linkage.h>
#include <linux/errno.h>
#include <asm/unistd.h>
#include <asm/asm-offsets.h>
#include <asm/thread_info.h>

	.text
ENTRY(abi_m68k_trap0)
	/* the pt_regs, as SAVE_ALL_SYS builds it */
	clrl	%sp@-			| stkadj
	movel	%d0,%sp@-		| orig_d0
	movel	%d0,%sp@-		| d0
	moveml	%d1-%d5/%a0-%a2,%sp@-
	/* current in %a2 (curptr) and its frame, as system_call */
	movel	%sp,%d1
	andil	#-THREAD_SIZE,%d1
	moveal	%d1,%a2
	moveal	%a2@,%a2
	movel	%sp,%a2@(TASK_THREAD+THREAD_ESP0)

	movel	%sp,%sp@-
	jbsr	abi_m68k_enter
	addql	#4,%sp
	tstl	%d0
	jne	1f

	/* not ours: undo it all and go on to the kernel's own entry */
	moveml	%sp@+,%d1-%d5/%a0-%a2
	movel	%sp@+,%d0
	addql	#8,%sp			| orig_d0, stkadj
	jmp	@(abi_m68k_syscall)@(0)

	/* the native call in the pt_regs, if not skipped */
1:	movel	%sp@(PT_OFF_ORIG_D0),%d0
	cmpl	#NR_syscalls,%d0
	jcc	2f
	moveal	abi_m68k_table,%a0
	jbsr	%a0@(0,%d0:l:4)@(0)
	movel	%d0,%sp@(PT_OFF_D0)	| (the frame may have moved: sigreturn)
	jra	3f
2:	cmpl	#-1,%d0			| skipped: the result is set
	jeq	3f
	movel	#-ENOSYS,%sp@(PT_OFF_D0)
3:	movel	%sp,%sp@-
	jbsr	abi_m68k_leave
	addql	#4,%sp
	jmp	@(abi_m68k_ret)@(0)	| system_call's ret_from_syscall
END(abi_m68k_trap0)
