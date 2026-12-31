/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ABIEMU_CORE_H
#define _ABIEMU_CORE_H

#include <abiemu/abiemu.h>

#define ABI_PER_MIN	0x40
#define ABI_PER_MAX	0x4f

struct linux_binprm;

extern const struct abi_personality __rcu *abi_pers[ABI_PER_MAX + 1];

static inline bool abi_per_foreign(unsigned int per)
{
	return per >= ABI_PER_MIN && per <= ABI_PER_MAX;
}

const struct abi_personality *abi_task_bind(struct abi_task *t,
					    unsigned int per);
void abi_task_release(struct abi_task *t);

/* syscall.c */
void abi_sys_enter(void *data, struct pt_regs *regs, long id);
void abi_sys_exit(void *data, struct pt_regs *regs, long ret);
void abi_tp_fork(void *data, struct task_struct *parent,
		 struct task_struct *child);

/* signal.c */
long abi_sig_trap(struct abi_ctx *ctx);
unsigned long abi_tramp_of(const struct abi_personality *p,
			     struct pt_regs *regs);
void abi_trap_setup(const struct abi_personality *p);
int abi_tramp_map(unsigned long base);
int abi_tramp_init(void);
void abi_tramp_exit(void);

/* mips.c, sparc.c: getting foreign calls into the system call path */
#ifdef CONFIG_MIPS
int abi_mips_entry_init(void);
void abi_mips_entry_exit(void);
#define abi_arch_entry_init	abi_mips_entry_init
#define abi_arch_entry_exit	abi_mips_entry_exit
#elif defined(CONFIG_SPARC64)
int abi_sparc_init(void);
void abi_sparc_exit(void);
#define abi_arch_entry_init	abi_sparc_init
#define abi_arch_entry_exit	abi_sparc_exit
#elif defined(CONFIG_PPC64)
int abi_ppc_init(void);
void abi_ppc_exit(void);
void abi_ppc_watch_mm(void);
#define abi_arch_entry_init	abi_ppc_init
#define abi_arch_entry_exit	abi_ppc_exit
#elif defined(ABI_ARCH_M68K)
int abi_m68k_init(void);
void abi_m68k_exit(void);
void abi_m68k_hook(void);
/* called by m68k-entry.S */
asmlinkage int abi_m68k_enter(struct pt_regs *regs);
asmlinkage void abi_m68k_leave(struct pt_regs *regs);
#define abi_arch_entry_init	abi_m68k_init
#define abi_arch_entry_exit	abi_m68k_exit
#else
static inline int abi_arch_entry_init(void) { return 0; }
static inline void abi_arch_entry_exit(void) { }
#endif

/* exec.c */
void abi_tp_exec(void *data, struct task_struct *p, pid_t old_pid,
		 struct linux_binprm *bprm);
void abi_binfmt_init(void);
void abi_binfmt_exit(void);
/* the exec of the current task has succeeded (m68k: see m68k.c) */
void abi_exec_done(struct abi_task *t);

#endif
