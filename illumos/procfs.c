// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - an illumos /proc (filesystem "ilproc")
 *
 * illumos' /proc is binary: each process directory has structures
 * (psinfo_t, pstatus_t, prcred_t, prmap_t ...) that ps, pgrep, ptools
 * and libproc read.  abiemu-chroot mounts this at /proc in an illumos
 * root.  Per process:
 *
 *	psinfo status cred map rmap lpsinfo lstatus as auxv sigact priv
 *	cwd root (links)  path/ (a.out, cwd, root, N: links)  fd/ (N: links)
 *	fdinfo/ (N: prfdinfo_t)  object/ (a link per mapped file)
 *	lwp/<lwpid>/ lwpsinfo lwpstatus  (and lwp/agent/ while there is one)
 *
 * and self.  The layouts are the amd64 ones (checked against the
 * illumos headers by the static_asserts below).  LWP ids are the
 * module's: 1 for the main thread, the Linux thread id for the others.
 * ctl and lwp/N/lwpctl stop and trace (prctl.c).  The status files are
 * made again on each read from offset 0, as debuggers pread them.
 * Not here: usage, xmap, fd/N opening sockets and pipes
 * (they are links to the file's path, as path/N is).
 */
#include <linux/fs.h>
#include <linux/uio.h>
#include <linux/fs_context.h>
#include <linux/fs_struct.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/pid_namespace.h>
#include <linux/ptrace.h>
#include <linux/regset.h>
#include <linux/elf.h>
#ifdef CONFIG_X86_64
#include <asm/fpu/xcr.h>
#endif
#include <linux/sched/cputime.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>
#include <linux/pagewalk.h>
#include <linux/kprobes.h>
#include "illumos.h"

#define ILPROC_MAGIC	0x696c7072	/* "ilpr" */

typedef struct { s64 tv_sec, tv_nsec; } il_ts;

struct il_lwpsinfo {
	s32	pr_flag, pr_lwpid;
	u64	pr_addr, pr_wchan;
	s8	pr_stype, pr_state, pr_sname, pr_nice;
	s16	pr_syscall;
	s8	pr_oldpri, pr_cpu;
	s32	pr_pri;
	u16	pr_pctcpu, pr_pad;
	il_ts	pr_start, pr_time;
	char	pr_clname[8], pr_name[16];
	s32	pr_onpro, pr_bindpro, pr_bindpset, pr_lgrp;
	s32	pr_filler[4];
};

struct il_psinfo {
	s32	pr_flag, pr_nlwp, pr_pid, pr_ppid, pr_pgid, pr_sid;
	u32	pr_uid, pr_euid, pr_gid, pr_egid;
	u64	pr_addr, pr_size, pr_rssize, pr_pad1, pr_ttydev;
	u16	pr_pctcpu, pr_pctmem;
	il_ts	pr_start, pr_time, pr_ctime;
	char	pr_fname[16], pr_psargs[80];
	s32	pr_wstat, pr_argc;
	u64	pr_argv, pr_envp;
	s8	pr_dmodel, pr_pad2[3];
	s32	pr_taskid, pr_projid, pr_nzomb, pr_poolid, pr_zoneid;
	s32	pr_contract, pr_filler[1];
	struct il_lwpsinfo pr_lwp;
};

/*
 * The ISA's parts of lwpstatus_t: prgregset_t and prfpregset_t (amd64:
 * 28 registers and the 528-byte fpregset_t; sparcv9: 38 registers, the
 * 544-byte prfpregset_t), and of lwpstatus32_t (i386: 19 registers and
 * 380 bytes; sparc: 38 and 400).
 */
#ifdef ABI_ARCH_SPARC
#define IL_NGREG	38
#define IL_FPREGSZ	544
#define IL_NGREG32	38
#define IL_FPREGSZ32	400
#else
#define IL_NGREG	28
#define IL_FPREGSZ	528
#define IL_NGREG32	19
#define IL_FPREGSZ32	380
#endif

struct il_lwpstatus {
	s32	pr_flags, pr_lwpid;
	s16	pr_why, pr_what, pr_cursig, pr_pad1;
	u8	pr_info[256];		/* siginfo_t */
	u32	pr_lwppend[4], pr_lwphold[4];
	u8	pr_action[32];		/* struct sigaction */
	u64	ss_sp, ss_size;		/* stack_t pr_altstack */
	s32	ss_flags, ss_pad;
	u64	pr_oldcontext;
	s16	pr_syscall, pr_nsysarg;
	s32	pr_errno;
	s64	pr_sysarg[8], pr_rval1, pr_rval2;
	char	pr_clname[8];
	il_ts	pr_tstamp, pr_utime, pr_stime;
	s32	pr_filler[3];
	s32	pr_errpriv;
	u64	pr_ustack, pr_instr;
	u64	pr_reg[IL_NGREG];
	u8	pr_fpreg[IL_FPREGSZ] __aligned(16);
};

struct il_pstatus {
	s32	pr_flags, pr_nlwp, pr_pid, pr_ppid, pr_pgid, pr_sid;
	s32	pr_aslwpid, pr_agentid;
	u32	pr_sigpend[4];
	u64	pr_brkbase, pr_brksize, pr_stkbase, pr_stksize;
	il_ts	pr_utime, pr_stime, pr_cutime, pr_cstime;
	u32	pr_sigtrace[4], pr_flttrace[4], pr_sysentry[16], pr_sysexit[16];
	s8	pr_dmodel, pr_pad[3];
	s32	pr_taskid, pr_projid, pr_nzomb, pr_zoneid;
	s32	pr_filler[15];
	struct il_lwpstatus pr_lwp;
};

struct il_prmap {
	u64	pr_vaddr, pr_size;
	char	pr_mapname[64];
	s64	pr_offset;
	s32	pr_mflags, pr_pagesize, pr_shmid, pr_filler[1];
};

/* prxmap_t: prmap_t with the device, inode and page counts */
struct il_prxmap {
	u64	pr_vaddr, pr_size;
	char	pr_mapname[64];
	s64	pr_offset;
	s32	pr_mflags, pr_pagesize, pr_shmid;
	u64	pr_dev, pr_ino;
	u64	pr_rss, pr_anon, pr_locked, pr_pad, pr_hatpagesize;
	u64	pr_filler[7];
};
static_assert(sizeof(struct il_prxmap) == 216);

/*
 * prusage_t: pr_tstamp, _create, _term, _rtime, _utime, _stime, _ttime,
 * _tftime, _dftime, _kftime, _ltime, _slptime, _wtime, _stoptime, then
 * filltime[6]; the counters pr_minf, _majf, _nswap, _inblk, _oublk,
 * _msnd, _mrcv, _sigs, _vctx, _ictx, _sysc, _ioch, then filler[10]
 */
enum { U_TSTAMP, U_CREATE, U_TERM, U_RTIME, U_UTIME, U_STIME, U_NTIME = 20 };
enum { U_MINF, U_MAJF, U_INBLK = 3, U_OUBLK, U_VCTX = 8, U_ICTX, U_IOCH = 11,
       U_NCOUNT = 22 };
struct il_prusage {
	s32	pr_lwpid, pr_count;
	il_ts	t[U_NTIME];
	u64	c[U_NCOUNT];
};
static_assert(sizeof(struct il_prusage) == 504);

static_assert(sizeof(struct il_lwpsinfo) == 128);
static_assert(offsetof(struct il_lwpsinfo, pr_clname) == 72);
static_assert(sizeof(struct il_psinfo) == 416);
static_assert(offsetof(struct il_psinfo, pr_fname) == 136);
static_assert(offsetof(struct il_psinfo, pr_dmodel) == 256);
static_assert(offsetof(struct il_psinfo, pr_lwp) == 288);
#ifdef ABI_ARCH_SPARC
#define IL_SZ(sparc, x86)	(sparc)
#else
#define IL_SZ(sparc, x86)	(x86)
#endif
static_assert(sizeof(struct il_lwpstatus) == IL_SZ(1392, 1296));
static_assert(offsetof(struct il_lwpstatus, pr_lwppend) == 272);
static_assert(offsetof(struct il_lwpstatus, pr_oldcontext) == 360);
static_assert(offsetof(struct il_lwpstatus, pr_clname) == 456);
static_assert(offsetof(struct il_lwpstatus, pr_errpriv) == 524);
static_assert(offsetof(struct il_lwpstatus, pr_reg) == 544);
static_assert(offsetof(struct il_lwpstatus, pr_fpreg) == IL_SZ(848, 768));
static_assert(sizeof(struct il_pstatus) == IL_SZ(1776, 1680));
static_assert(offsetof(struct il_pstatus, pr_sigtrace) == 144);
static_assert(offsetof(struct il_pstatus, pr_dmodel) == 304);
static_assert(offsetof(struct il_pstatus, pr_lwp) == 384);
static_assert(sizeof(struct il_prmap) == 104);
static_assert(offsetof(struct il_prmap, pr_offset) == 80);

#define PR_STOPPED	0x01
#define PR_ISTOP	0x02
#define PR_ASLEEP	0x10
#define PR_JOBCONTROL	5
#define PR_MODEL_ILP32	1
#define PR_MODEL_LP64	2

/* a 32-bit (i386, sparc V8+) process */
static bool task_is32(struct task_struct *t)
{
#ifdef ABI_ARCH_SPARC
	return test_tsk_thread_flag(t, TIF_32BIT);
#else
	return test_tsk_thread_flag(t, TIF_ADDR32);
#endif
}
#define MA_EXEC		0x01
#define MA_WRITE	0x02
#define MA_READ		0x04
#define MA_SHARED	0x08
#define MA_BREAK	0x10
#define MA_STACK	0x20
#define MA_ANON		0x40

#ifdef ABI_ARCH_SPARC
/*
 * illumos' sparc register order (prgregset_t): %g0-%g7, %o0-%o7,
 * %l0-%l7, %i0-%i7, %ccr (%psr for a 32-bit process), pc, npc, %y,
 * %asi, %fprs.  The thread pointer is %g7.
 */
enum { IR_G1 = 1, IR_G7 = 7, IR_O0 = 8, IR_O1, IR_O6 = 14, IR_CCR = 32,
       IR_PC, IR_NPC, IR_Y, IR_ASI, IR_FPRS };
#define IR_TLS	IR_G7
#else
/* illumos' amd64 register order (prgregset_t, as in a ucontext) */
enum {
	IR_R15, IR_R14, IR_R13, IR_R12, IR_R11, IR_R10, IR_R9, IR_R8,
	IR_RDI, IR_RSI, IR_RBP, IR_RBX, IR_RDX, IR_RCX, IR_RAX, IR_TRAPNO,
	IR_ERR, IR_RIP, IR_CS, IR_RFL, IR_RSP, IR_SS, IR_FS, IR_GS, IR_ES,
	IR_DS, IR_FSBASE, IR_GSBASE,
};
#define IR_TLS	IR_FSBASE
#endif

/*
 * Nodes
 */

enum {
	N_ROOT, N_SELF, N_PID,
	/* files of a process */
	N_PSINFO, N_STATUS, N_CRED, N_MAP, N_RMAP, N_LPSINFO, N_LSTATUS,
	N_AS, N_CWD, N_ROOTLINK, N_PATHDIR, N_FDDIR, N_LWPDIR, N_CTL,
	N_AUXV, N_SIGACT, N_OBJDIR, N_PRIV, N_FDINFODIR, N_USAGE, N_XMAP,
	N_NPIDFILES,
	/* below path/, fd/, fdinfo/, lwp/, object/ */
	N_PATHENT = N_NPIDFILES, N_FDENT, N_FDINFOENT, N_LWP, N_LWPSINFO, N_LWPSTATUS,
	N_LWPCTL, N_OBJENT, N_XREGS, N_LWPUSAGE,
};

static const struct {
	const char	*name;
	umode_t		mode;
} pidfiles[N_NPIDFILES] = {
	[N_PSINFO]	= { "psinfo",	S_IFREG | 0444 },
	[N_STATUS]	= { "status",	S_IFREG | 0600 },
	[N_CRED]	= { "cred",	S_IFREG | 0600 },
	[N_MAP]		= { "map",	S_IFREG | 0600 },
	[N_RMAP]	= { "rmap",	S_IFREG | 0600 },
	[N_LPSINFO]	= { "lpsinfo",	S_IFREG | 0444 },
	[N_LSTATUS]	= { "lstatus",	S_IFREG | 0600 },
	[N_AS]		= { "as",	S_IFREG | 0600 },
	[N_CWD]		= { "cwd",	S_IFLNK | 0777 },
	[N_ROOTLINK]	= { "root",	S_IFLNK | 0777 },
	[N_PATHDIR]	= { "path",	S_IFDIR | 0555 },
	[N_FDDIR]	= { "fd",	S_IFDIR | 0500 },
	[N_LWPDIR]	= { "lwp",	S_IFDIR | 0555 },
	[N_CTL]		= { "ctl",	S_IFREG | 0200 },
	[N_AUXV]	= { "auxv",	S_IFREG | 0400 },
	[N_SIGACT]	= { "sigact",	S_IFREG | 0400 },
	[N_OBJDIR]	= { "object",	S_IFDIR | 0555 },
	[N_PRIV]	= { "priv",	S_IFREG | 0444 },
	[N_FDINFODIR]	= { "fdinfo",	S_IFDIR | 0500 },
	[N_USAGE]	= { "usage",	S_IFREG | 0444 },
	[N_XMAP]	= { "xmap",	S_IFREG | 0600 },
};

/* what an inode is about */
struct ilnode {
	int		kind;
	struct pid	*pid;	/* the process */
	struct pid	*tid;	/* N_LWP*: the thread */
	int		n;	/* N_PATHENT/N_FDENT/N_FDINFOENT: fd, or -1
				   a.out, -2 cwd, -3 root */
};

#define ILN(inode)	((struct ilnode *)(inode)->i_private)

static const struct file_operations ctl_fops;
static int obj_find(struct ilnode *n, const char *want, loff_t skip,
		    char *name, size_t len, struct path *pathp);
static const struct inode_operations root_iops, pid_iops, pathdir_iops,
				     fddir_iops, lwpdir_iops, lwp_iops, link_iops,
				     objdir_iops, file_iops, fdinfodir_iops;
static const struct file_operations root_fops, pid_fops, pathdir_fops,
				    fddir_fops, lwpdir_fops, lwp_fops, objdir_fops,
				    file_fops, as_fops, fdinfodir_fops;

static struct task_struct *node_task(struct ilnode *n)
{
	return n->pid ? get_pid_task(n->pid, PIDTYPE_TGID) : NULL;
}

/* the thread an lwp node is about, or the main thread */
static struct task_struct *node_thread(struct ilnode *n)
{
	if (n->tid)
		return get_pid_task(n->tid, PIDTYPE_PID);
	return node_task(n);
}

static struct inode *node_inode(struct super_block *sb, int kind,
				struct pid *pid, struct pid *tid, int nr)
{
	struct inode *inode = new_inode(sb);
	struct ilnode *n;
	struct task_struct *t;

	if (!inode)
		return NULL;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n) {
		iput(inode);
		return NULL;
	}
	n->kind = kind;
	n->pid = get_pid(pid);
	n->tid = get_pid(tid);
	n->n = nr;
	inode->i_private = n;
	inode->i_ino = get_next_ino();
	simple_inode_init_ts(inode);
	t = node_task(n);
	if (t) {
		const struct cred *c;

		rcu_read_lock();
		c = __task_cred(t);
		inode->i_uid = c->euid;
		inode->i_gid = c->egid;
		rcu_read_unlock();
		put_task_struct(t);
	}
	switch (kind) {
	case N_ROOT:
		inode->i_mode = S_IFDIR | 0555;
		inode->i_op = &root_iops;
		inode->i_fop = &root_fops;
		break;
	case N_PID:
		inode->i_mode = S_IFDIR | 0555;
		inode->i_op = &pid_iops;
		inode->i_fop = &pid_fops;
		break;
	case N_PATHDIR:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_op = &pathdir_iops;
		inode->i_fop = &pathdir_fops;
		break;
	case N_FDDIR:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_op = &fddir_iops;
		inode->i_fop = &fddir_fops;
		break;
	case N_FDINFODIR:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_op = &fdinfodir_iops;
		inode->i_fop = &fdinfodir_fops;
		break;
	case N_FDINFOENT:
		inode->i_mode = S_IFREG | 0400;
		inode->i_op = &file_iops;
		inode->i_fop = &file_fops;
		break;
	case N_LWPDIR:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_op = &lwpdir_iops;
		inode->i_fop = &lwpdir_fops;
		break;
	case N_OBJDIR:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_op = &objdir_iops;
		inode->i_fop = &objdir_fops;
		break;
	case N_LWP:
		inode->i_mode = S_IFDIR | 0555;
		inode->i_op = &lwp_iops;
		inode->i_fop = &lwp_fops;
		break;
	case N_SELF:
	case N_CWD:
	case N_ROOTLINK:
	case N_PATHENT:
	case N_FDENT:
	case N_OBJENT:
		inode->i_mode = S_IFLNK | 0777;
		inode->i_op = &link_iops;
		break;
	case N_LWPSINFO:
	case N_LWPUSAGE:
		inode->i_mode = S_IFREG | 0444;
		inode->i_op = &file_iops;
		inode->i_fop = &file_fops;
		break;
	case N_LWPSTATUS:
	case N_XREGS:
		inode->i_mode = S_IFREG | 0600;
		inode->i_op = &file_iops;
		inode->i_fop = &file_fops;
		break;
	case N_AS:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_fop = &as_fops;
		break;
	case N_CTL:
	case N_LWPCTL:
		inode->i_mode = S_IFREG | 0200;
		inode->i_fop = &ctl_fops;
		break;
	default:
		inode->i_mode = pidfiles[kind].mode;
		inode->i_op = &file_iops;
		inode->i_fop = &file_fops;
	}
	if (S_ISDIR(inode->i_mode))
		set_nlink(inode, 2);
	return inode;
}

static struct dentry *node_splice(struct inode *dir, struct dentry *d, int kind,
				  struct pid *pid, struct pid *tid, int nr)
{
	struct inode *inode = node_inode(dir->i_sb, kind, pid, tid, nr);

	if (!inode)
		return ERR_PTR(-ENOMEM);
	return d_splice_alias(inode, d);
}

/*
 * Generating the structures
 */

static void ts_ns(il_ts *ts, u64 ns)
{
	u32 rem;

	ts->tv_sec = div_u64_rem(ns, NSEC_PER_SEC, &rem);
	ts->tv_nsec = rem;
}

static u64 boot_to_real(u64 boot_ns)
{
	return ktime_get_real_ns() - ktime_get_boottime_ns() + boot_ns;
}

static int lwp_id(struct task_struct *t)
{
	return thread_group_leader(t) ? 1 : task_pid_vnr(t);
}

static char state_char(struct task_struct *t, int *num)
{
	switch (task_state_to_char(t)) {
	case 'R':
		if (READ_ONCE(t->on_cpu)) {
			*num = 6;	/* SONPROC */
			return 'O';
		}
		*num = 2;		/* SRUN */
		return 'R';
	case 'T':
	case 't':
		*num = 4;		/* SSTOP */
		return 'T';
	case 'Z':
	case 'X':
		*num = 3;		/* SZOMB */
		return 'Z';
	}
	*num = 1;			/* SSLEEP */
	return 'S';
}

static void fill_lwpsinfo(struct task_struct *t, struct il_lwpsinfo *l)
{
	u64 ut, st;
	int num;

	memset(l, 0, sizeof(*l));
	l->pr_lwpid = lwp_id(t);
	l->pr_sname = state_char(t, &num);
	l->pr_state = num;
	l->pr_nice = task_nice(t) + 20;
	l->pr_pri = 59 - task_nice(t);
	l->pr_oldpri = 0;
	ts_ns(&l->pr_start, boot_to_real(t->start_boottime));
	task_cputime_adjusted(t, &ut, &st);
	ts_ns(&l->pr_time, ut + st);
	strscpy(l->pr_clname, "TS", sizeof(l->pr_clname));
	l->pr_onpro = task_cpu(t);
	l->pr_bindpro = -1;
	l->pr_bindpset = -1;
}

/* the process' user and system time: its threads, live and dead */
static void proc_times(struct task_struct *t, u64 *ut, u64 *st)
{
	struct task_struct *th;
	u64 u, s;

	rcu_read_lock();
	*ut = t->signal->utime;
	*st = t->signal->stime;
	for_each_thread(t, th) {
		task_cputime_adjusted(th, &u, &s);
		*ut += u;
		*st += s;
	}
	rcu_read_unlock();
}

static void read_args(struct task_struct *t, struct mm_struct *mm,
		      struct il_psinfo *p)
{
	unsigned long a = mm->arg_start, e = mm->arg_end;
	int n = min_t(unsigned long, e - a, sizeof(p->pr_psargs) - 1), i;
	u64 argc = 0;

	if (n > 0 && access_process_vm(t, a, p->pr_psargs, n, FOLL_FORCE) == n) {
		for (i = 0; i < n; i++)
			if (!p->pr_psargs[i])
				p->pr_psargs[i] = ' ';
		while (n > 0 && p->pr_psargs[n - 1] == ' ')
			p->pr_psargs[--n] = 0;
	}
	/* the initial stack: argc, argv[], NULL, envp[] */
	if (task_is32(t)) {
		u32 c32;

		if (access_process_vm(t, mm->start_stack, &c32, 4, FOLL_FORCE) == 4 &&
		    c32 < 0x100000) {
			p->pr_argc = c32;
			p->pr_argv = mm->start_stack + 4;
			p->pr_envp = p->pr_argv + 4 * (c32 + 1);
		}
		return;
	}
	if (access_process_vm(t, mm->start_stack, &argc, 8, FOLL_FORCE) == 8 &&
	    argc < 0x100000) {
		p->pr_argc = argc;
		p->pr_argv = mm->start_stack + 8;
		p->pr_envp = p->pr_argv + 8 * (argc + 1);
	}
}

static void fill_psinfo(struct task_struct *t, struct il_psinfo *p)
{
	struct user_namespace *ns = current_user_ns();
	struct task_struct *lead = t->group_leader;
	struct mm_struct *mm;
	const struct cred *c;
	u64 ut, st;

	memset(p, 0, sizeof(*p));
	p->pr_nlwp = get_nr_threads(t);
	p->pr_pid = task_tgid_vnr(t);
	rcu_read_lock();
	p->pr_ppid = task_tgid_vnr(rcu_dereference(t->real_parent));
	c = __task_cred(t);
	p->pr_uid = from_kuid_munged(ns, c->uid);
	p->pr_euid = from_kuid_munged(ns, c->euid);
	p->pr_gid = from_kgid_munged(ns, c->gid);
	p->pr_egid = from_kgid_munged(ns, c->egid);
	rcu_read_unlock();
	p->pr_pgid = task_pgrp_vnr(t);
	p->pr_sid = task_session_vnr(t);
	p->pr_ttydev = (u64)-1;		/* PRNODEV */
	ts_ns(&p->pr_start, boot_to_real(lead->start_boottime));
	proc_times(t, &ut, &st);
	ts_ns(&p->pr_time, ut + st);
	ts_ns(&p->pr_ctime, t->signal->cutime + t->signal->cstime);
	get_task_comm(p->pr_fname, t);
	p->pr_dmodel = task_is32(t) ? PR_MODEL_ILP32 : PR_MODEL_LP64;
	mm = get_task_mm(t);
	if (mm) {
		unsigned long rss = get_mm_rss(mm);

		p->pr_size = mm->total_vm << (PAGE_SHIFT - 10);
		p->pr_rssize = rss << (PAGE_SHIFT - 10);
		p->pr_pctmem = min_t(u64, 0x8000,
				     (u64)rss * 0x8000 / max(totalram_pages(), 1UL));
		read_args(t, mm, p);
		mmput(mm);
	}
	/* kernel threads have no arguments: ps shows the name, as Linux's */
	if (!p->pr_psargs[0])
		strscpy(p->pr_psargs, p->pr_fname, sizeof(p->pr_psargs));
	if (t->exit_state == EXIT_ZOMBIE)
		p->pr_wstat = t->exit_code;
	fill_lwpsinfo(lead, &p->pr_lwp);
}

#ifdef ABI_ARCH_SPARC
/*
 * sparc: through Linux's regsets, which also read (and write) the
 * window registers %l0-%i7 where they are, on the user's stack or still
 * in the kernel: NT_PRSTATUS is %g0-%i7, %tstate, pc, npc, %y for a
 * 64-bit task, %g0-%i7, %psr, pc, npc, %y, %wim, %tbr in 32 bits for a
 * 32-bit one.
 */
static const struct user_regset *find_regset(struct task_struct *t,
					     unsigned int type)
{
	const struct user_regset_view *view = task_user_regset_view(t);
	unsigned int i;

	for (i = 0; i < view->n; i++)
		if (view->regsets[i].core_note_type == type)
			return &view->regsets[i];
	return NULL;
}

/*
 * In a system call the pc is on the relay (core/sparc.c), the npc after
 * the program's trap: illumos shows the pc after the trap, where the
 * call returns to.
 */
static unsigned long relay_pc(struct task_struct *t)
{
	return task_is32(t) ? ABI_TRAMP_ADDR32 + ABI_TRAMP_RELAY32 :
			      ABI_TRAMP_ADDR + ABI_TRAMP_RELAY;
}

static void regs_to_greg(struct task_struct *t, u64 *g)
{
	const struct user_regset *rs = find_regset(t, NT_PRSTATUS);
	int i;

	memset(g, 0, IL_NGREG * sizeof(*g));
	if (!rs)
		return;
	if (task_is32(t)) {
		u32 r[38] = { };

		regset_get(t, rs, sizeof(r), r);
		for (i = 0; i < 32; i++)
			g[i] = r[i];
		g[IR_CCR] = r[32];		/* %psr */
		g[IR_PC] = r[33];
		g[IR_NPC] = r[34];
		g[IR_Y] = r[35];
	} else {
		u64 r[36] = { };

		regset_get(t, rs, sizeof(r), r);
		for (i = 0; i < 32; i++)
			g[i] = r[i];
		g[IR_CCR] = (r[32] >> 32) & 0xff;
		g[IR_ASI] = (r[32] >> 24) & 0xff;
		g[IR_PC] = r[33];
		g[IR_NPC] = r[34];
		g[IR_Y] = r[35];
	}
	g[0] = 0;
	g[IR_FPRS] = task_thread_info(t)->fpsaved[0] & 7;
	if (g[IR_PC] == relay_pc(t)) {
		g[IR_PC] = g[IR_NPC];
		g[IR_NPC] += 4;
	}
}

/* PCAGENT: the registers that are in a pt_regs (the agent's windows
 * are on its stack) */
static void greg_to_ptregs(struct pt_regs *r, const u64 *g, bool entry)
{
	int i;

	for (i = 1; i < 16; i++)
		r->u_regs[i] = g[i];
	r->tpc = g[IR_PC];
	r->tnpc = g[IR_NPC];
	r->y = g[IR_Y];
	r->tstate = (r->tstate & ~(TSTATE_ICC | TSTATE_XCC)) |
		    ((g[IR_CCR] & 0xff) << 32);
}

/* PCSREG: all of them, %l0-%i7 through the regset (the condition codes
 * are the ones a program may change) */
static void greg_to_regs(struct task_struct *t, const u64 *g, bool entry)
{
	const struct user_regset *rs = find_regset(t, NT_PRSTATUS);
	struct pt_regs *pr = task_pt_regs(t);
	/* in a call: the return goes to tnpc, the relay stays the pc */
	bool call = pr->tpc == relay_pc(t);
	u64 pc = call ? relay_pc(t) : g[IR_PC];
	u64 npc = call ? g[IR_PC] : g[IR_NPC];
	int i;

	if (!rs || !rs->set)
		return;
	if (task_is32(t)) {
		u32 r[36];

		for (i = 0; i < 32; i++)
			r[i] = g[i];
		r[32] = g[IR_CCR];
		r[33] = pc;
		r[34] = npc;
		r[35] = g[IR_Y];
		rs->set(t, rs, 0, sizeof(r), r, NULL);
	} else {
		u64 r[36];

		for (i = 0; i < 32; i++)
			r[i] = g[i];
		r[32] = (g[IR_CCR] & 0xff) << 32;
		r[33] = pc;
		r[34] = npc;
		r[35] = g[IR_Y];
		rs->set(t, rs, 0, sizeof(r), r, NULL);
	}
}
#else
static void regs_to_greg(struct task_struct *t, u64 *g)
{
	struct pt_regs *r = task_pt_regs(t);

	g[IR_R15] = r->r15; g[IR_R14] = r->r14; g[IR_R13] = r->r13;
	g[IR_R12] = r->r12; g[IR_R11] = r->r11; g[IR_R10] = r->r10;
	g[IR_R9] = r->r9; g[IR_R8] = r->r8; g[IR_RDI] = r->di;
	g[IR_RSI] = r->si; g[IR_RBP] = r->bp; g[IR_RBX] = r->bx;
	g[IR_RDX] = r->dx; g[IR_RCX] = r->cx; g[IR_RAX] = r->ax;
	g[IR_RIP] = r->ip; g[IR_CS] = r->cs; g[IR_RFL] = r->flags;
	g[IR_RSP] = r->sp; g[IR_SS] = r->ss;
	g[IR_FSBASE] = t->thread.fsbase;
	g[IR_GSBASE] = t->thread.gsbase;
}

/* PCSREG: the general registers of a stopped LWP (not cs, ss, fs/gs) */
static void greg_to_ptregs(struct pt_regs *r, const u64 *g, bool entry)
{
	r->r15 = g[IR_R15]; r->r14 = g[IR_R14]; r->r13 = g[IR_R13];
	r->r12 = g[IR_R12]; r->r11 = g[IR_R11]; r->r10 = g[IR_R10];
	r->r9 = g[IR_R9]; r->r8 = g[IR_R8]; r->di = g[IR_RDI];
	r->si = g[IR_RSI]; r->bp = g[IR_RBP]; r->bx = g[IR_RBX];
	r->dx = g[IR_RDX]; r->cx = g[IR_RCX];
	if (entry)
		r->orig_ax = g[IR_RAX];		/* the call about to be made */
	else
		r->ax = g[IR_RAX];
	r->ip = g[IR_RIP];
	r->sp = g[IR_RSP];
	/* the flags a program may change: CF..OF, TF stays the kernel's */
	r->flags = (r->flags & ~0xcd5UL) | (g[IR_RFL] & 0xcd5UL);
}

static void greg_to_regs(struct task_struct *t, const u64 *g, bool entry)
{
	greg_to_ptregs(task_pt_regs(t), g, entry);
}
#endif

/* lock_task_sighand(), which modules cannot call */
struct sighand_struct *illumos_sighand_lock(struct task_struct *t,
					    unsigned long *flags)
{
	struct sighand_struct *sh;

	rcu_read_lock();
	for (;;) {
		sh = rcu_dereference(t->sighand);
		if (!sh)
			break;
		spin_lock_irqsave(&sh->siglock, *flags);
		if (likely(sh == rcu_access_pointer(t->sighand)))
			break;
		spin_unlock_irqrestore(&sh->siglock, *flags);
	}
	rcu_read_unlock();
	return sh;
}

#ifdef ABI_ARCH_SPARC
/*
 * The FP registers, as sparcv9's prfpregset_t (FXSAVE bytes): %f0-%f63
 * as 32 doubles, a filler, %fsr at 264 and pr_en at 274; no queue.
 * From Linux's NT_PRFPREG: 32 doubles, %fsr, %gsr, %fprs for a 64-bit
 * task, 32 singles, a pad and %fsr for a 32-bit one.  A 32-bit reader
 * gets prfpregset32_t (fx_to_fpregset32()).
 */
#define FXSAVE	IL_FPREGSZ

static void fpregs_get(struct task_struct *t, u8 *fx)
{
	const struct user_regset *rs = find_regset(t, NT_PRFPREG);

	memset(fx, 0, FXSAVE);
	if (!rs)
		return;
	if (task_is32(t)) {
		u32 r[35] = { };

		regset_get(t, rs, sizeof(r), r);
		memcpy(fx, r, 128);
		*(u64 *)(fx + 264) = r[33];
		fx[274] = (r[34] >> 8) & 1;
	} else {
		u64 r[35] = { };

		regset_get(t, rs, sizeof(r), r);
		memcpy(fx, r, 256);
		*(u64 *)(fx + 264) = r[32];
		fx[274] = !!(r[34] & 4);		/* FPRS_FEF */
	}
	fx[273] = 16;				/* pr_q_entrysize */
}

/* PCSFPREG: a prfpregset_t into a stopped @t (%gsr stays) */
static int fpregs_set(struct task_struct *t, const u8 *in)
{
	const struct user_regset *rs = find_regset(t, NT_PRFPREG);

	if (!rs || !rs->set)
		return -EINVAL;
	if (task_is32(t)) {
		u32 r[34];

		memcpy(r, in, 128);
		r[32] = 0;
		r[33] = *(const u64 *)(in + 264);
		return rs->set(t, rs, 0, sizeof(r), r, NULL);
	} else {
		u64 r[35];
		int err = regset_get(t, rs, sizeof(r), r);

		if (err < 0)
			return err;
		memcpy(r, in, 256);
		r[32] = *(const u64 *)(in + 264);
		r[34] |= 4;				/* FPRS_FEF */
		return rs->set(t, rs, 0, sizeof(r), r, NULL);
	}
}

/* no xregs (the V8+ upper halves) yet: an empty file, as with no XSAVE */
static ssize_t gen_xregs(struct task_struct *t, void **out)
{
	return 0;
}

static int xregs_set(struct task_struct *t, const u8 *in, u32 len)
{
	return -EINVAL;
}
#else
/*
 * The FPU and SSE registers.  illumos' amd64 fpregset_t starts with the
 * fxsave image, which is what Linux's 512-byte regset gives (NT_PRFPREG
 * for a 64-bit task, NT_PRXFPREG for a 32-bit one).
 */
#define FXSAVE	512

static const struct user_regset *fx_regset(struct task_struct *t)
{
	const struct user_regset_view *view = task_user_regset_view(t);
	unsigned int i;

	for (i = 0; i < view->n; i++)
		if ((view->regsets[i].core_note_type == NT_PRFPREG ||
		     view->regsets[i].core_note_type == NT_PRXFPREG) &&
		    view->regsets[i].n * view->regsets[i].size == FXSAVE)
			return &view->regsets[i];
	return NULL;
}

static void fpregs_get(struct task_struct *t, u8 *fx)
{
	const struct user_regset *rs = fx_regset(t);

	if (rs)
		regset_get(t, rs, FXSAVE, fx);
}

/* PCSFPREG: the fxsave image at @fx into a stopped @t */
static int fpregs_set(struct task_struct *t, const u8 *in)
{
	const struct user_regset *rs = fx_regset(t);
	u8 *fx;
	int err;

	if (!rs || !rs->set)
		return -EINVAL;
	fx = kmemdup(in, FXSAVE, GFP_KERNEL);
	if (!fx)
		return -ENOMEM;
	*(u32 *)(fx + 24) &= 0xffff;		/* mxcsr: no reserved bits */
	err = rs->set(t, rs, 0, FXSAVE, fx, NULL);
	kfree(fx);
	return err;
}

/*
 * xregs: illumos' prxregset_t, a header, an index of items and the items
 * (each at its alignment): XCR0, the fxsave area with the XSAVE header,
 * then the AVX upper halves, the AVX-512 opmask, ZMM_Hi256 and Hi16_ZMM
 * as XCR0 has them.  They are cut from Linux's NT_X86_XSTATE regset,
 * which is the standard (uncompacted) XSAVE layout; a component's
 * offset there is CPUID leaf 0xd's.  For a 32-bit reader the legacy
 * area has i386's eip, cs, dp and ds.  PCSXREG sets them: xregs_set().
 */
enum { PRX_XCR = 1, PRX_XSAVE, PRX_YMM, PRX_OPMASK, PRX_ZMM, PRX_HI_ZMM };

static ssize_t gen_xregs(struct task_struct *t, void **out)
{
	static const struct { u32 type, size, align, bit; } items[] = {
		{ PRX_XCR, 32, 8, 0 },		/* bit 0: always */
		{ PRX_XSAVE, 576, 16, 0 },
		{ PRX_YMM, 256, 32, 2 },
		{ PRX_OPMASK, 64, 8, 5 },
		{ PRX_ZMM, 512, 64, 6 },
		{ PRX_HI_ZMM, 1024, 64, 7 },
	};
	const struct user_regset_view *view = task_user_regset_view(t);
	const struct user_regset *rs = NULL;
	unsigned int i, n = 0, xsz, off, cur;
	u32 eax, ebx, ecx, edx, *hdr;
	u8 *xs, *o;
	/* the user state components the kernel enabled */
	u64 xcr0 = xgetbv(XCR_XFEATURE_ENABLED_MASK);

	for (i = 0; i < view->n; i++)
		if (view->regsets[i].core_note_type == NT_X86_XSTATE)
			rs = &view->regsets[i];
	if (!rs)
		return 0;			/* no XSAVE: empty, as illumos */
	xsz = rs->n * rs->size;
	xs = kvzalloc(xsz, GFP_KERNEL);
	if (!xs)
		return -ENOMEM;
	if (regset_get(t, rs, xsz, xs) < 0) {
		kvfree(xs);
		return -EIO;
	}
	for (i = 0; i < ARRAY_SIZE(items); i++)
		if (!items[i].bit || (xcr0 & BIT_ULL(items[i].bit)))
			n++;
	off = 32 + 16 * n;
	for (i = 0; i < ARRAY_SIZE(items); i++)
		if (!items[i].bit || (xcr0 & BIT_ULL(items[i].bit)))
			off = ALIGN(off, items[i].align) + items[i].size;
	o = kvzalloc(off, GFP_KERNEL);
	if (!o) {
		kvfree(xs);
		return -ENOMEM;
	}
	hdr = (u32 *)o;
	hdr[0] = 1;				/* PR_TYPE_XSAVE */
	hdr[1] = off;
	hdr[7] = n;
	cur = 32 + 16 * n;
	for (i = 0, n = 0; i < ARRAY_SIZE(items); i++) {
		u32 *info = hdr + 8 + 4 * n;
		u8 *d;

		if (items[i].bit && !(xcr0 & BIT_ULL(items[i].bit)))
			continue;
		cur = ALIGN(cur, items[i].align);
		info[0] = items[i].type;
		info[2] = items[i].size;
		info[3] = cur;
		d = o + cur;
		switch (items[i].type) {
		case PRX_XCR:
			*(u64 *)d = xcr0;	/* xfd: 0 */
			break;
		case PRX_XSAVE:
			memcpy(d, xs, min(576U, xsz));
			memset(d + 464, 0, 48);	/* not the software bytes */
			/* xstate_bv: only states with an item (no PKRU) */
			*(u64 *)(d + 512) &= 3 | (xcr0 & (BIT(2) | BIT(5) |
						      BIT(6) | BIT(7)));
			if (abi_user32(current_pt_regs())) {
				u32 dp = *(u32 *)(d + 16);

				*(u32 *)(d + 12) = __USER32_CS;
				*(u32 *)(d + 16) = dp;
				*(u32 *)(d + 20) = __USER_DS;
			}
			break;
		default:
			cpuid_count(0xd, items[i].bit, &eax, &ebx, &ecx, &edx);
			if (ebx && ebx + items[i].size <= xsz)
				memcpy(d, xs + ebx, items[i].size);
		}
		cur += items[i].size;
		n++;
	}
	kvfree(xs);
	*out = o;
	return off;
}

/*
 * PCSXREG: a prxregset_t of @len bytes into a stopped @t, checked as
 * illumos' fpu_proc_xregs_set() does: known items of the right size, in
 * the buffer and aligned; an XSAVE item; nothing in its xstate_bv
 * without its item.  The whole extended state is set: a component
 * whose xstate_bv bit is clear goes to its initial state (Linux's
 * NT_X86_XSTATE set does that from the header).  XCR is read-only.
 * States illumos has no item for (PKRU) keep their current value.
 */
static const struct { u32 type, size, align, bit; u64 bits; } xitems[] = {
	{ PRX_XCR, 32, 8, 0, 0 },
	{ PRX_XSAVE, 576, 16, 0, 3 },		/* x87, SSE */
	{ PRX_YMM, 256, 32, 2, BIT(2) },
	{ PRX_OPMASK, 64, 8, 5, BIT(5) },
	{ PRX_ZMM, 512, 64, 6, BIT(6) },
	{ PRX_HI_ZMM, 1024, 64, 7, BIT(7) },
};

static int xregs_set(struct task_struct *t, const u8 *in, u32 len)
{
	const struct user_regset_view *view = task_user_regset_view(t);
	const struct user_regset *rs = NULL;
	const u32 *hdr = (const u32 *)in;
	u64 xcr0 = xgetbv(XCR_XFEATURE_ENABLED_MASK), found = 0, bv, keep;
	const u8 *xsave = NULL;
	u32 eax, ebx, ecx, edx, i, j, xsz;
	u8 *xs;
	int err;

	for (i = 0; i < view->n; i++)
		if (view->regsets[i].core_note_type == NT_X86_XSTATE)
			rs = &view->regsets[i];
	if (!rs || !rs->set)
		return -EINVAL;
	if (len < 32 || hdr[0] != 1 || hdr[1] != len || !hdr[7] ||
	    hdr[7] > 64 || 32 + 16 * hdr[7] > len)
		return -EINVAL;
	for (i = 0; i < hdr[7]; i++) {
		const u32 *info = hdr + 8 + 4 * i;

		for (j = 0; j < ARRAY_SIZE(xitems); j++)
			if (info[0] == xitems[j].type)
				break;
		if (j == ARRAY_SIZE(xitems) || info[2] != xitems[j].size ||
		    info[3] % xitems[j].align || info[3] < 32 + 16 * hdr[7] ||
		    info[3] > len || len - info[3] < info[2])
			return -EINVAL;
		if (xitems[j].bit && !(xcr0 & BIT_ULL(xitems[j].bit)))
			return -EINVAL;		/* a state the CPU lacks */
		if (info[0] == PRX_XSAVE)
			xsave = in + info[3];
		found |= xitems[j].bits;
	}
	if (!xsave)
		return -EINVAL;
	bv = *(const u64 *)(xsave + 512);
	if (bv & ~found)
		return -EINVAL;
	xsz = rs->n * rs->size;
	if (xsz < 576)
		return -EINVAL;
	xs = kvzalloc(xsz, GFP_KERNEL);
	if (!xs)
		return -ENOMEM;
	if (regset_get(t, rs, xsz, xs) < 0) {
		kvfree(xs);
		return -EIO;
	}
	keep = *(u64 *)(xs + 512) & ~(u64)(3 | BIT(2) | BIT(5) | BIT(6) |
					   BIT(7));
	memcpy(xs, xsave, 464);		/* the legacy area */
	*(u32 *)(xs + 24) &= 0xffff;	/* mxcsr: no reserved bits */
	memset(xs + 512, 0, 64);	/* the XSAVE header */
	*(u64 *)(xs + 512) = bv | keep;
	for (i = 0; i < hdr[7]; i++) {
		const u32 *info = hdr + 8 + 4 * i;

		for (j = 0; j < ARRAY_SIZE(xitems); j++)
			if (info[0] == xitems[j].type)
				break;
		if (!xitems[j].bit)
			continue;		/* XCR, XSAVE: done */
		cpuid_count(0xd, xitems[j].bit, &eax, &ebx, &ecx, &edx);
		if (ebx && ebx + info[2] <= xsz)
			memcpy(xs + ebx, in + info[3], info[2]);
	}
	err = rs->set(t, rs, 0, xsz, xs, NULL);
	kvfree(xs);
	return err;
}
#endif /* !ABI_ARCH_SPARC: the x86 FPU and XSAVE state */

static void fill_lwpstatus(struct task_struct *t, struct il_lwpstatus *l)
{
	struct sighand_struct *sh;
	struct ilctl *c;
	unsigned long flags;
	u64 ut, st;
	int num, sysnr = 0;

	memset(l, 0, sizeof(*l));
	l->pr_lwpid = lwp_id(t);
	l->pr_errpriv = -1;		/* PRIV_NONE: no privilege was missing */
	state_char(t, &num);
	if (num == 4) {
		l->pr_flags = PR_STOPPED | PR_ISTOP;
		l->pr_why = PR_JOBCONTROL;
		l->pr_what = illumos_sig_from_linux(SIGSTOP);
	} else if (num == 1) {
		l->pr_flags = PR_ASLEEP;
	}
	sh = illumos_sighand_lock(t, &flags);
	if (sh) {
		illumos_sigset_from_linux(t->pending.signal.sig[0], l->pr_lwppend);
		illumos_sigset_from_linux(t->blocked.sig[0], l->pr_lwphold);
		spin_unlock_irqrestore(&sh->siglock, flags);
	}
	c = ilctl_find(t);
	if (c) {
		int f = 0, why = 0, what = 0;

		kernel_siginfo_t ki;

		ilctl_lwp_state(c, t, &f, &why, &what, &sysnr);
		if (f) {
			l->pr_flags = f;
			l->pr_why = why;
			l->pr_what = what;
		}
		if (READ_ONCE(c->ag_tid) == task_pid_nr(t))
			l->pr_flags |= IL_PR_AGENT;
		l->pr_cursig = ilctl_lwp_sig(c, t, &ki);
		if (l->pr_cursig) {
			illumos_siginfo_fill(&ki, illumos_sig_to_linux(l->pr_cursig),
					     l->pr_info);
		} else {
			int trapno = 0, fsig;
			u64 pc = 0;

			fsig = ilctl_lwp_fault_info(c, t, &ki, &trapno, &pc);
			if (fsig)
				illumos_siginfo_fill_fault(&ki, fsig, l->pr_info,
							   trapno, pc);
		}
		ilctl_put(c);
	}
	l->ss_sp = t->sas_ss_sp;
	l->ss_size = t->sas_ss_size;
	l->ss_flags = t->sas_ss_sp ? 0 : 2;	/* SS_DISABLE */
	strscpy(l->pr_clname, "TS", sizeof(l->pr_clname));
	ts_ns(&l->pr_tstamp, ktime_get_real_ns());
	task_cputime_adjusted(t, &ut, &st);
	ts_ns(&l->pr_utime, ut);
	ts_ns(&l->pr_stime, st);
	/* an exiting thread's kernel stack, with its registers, may be gone
	 * (and the registers mean nothing then) */
	if (t->flags & PF_EXITING)
		return;
	regs_to_greg(t, l->pr_reg);
	fpregs_get(t, l->pr_fpreg);
	if (l->pr_why == IL_PR_SYSENTRY || l->pr_why == IL_PR_SYSEXIT ||
	    sysnr) {
		struct pt_regs *r = task_pt_regs(t);

		/* stopped in a call, at its entry or exit */
		l->pr_syscall = sysnr ?: l->pr_what;
		l->pr_nsysarg = 6;
		struct ilctl *sc = ilctl_find(t);
		u64 sa[6];
		int i;

		/* as saved at the entry, else where the call has them */
		if (sc && ilctl_lwp_args(sc, t, l->pr_syscall, sa)) {
			for (i = 0; i < 6; i++)
				l->pr_sysarg[i] = sa[i];
#ifdef ABI_ARCH_SPARC
		} else {			/* %o0-%o5 */
			for (i = 0; i < 6; i++)
				l->pr_sysarg[i] = task_is32(t) ?
					(u32)r->u_regs[UREG_I0 + i] :
					r->u_regs[UREG_I0 + i];
		}
		ilctl_put(sc);
		if (l->pr_why != IL_PR_SYSENTRY) {
			bool carry = r->tstate & TSTATE_ICARRY;

			l->pr_rval1 = r->u_regs[UREG_I0];
			l->pr_rval2 = r->u_regs[UREG_I1];
			l->pr_errno = carry ? r->u_regs[UREG_I0] : 0;
		}
#else
		} else if (task_is32(t)) {	/* on the stack */
			u32 a[6] = { 0 };

			access_process_vm(t, r->sp + 4, a, sizeof(a),
					  FOLL_FORCE);
			for (i = 0; i < 6; i++)
				l->pr_sysarg[i] = a[i];
		} else {
			l->pr_sysarg[0] = r->di; l->pr_sysarg[1] = r->si;
			l->pr_sysarg[2] = r->dx; l->pr_sysarg[3] = r->r10;
			l->pr_sysarg[4] = r->r8; l->pr_sysarg[5] = r->r9;
		}
		ilctl_put(sc);
		if (l->pr_why == IL_PR_SYSENTRY) {
			l->pr_reg[IR_RAX] = r->orig_ax;
		} else {
			l->pr_rval1 = r->ax;
			l->pr_rval2 = r->dx;
			l->pr_errno = (r->flags & X86_EFLAGS_CF) ? r->ax : 0;
		}
#endif
	}
}

static void fill_pstatus(struct task_struct *t, struct il_pstatus *p)
{
	struct task_struct *lwp;
	struct sighand_struct *sh;
	struct ilctl *c;
	struct mm_struct *mm;
	unsigned long flags;
	u64 ut, st;

	memset(p, 0, sizeof(*p));
	p->pr_nlwp = get_nr_threads(t);
	p->pr_pid = task_tgid_vnr(t);
	rcu_read_lock();
	p->pr_ppid = task_tgid_vnr(rcu_dereference(t->real_parent));
	rcu_read_unlock();
	p->pr_pgid = task_pgrp_vnr(t);
	p->pr_sid = task_session_vnr(t);
	sh = illumos_sighand_lock(t, &flags);
	if (sh) {
		illumos_sigset_from_linux(t->signal->shared_pending.signal.sig[0],
					  p->pr_sigpend);
		spin_unlock_irqrestore(&sh->siglock, flags);
	}
	mm = get_task_mm(t);
	if (mm) {
		struct vm_area_struct *vma;

		p->pr_brkbase = mm->start_brk;
		p->pr_brksize = mm->brk - mm->start_brk;
		mmap_read_lock(mm);
		vma = find_vma(mm, mm->start_stack);
		if (vma && vma->vm_start <= mm->start_stack) {
			p->pr_stkbase = vma->vm_start;
			p->pr_stksize = vma->vm_end - vma->vm_start;
		}
		mmap_read_unlock(mm);
		mmput(mm);
	}
	proc_times(t, &ut, &st);
	ts_ns(&p->pr_utime, ut);
	ts_ns(&p->pr_stime, st);
	ts_ns(&p->pr_cutime, t->signal->cutime);
	ts_ns(&p->pr_cstime, t->signal->cstime);
	p->pr_dmodel = task_is32(t) ? PR_MODEL_ILP32 : PR_MODEL_LP64;
	c = ilctl_find(t);
	lwp = c ? ilctl_stopped_lwp(c) : NULL;	/* the representative LWP */
	fill_lwpstatus(lwp ? lwp : t->group_leader, &p->pr_lwp);
	if (lwp)
		put_task_struct(lwp);
	p->pr_flags = p->pr_lwp.pr_flags;
	if (c) {
		struct task_struct *ag = ilctl_agent(c);

		if (ag) {
			p->pr_agentid = lwp_id(ag);
			put_task_struct(ag);
		}
		p->pr_flags |= c->flags;
		memcpy(p->pr_sigtrace, c->sigtrace, sizeof(p->pr_sigtrace));
		memcpy(p->pr_flttrace, c->flttrace, sizeof(p->pr_flttrace));
		memcpy(p->pr_sysentry, c->sysentry, sizeof(p->pr_sysentry));
		memcpy(p->pr_sysexit, c->sysexit, sizeof(p->pr_sysexit));
		ilctl_put(c);
	}
}

static ssize_t gen_cred(struct task_struct *t, void **out)
{
	struct user_namespace *ns = current_user_ns();
	const struct cred *c = get_task_cred(t);
	struct group_info *gi = c->group_info;
	unsigned int ng = gi->ngroups, i;
	size_t len = 4 * (7 + max(ng, 1U));
	u32 *b = kzalloc(len, GFP_KERNEL);

	if (!b) {
		put_cred(c);
		return -ENOMEM;
	}
	b[0] = from_kuid_munged(ns, c->euid);
	b[1] = from_kuid_munged(ns, c->uid);
	b[2] = from_kuid_munged(ns, c->suid);
	b[3] = from_kgid_munged(ns, c->egid);
	b[4] = from_kgid_munged(ns, c->gid);
	b[5] = from_kgid_munged(ns, c->sgid);
	b[6] = ng;
	for (i = 0; i < ng; i++)
		b[7 + i] = from_kgid_munged(ns, gi->gid[i]);
	put_cred(c);
	*out = b;
	return ng ? len : 4 * 7;
}

/* a mapped file's name in object/ and in prmap_t.pr_mapname */
static void obj_name(struct file *f, struct file *exe, char *buf, size_t n)
{
	struct inode *ino = file_inode(f);

	if (exe && ino == file_inode(exe))
		strscpy(buf, "a.out", n);
	else	/* as illumos names them: <fstype>.<dev>.<inode> */
		snprintf(buf, n, "%s.%llx.%lu", ino->i_sb->s_type->name,
			 (u64)ino->i_sb->s_dev, ino->i_ino);
}

static ssize_t gen_map(struct task_struct *t, void **out)
{
	struct mm_struct *mm = get_task_mm(t);
	struct vm_area_struct *vma;
	struct il_prmap *m;
	struct file *exe;
	size_t n = 0, i = 0;

	*out = NULL;
	if (!mm)
		return 0;
	rcu_read_lock();
	exe = get_file_rcu(&mm->exe_file);
	rcu_read_unlock();
	mmap_read_lock(mm);
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma)
			n++;
	}
	m = kvcalloc(max_t(size_t, n, 1), sizeof(*m), GFP_KERNEL);
	if (m) {
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
			struct il_prmap *p;

			if (i == n)
				break;
			p = &m[i++];
			p->pr_vaddr = vma->vm_start;
			p->pr_size = vma->vm_end - vma->vm_start;
			p->pr_offset = (s64)vma->vm_pgoff << PAGE_SHIFT;
			p->pr_pagesize = PAGE_SIZE;
			p->pr_shmid = -1;
			if (vma->vm_flags & VM_READ)
				p->pr_mflags |= MA_READ;
			if (vma->vm_flags & VM_WRITE)
				p->pr_mflags |= MA_WRITE;
			if (vma->vm_flags & VM_EXEC)
				p->pr_mflags |= MA_EXEC;
			if (vma->vm_flags & VM_SHARED)
				p->pr_mflags |= MA_SHARED;
			if (!vma->vm_file) {
				p->pr_mflags |= MA_ANON;
				p->pr_offset = 0;
			} else {
				obj_name(vma->vm_file, exe, p->pr_mapname,
					 sizeof(p->pr_mapname));
			}
			if (vma->vm_start <= mm->start_brk &&
			    vma->vm_end >= mm->brk && !vma->vm_file &&
			    mm->brk > mm->start_brk)
				p->pr_mflags |= MA_BREAK;
			if (vma->vm_start <= mm->start_stack &&
			    vma->vm_end > mm->start_stack)
				p->pr_mflags |= MA_STACK;
		}
	}
	mmap_read_unlock(mm);
	if (exe)
		fput(exe);
	mmput(mm);
	if (!m)
		return -ENOMEM;
	*out = m;
	return i * sizeof(*m);
}

/*
 * usage, lwp/N/lwpusage: CPU times, faults, context switches and
 * characters moved.  For the process, the live threads' counts and those
 * the exited ones left in signal_struct.  The time stamps are of
 * gethrtime()'s clock (CLOCK_MONOTONIC).  Linux keeps no time of death:
 * a zombie's pr_term is the time it is read, which is what ptime wants
 * (it reads the usage of its child once waitid(WNOWAIT) has seen it go).
 */
static void usage_add(struct il_prusage *u, struct task_struct *t)
{
	u64 ut, st;

	task_cputime_adjusted(t, &ut, &st);
	u->c[U_MINF] += t->min_flt;
	u->c[U_MAJF] += t->maj_flt;
	u->c[U_VCTX] += t->nvcsw;
	u->c[U_ICTX] += t->nivcsw;
#ifdef CONFIG_TASK_XACCT
	u->c[U_IOCH] += t->ioac.rchar + t->ioac.wchar;
#endif
#ifdef CONFIG_TASK_IO_ACCOUNTING
	u->c[U_INBLK] += t->ioac.read_bytes >> 9;
	u->c[U_OUBLK] += t->ioac.write_bytes >> 9;
#endif
	u->t[U_UTIME].tv_sec += ut;	/* (in ns until fill_usage ends) */
	u->t[U_STIME].tv_sec += st;
}

static void fill_usage(struct task_struct *t, struct il_prusage *u, bool lwp)
{
	struct task_struct *th;
	u64 now = ktime_get_ns(), start;

	memset(u, 0, sizeof(*u));
	if (lwp) {
		u->pr_lwpid = lwp_id(t);
		u->pr_count = 1;
		start = t->start_time;
		usage_add(u, t);
	} else {
		struct signal_struct *sig = t->signal;

		u->pr_count = get_nr_threads(t);
		start = t->group_leader->start_time;
		rcu_read_lock();
		for_each_thread(t, th)
			usage_add(u, th);
		rcu_read_unlock();
		u->c[U_MINF] += sig->min_flt;
		u->c[U_MAJF] += sig->maj_flt;
		u->c[U_VCTX] += sig->nvcsw;
		u->c[U_ICTX] += sig->nivcsw;
		u->t[U_UTIME].tv_sec += sig->utime;
		u->t[U_STIME].tv_sec += sig->stime;
	}
	ts_ns(&u->t[U_UTIME], u->t[U_UTIME].tv_sec);
	ts_ns(&u->t[U_STIME], u->t[U_STIME].tv_sec);
	ts_ns(&u->t[U_TSTAMP], now);
	ts_ns(&u->t[U_CREATE], start);
	if (READ_ONCE(t->exit_state))
		ts_ns(&u->t[U_TERM], now);
	ts_ns(&u->t[U_RTIME], now > start ? now - start : 0);
}

/*
 * xmap: the map with each mapping's device, inode and resident and
 * anonymous pages.  The pages are counted with the kernel's page walker,
 * found through kallsyms; without it they read as 0.
 */
static int (*il_walk_page_vma)(struct vm_area_struct *,
			       const struct mm_walk_ops *, void *);

struct xmap_count {
	unsigned long	rss;
};

static int xmap_pmd(pmd_t *pmd, unsigned long addr, unsigned long next,
		    struct mm_walk *walk)
{
	struct xmap_count *c = walk->private;
	pmd_t v = pmdp_get(pmd);

	if (pmd_present(v) && pmd_leaf(v)) {	/* a huge page: not split */
		c->rss += (next - addr) >> PAGE_SHIFT;
		walk->action = ACTION_CONTINUE;
	}
	return 0;
}

static int xmap_pte(pte_t *pte, unsigned long addr, unsigned long next,
		    struct mm_walk *walk)
{
	struct xmap_count *c = walk->private;

	if (pte_present(ptep_get(pte)))
		c->rss++;
	return 0;
}

static const struct mm_walk_ops xmap_ops = {
	.pmd_entry	= xmap_pmd,
	.pte_entry	= xmap_pte,
	.walk_lock	= PGWALK_RDLOCK,
};

static void illumos_procfs_ksyms(void)
{
	struct kprobe kp = { .symbol_name = "walk_page_vma" };

	if (register_kprobe(&kp)) {
		pr_info("abi_illumos: walk_page_vma not found (needs kprobes): xmap shows no resident pages\n");
		return;
	}
	il_walk_page_vma = abi_kprobe_callable(kp.addr);
	unregister_kprobe(&kp);
}

static ssize_t gen_xmap(struct task_struct *t, void **out)
{
	struct il_prmap *m;
	struct il_prxmap *x;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	ssize_t len = gen_map(t, (void **)&m);
	size_t n, i;

	*out = NULL;
	if (len <= 0)
		return len;
	n = len / sizeof(*m);
	x = kvcalloc(n, sizeof(*x), GFP_KERNEL);
	if (!x) {
		kvfree(m);
		return -ENOMEM;
	}
	for (i = 0; i < n; i++) {
		memcpy(&x[i], &m[i], offsetof(struct il_prmap, pr_filler));
		x[i].pr_hatpagesize = PAGE_SIZE;
	}
	kvfree(m);
	mm = get_task_mm(t);
	if (mm) {
		mmap_read_lock(mm);
		for (i = 0; i < n; i++) {
			struct xmap_count c = { 0 };

			vma = find_vma(mm, x[i].pr_vaddr);
			if (!vma || vma->vm_start != x[i].pr_vaddr)
				continue;
			if (vma->vm_file) {
				struct inode *ino = file_inode(vma->vm_file);

				x[i].pr_dev = ((u64)MAJOR(ino->i_sb->s_dev) << 32) |
					      MINOR(ino->i_sb->s_dev);
				x[i].pr_ino = ino->i_ino;
			} else {
				x[i].pr_dev = (u64)-1;	/* PRNODEV */
			}
			if (il_walk_page_vma &&
			    !(vma->vm_flags & (VM_PFNMAP | VM_IO)))
				il_walk_page_vma(vma, &xmap_ops, &c);
			x[i].pr_rss = c.rss;
			if (!vma->vm_file)
				x[i].pr_anon = c.rss;
			if (vma->vm_flags & VM_LOCKED)
				x[i].pr_locked = c.rss;
		}
		mmap_read_unlock(mm);
		mmput(mm);
	}
	*out = x;
	return n * sizeof(*x);
}

/* auxv: Linux' saved vector, with the types illumos programs were given */
static ssize_t gen_auxv(struct task_struct *t, void **out)
{
	struct mm_struct *mm = get_task_mm(t);
	unsigned long zero = 0, *a;
	struct abi_auxv *v;
	size_t i, n;

	*out = NULL;
	if (!mm)
		return 0;
	n = ARRAY_SIZE(mm->saved_auxv) / 2;
	v = kcalloc(n, sizeof(*v), GFP_KERNEL);
	if (!v) {
		mmput(mm);
		return -ENOMEM;
	}
	a = mm->saved_auxv;
	for (i = 0; i < n; i++) {
		if (task_is32(t)) {
			u32 *a32 = (u32 *)a;

			v[i].type = a32[2 * i];
			v[i].val = a32[2 * i + 1];
		} else {
			v[i].type = a[2 * i];
			v[i].val = a[2 * i + 1];
		}
		if (v[i].type == AT_NULL)
			break;
		illumos_auxv(&v[i], 0, &zero);
#ifdef ABI_ARCH_SPARC
		/* as at exec: the V8+ flags, the type in the upper half */
		illumos_sparc_auxv_fix(&v[i], task_is32(t));
		if (!task_is32(t))
			v[i].type <<= 32;
#endif
	}
	mmput(mm);
	*out = v;
	return min(i + 1, n) * sizeof(*v);
}

/* lpsinfo, lstatus: a prheader_t, then one entry per lwp */
static ssize_t gen_list(struct task_struct *t, bool status, void **out)
{
	size_t esz = status ? sizeof(struct il_lwpstatus)
			    : sizeof(struct il_lwpsinfo);
	struct task_struct **ts, *th;
	unsigned int n = 0, i, max;
	u64 *b;

	max = get_nr_threads(t) + 8;
	ts = kcalloc(max, sizeof(*ts), GFP_KERNEL);
	if (!ts)
		return -ENOMEM;
	rcu_read_lock();
	for_each_thread(t, th) {
		if (n == max)
			break;
		ts[n++] = get_task_struct(th);
	}
	rcu_read_unlock();
	b = kvzalloc(16 + n * esz, GFP_KERNEL);
	if (b) {
		b[0] = n;
		b[1] = esz;
	}
	for (i = 0; i < n; i++) {
		if (b && status)
			fill_lwpstatus(ts[i], (void *)((u8 *)(b + 2) + i * esz));
		else if (b)
			fill_lwpsinfo(ts[i], (void *)((u8 *)(b + 2) + i * esz));
		put_task_struct(ts[i]);
	}
	kfree(ts);
	if (!b)
		return -ENOMEM;
	*out = b;
	return 16 + n * esz;
}

/*
 * Regular files: generated at open
 */

struct genbuf {
	size_t	len;
	void	*data;
	struct mutex	lock;		/* the buffer is made again on reads */
};

/* the contents of file @n, made now */
/*
 * fdinfo/N: prfdinfo_t, then pr_misc items (a path, or a socket's: see
 * il_sock_fdinfo()), then an empty one
 */
struct il_prfdinfo {
	s32	pr_fd;
	u32	pr_mode;
	u64	pr_ino;
	s64	pr_size, pr_offset;
	u32	pr_uid, pr_gid;
	u32	pr_major, pr_minor, pr_rmajor, pr_rminor;
	s32	pr_fileflags, pr_fdflags;
	s16	pr_locktype, pr_pad;
	s32	pr_lockpid, pr_locksysid, pr_peerpid;
	s32	pr_filler[25];
	char	pr_peername[16];
} __packed __aligned(4);
static_assert(offsetof(struct il_prfdinfo, pr_lockpid) == 68);
static_assert(sizeof(struct il_prfdinfo) == 196);	/* pr_misc */

#define IL_PR_PATHNAME	0
#define IL_NODEV	0xffffffffU
#define IL_F_UNLCK	3

static ssize_t gen_fdinfo(struct task_struct *t, int fd, void **out)
{
	unsigned int want = fd;
	struct il_prfdinfo *p;
	struct file *f;
	struct inode *ino;
	char *buf, *path = NULL;
	size_t plen = 0, len, slen = 0;
	u32 *misc;
	bool cloexec = false;

	f = fget_task_next(t, &want);
	if (!f)
		return -ENOENT;
	if (want != fd) {
		fput(f);
		return -ENOENT;
	}
	ino = file_inode(f);
	buf = (char *)__get_free_page(GFP_KERNEL);
	/* a name only where there is one (not pipes and sockets) */
	if (buf && !(ino->i_sb->s_flags & SB_NOUSER)) {
		path = d_path(&f->f_path, buf, PAGE_SIZE);
		if (IS_ERR(path))
			path = NULL;
		else
			plen = strlen(path) + 1;
	}
	/* a socket's items go in the page after the path */
	if (buf && !path)
		slen = il_sock_fdinfo(f, buf, PAGE_SIZE);
	len = sizeof(*p) + (path ? ALIGN(8 + plen, 4) : 0) + slen + 8;
	p = kzalloc(len, GFP_KERNEL);
	if (!p) {
		free_page((unsigned long)buf);
		fput(f);
		return -ENOMEM;
	}
	p->pr_fd = fd;
	p->pr_mode = ino->i_mode;
	if (illumos_is_door_dev(ino->i_sb->s_dev))
		p->pr_mode = (p->pr_mode & ~S_IFMT) | 0xd000;	/* S_IFDOOR */
	else if (illumos_file_is_port(f))
		p->pr_mode = (p->pr_mode & ~S_IFMT) | 0xe000;	/* S_IFPORT */
	p->pr_ino = ino->i_ino;
	p->pr_size = i_size_read(ino);
	p->pr_offset = (f->f_mode & FMODE_LSEEK) ? f->f_pos : -1;
	p->pr_uid = from_kuid_munged(current_user_ns(), ino->i_uid);
	p->pr_gid = from_kgid_munged(current_user_ns(), ino->i_gid);
	p->pr_major = MAJOR(ino->i_sb->s_dev);
	p->pr_minor = MINOR(ino->i_sb->s_dev);
	if (S_ISCHR(ino->i_mode) || S_ISBLK(ino->i_mode)) {
		p->pr_rmajor = imajor(ino);
		p->pr_rminor = iminor(ino);
	} else {
		p->pr_rmajor = p->pr_rminor = IL_NODEV;
	}
	p->pr_fileflags = il_oflags_from_linux(f->f_flags & ~O_ACCMODE) |
			  ((f->f_mode & FMODE_WRITE) ?
			   ((f->f_mode & FMODE_READ) ? 2 : 1) : 0);
	task_lock(t);
	if (t->files) {
		rcu_read_lock();
		cloexec = close_on_exec(fd, t->files);
		rcu_read_unlock();
	}
	task_unlock(t);
	p->pr_fdflags = cloexec ? 1 : 0;	/* FD_CLOEXEC */
	p->pr_locktype = IL_F_UNLCK;
	p->pr_lockpid = -1;
	p->pr_peerpid = -1;
	misc = (u32 *)(p + 1);
	if (path) {
		misc[0] = ALIGN(8 + plen, 4);
		misc[1] = IL_PR_PATHNAME;
		memcpy(misc + 2, path, plen);
	}
	memcpy(misc, buf, slen);		/* then the empty item */
	free_page((unsigned long)buf);
	fput(f);
	*out = p;
	return len;
}

static ssize_t gen_file64(struct ilnode *n, void **out)
{
	struct task_struct *t = n->kind >= N_LWP ? node_thread(n) : node_task(n);
	ssize_t len = 0;
	void *data = NULL;

	if (!t)
		return -ENOENT;
	switch (n->kind) {
	case N_PSINFO:
		data = kzalloc(sizeof(struct il_psinfo), GFP_KERNEL);
		if (data)
			fill_psinfo(t, data);
		len = sizeof(struct il_psinfo);
		break;
	case N_STATUS:
		data = kzalloc(sizeof(struct il_pstatus), GFP_KERNEL);
		if (data)
			fill_pstatus(t, data);
		len = sizeof(struct il_pstatus);
		break;
	case N_LWPSINFO:
		data = kzalloc(sizeof(struct il_lwpsinfo), GFP_KERNEL);
		if (data)
			fill_lwpsinfo(t, data);
		len = sizeof(struct il_lwpsinfo);
		break;
	case N_LWPSTATUS:
		data = kzalloc(sizeof(struct il_lwpstatus), GFP_KERNEL);
		if (data)
			fill_lwpstatus(t, data);
		len = sizeof(struct il_lwpstatus);
		break;
	case N_XREGS:
		len = gen_xregs(t, &data);
		break;
	case N_CRED:
		len = gen_cred(t, &data);
		break;
	case N_MAP:
	case N_RMAP:
		len = gen_map(t, &data);
		break;
	case N_XMAP:
		len = gen_xmap(t, &data);
		break;
	case N_USAGE:
	case N_LWPUSAGE:
		data = kzalloc(sizeof(struct il_prusage), GFP_KERNEL);
		if (data)
			fill_usage(t, data, n->kind == N_LWPUSAGE);
		len = sizeof(struct il_prusage);
		break;
	case N_LPSINFO:
	case N_LSTATUS:
		len = gen_list(t, n->kind == N_LSTATUS, &data);
		break;
	case N_AUXV:
		len = gen_auxv(t, &data);
		break;
	case N_SIGACT:
		data = kzalloc(ILLUMOS_SIGACT_SIZE, GFP_KERNEL);
		if (data)
			len = illumos_fill_sigact(t, data);
		break;
	case N_FDINFOENT:
		len = gen_fdinfo(t, n->n, &data);
		if (len < 0) {
			put_task_struct(t);
			return len;
		}
		break;
	case N_PRIV:
		data = kzalloc(ILLUMOS_PRPRIV_SIZE, GFP_KERNEL);
		if (data)
			len = illumos_fill_prpriv(t, data);
		break;
	}
	put_task_struct(t);
	if (len < 0 || (len && !data)) {
		kvfree(data);
		return len < 0 ? len : -ENOMEM;
	}
	*out = data;
	return len;
}

/*
 * A 32-bit reader gets the 32-bit layouts, as on illumos: auxv32_t,
 * psinfo32_t, lwpsinfo32_t (also in lpsinfo).  Addresses of a 64-bit
 * process do not fit; illumos refuses its auxv (EOVERFLOW) and leaves
 * the rest truncated.  The other structured files have no 32-bit
 * version here yet and are refused (EOVERFLOW) rather than misread.
 */
typedef struct { s32 tv_sec, tv_nsec; } il_ts32;

struct il_prusage32 {
	s32	pr_lwpid, pr_count;
	il_ts32	t[U_NTIME];
	u32	c[U_NCOUNT];
};
static_assert(sizeof(struct il_prusage32) == 256);

struct il_prxmap32 {
	u32	pr_vaddr, pr_size;
	char	pr_mapname[64];
	s64	pr_offset;
	s32	pr_mflags, pr_pagesize, pr_shmid;
	u32	pr_dev;
	u64	pr_ino;
	u32	pr_rss, pr_anon, pr_locked, pr_pad;
	u64	pr_hatpagesize;
	u32	pr_filler[6];
} __packed __aligned(4);
static_assert(sizeof(struct il_prxmap32) == 152);
static_assert(offsetof(struct il_prxmap32, pr_ino) == 96);

struct il_lwpsinfo32 {
	s32	pr_flag, pr_lwpid;
	u32	pr_addr, pr_wchan;
	s8	pr_stype, pr_state, pr_sname, pr_nice;
	s16	pr_syscall;
	s8	pr_oldpri, pr_cpu;
	s32	pr_pri;
	u16	pr_pctcpu, pr_pad;
	il_ts32	pr_start, pr_time;
	char	pr_clname[8], pr_name[16];
	s32	pr_onpro, pr_bindpro, pr_bindpset, pr_lgrp;
	s32	pr_filler[4];
};

struct il_psinfo32 {
	s32	pr_flag, pr_nlwp, pr_pid, pr_ppid, pr_pgid, pr_sid;
	u32	pr_uid, pr_euid, pr_gid, pr_egid;
	u32	pr_addr, pr_size, pr_rssize, pr_pad1, pr_ttydev;
	u16	pr_pctcpu, pr_pctmem;
	il_ts32	pr_start, pr_time, pr_ctime;
	char	pr_fname[16], pr_psargs[80];
	s32	pr_wstat, pr_argc;
	u32	pr_argv, pr_envp;
	s8	pr_dmodel, pr_pad2[3];
	s32	pr_taskid, pr_projid, pr_nzomb, pr_poolid, pr_zoneid;
	s32	pr_contract, pr_filler[1];
	struct il_lwpsinfo32 pr_lwp;
};
static_assert(sizeof(struct il_lwpsinfo32) == 104);
static_assert(sizeof(struct il_psinfo32) == 336);

#define TS32(d, s)	do { (d).tv_sec = (s).tv_sec; (d).tv_nsec = (s).tv_nsec; } while (0)

static void lwpsinfo_to32(const struct il_lwpsinfo *s, struct il_lwpsinfo32 *d)
{
	memset(d, 0, sizeof(*d));
	d->pr_flag = s->pr_flag; d->pr_lwpid = s->pr_lwpid;
	d->pr_addr = s->pr_addr; d->pr_wchan = s->pr_wchan;
	d->pr_stype = s->pr_stype; d->pr_state = s->pr_state;
	d->pr_sname = s->pr_sname; d->pr_nice = s->pr_nice;
	d->pr_syscall = s->pr_syscall; d->pr_oldpri = s->pr_oldpri;
	d->pr_cpu = s->pr_cpu; d->pr_pri = s->pr_pri;
	d->pr_pctcpu = s->pr_pctcpu;
	TS32(d->pr_start, s->pr_start); TS32(d->pr_time, s->pr_time);
	memcpy(d->pr_clname, s->pr_clname, sizeof(d->pr_clname));
	memcpy(d->pr_name, s->pr_name, sizeof(d->pr_name));
	d->pr_onpro = s->pr_onpro; d->pr_bindpro = s->pr_bindpro;
	d->pr_bindpset = s->pr_bindpset; d->pr_lgrp = s->pr_lgrp;
}

static void psinfo_to32(const struct il_psinfo *s, struct il_psinfo32 *d)
{
	bool lp64 = s->pr_dmodel == PR_MODEL_LP64;

	memset(d, 0, sizeof(*d));
	d->pr_flag = s->pr_flag; d->pr_nlwp = s->pr_nlwp;
	d->pr_pid = s->pr_pid; d->pr_ppid = s->pr_ppid;
	d->pr_pgid = s->pr_pgid; d->pr_sid = s->pr_sid;
	d->pr_uid = s->pr_uid; d->pr_euid = s->pr_euid;
	d->pr_gid = s->pr_gid; d->pr_egid = s->pr_egid;
	d->pr_addr = s->pr_addr;
	d->pr_size = min_t(u64, s->pr_size, U32_MAX);
	d->pr_rssize = min_t(u64, s->pr_rssize, U32_MAX);
	d->pr_ttydev = s->pr_ttydev == (u64)-1 ? (u32)-1 : s->pr_ttydev;
	d->pr_pctcpu = s->pr_pctcpu; d->pr_pctmem = s->pr_pctmem;
	TS32(d->pr_start, s->pr_start); TS32(d->pr_time, s->pr_time);
	TS32(d->pr_ctime, s->pr_ctime);
	memcpy(d->pr_fname, s->pr_fname, sizeof(d->pr_fname));
	memcpy(d->pr_psargs, s->pr_psargs, sizeof(d->pr_psargs));
	d->pr_wstat = s->pr_wstat; d->pr_argc = s->pr_argc;
	if (!lp64) {
		d->pr_argv = s->pr_argv;
		d->pr_envp = s->pr_envp;
	}
	d->pr_dmodel = s->pr_dmodel;
	d->pr_taskid = s->pr_taskid; d->pr_projid = s->pr_projid;
	d->pr_nzomb = s->pr_nzomb; d->pr_poolid = s->pr_poolid;
	d->pr_zoneid = s->pr_zoneid; d->pr_contract = s->pr_contract;
	lwpsinfo_to32(&s->pr_lwp, &d->pr_lwp);
}

/* lwpstatus32_t, pstatus32_t, prmap32_t (sizes as in illumos) */
struct il_lwpstatus32 {
	s32	pr_flags, pr_lwpid;
	s16	pr_why, pr_what, pr_cursig, pr_pad1;
	s32	pr_info[32];		/* siginfo32_t */
	u32	pr_lwppend[4], pr_lwphold[4];
	u32	pr_action[8];		/* struct sigaction32 */
	u32	ss_sp, ss_size;		/* stack32_t pr_altstack */
	s32	ss_flags;
	u32	pr_oldcontext;
	s16	pr_syscall, pr_nsysarg;
	s32	pr_errno;
	s32	pr_sysarg[8], pr_rval1, pr_rval2;
	char	pr_clname[8];
	il_ts32	pr_tstamp, pr_utime, pr_stime;
	s32	pr_filler[7];
	s32	pr_errpriv;
	u32	pr_ustack, pr_instr;
	u32	pr_reg[IL_NGREG32];	/* prgregset32_t */
	u8	pr_fpreg[IL_FPREGSZ32];	/* fpregset32_t, prfpregset32_t */
};
static_assert(offsetof(struct il_lwpstatus32, pr_lwppend) == 144);
static_assert(offsetof(struct il_lwpstatus32, pr_clname) == 272);
static_assert(offsetof(struct il_lwpstatus32, pr_reg) == 344);
static_assert(sizeof(struct il_lwpstatus32) == IL_SZ(896, 800));

struct il_pstatus32 {
	s32	pr_flags, pr_nlwp, pr_pid, pr_ppid, pr_pgid, pr_sid;
	s32	pr_aslwpid, pr_agentid;
	u32	pr_sigpend[4];
	u32	pr_brkbase, pr_brksize, pr_stkbase, pr_stksize;
	il_ts32	pr_utime, pr_stime, pr_cutime, pr_cstime;
	u32	pr_sigtrace[4], pr_flttrace[4], pr_sysentry[16], pr_sysexit[16];
	s8	pr_dmodel, pr_pad[3];
	s32	pr_taskid, pr_projid, pr_nzomb, pr_zoneid;
	s32	pr_filler[15];
	struct il_lwpstatus32 pr_lwp;
};
static_assert(offsetof(struct il_pstatus32, pr_dmodel) == 256);
static_assert(offsetof(struct il_pstatus32, pr_lwp) == 336);
static_assert(sizeof(struct il_pstatus32) == IL_SZ(1232, 1136));

struct il_prmap32 {
	u32	pr_vaddr, pr_size;
	char	pr_mapname[64];
	s64	pr_offset;
	s32	pr_mflags, pr_pagesize, pr_shmid, pr_filler[1];
};
static_assert(sizeof(struct il_prmap32) == 96);

#ifdef ABI_ARCH_SPARC
/* sparc: the same 38 registers, in 32 bits */
static void greg_to32(const u64 *g, u32 *r, struct task_struct *t)
{
	int i;

	for (i = 0; i < IL_NGREG32; i++)
		r[i] = g[i];
}

static void greg_from32(const u32 *r, u64 *g)
{
	int i;

	for (i = 0; i < IL_NGREG32; i++)
		g[i] = r[i];
}
#else
/* i386 gregs: GS FS ES DS EDI ESI EBP ESP EBX EDX ECX EAX TRAPNO ERR EIP
 * CS EFL UESP SS */
static void greg_to32(const u64 *g, u32 *r, struct task_struct *t)
{
	r[0] = t ? t->thread.gsindex : 0;
	r[1] = 0;
	r[2] = r[3] = __USER_DS;
	r[4] = g[IR_RDI]; r[5] = g[IR_RSI]; r[6] = g[IR_RBP];
	r[7] = g[IR_RSP]; r[8] = g[IR_RBX]; r[9] = g[IR_RDX];
	r[10] = g[IR_RCX]; r[11] = g[IR_RAX]; r[12] = g[IR_TRAPNO];
	r[13] = g[IR_ERR]; r[14] = g[IR_RIP]; r[15] = g[IR_CS];
	r[16] = g[IR_RFL]; r[17] = g[IR_RSP]; r[18] = g[IR_SS];
}

static void greg_from32(const u32 *r, u64 *g)
{
	memset(g, 0, 28 * sizeof(*g));
	g[IR_RDI] = r[4]; g[IR_RSI] = r[5]; g[IR_RBP] = r[6];
	g[IR_RBX] = r[8]; g[IR_RDX] = r[9]; g[IR_RCX] = r[10];
	g[IR_RAX] = r[11]; g[IR_TRAPNO] = r[12]; g[IR_ERR] = r[13];
	g[IR_RIP] = r[14]; g[IR_CS] = r[15]; g[IR_RFL] = r[16];
	g[IR_RSP] = r[17]; g[IR_SS] = r[18];
}
#endif

/* the module's 64-bit siginfo_t layout as siginfo32_t */
static void siginfo_to32(const u8 *in, s32 *o)
{
	const s32 *a = (const s32 *)in;
	/* the low word of a 64-bit field at word @i */
#ifdef __BIG_ENDIAN
#define LO(i)	((i) + 1)
#else
#define LO(i)	(i)
#endif

	memset(o, 0, 128);
	o[0] = a[0]; o[1] = a[1]; o[2] = a[2];
	switch (a[1] <= 0 ? 0 : a[0]) {		/* (0: sent by a process) */
	case 4: case 5: case 8: case 10: case 11:	/* faults */
		o[3] = a[LO(4)];		/* addr */
		o[4] = a[6];			/* trapno */
		o[5] = a[LO(8)];		/* pc */
		break;
	case 18:				/* SIGCHLD */
		o[3] = a[4];			/* pid */
		o[4] = a[LO(6)];		/* utime */
		o[5] = a[8];			/* status */
		o[6] = a[LO(10)];		/* stime */
		break;
	default:
		o[3] = a[4];			/* pid */
		o[4] = a[6];			/* uid */
		o[5] = a[8];			/* value (sival_int) */
	}
#undef LO
}

/* struct sigaction: { flags, pad, handler (8), mask[4] } -> 32-bit */
static void sigact_to32(const u8 *in, u32 *o)
{
	const u32 *a = (const u32 *)in;

	memset(o, 0, 32);
	o[0] = a[0];
	o[1] = a[2];
	memcpy(&o[2], &a[4], 16);
}

#ifdef ABI_ARCH_SPARC
/*
 * prfpregset32_t: %f0-%f31, a filler, %fsr at 132, pr_q_entrysize at
 * 137, pr_en at 138 (from and to the module's prfpregset_t)
 */
static void fx_to_fpregset32(const u8 *fx, u8 *out)
{
	memset(out, 0, IL_FPREGSZ32);
	memcpy(out, fx, 128);
	*(u32 *)(out + 132) = *(const u64 *)(fx + 264);
	out[137] = 8;
	out[138] = fx[274];
}

static void fpregset32_to_fx(const u8 *in, u8 *fx)
{
	memset(fx, 0, FXSAVE);
	memcpy(fx, in, 128);
	*(u64 *)(fx + 264) = *(const u32 *)(in + 132);
	fx[274] = in[138];
}
#else
/*
 * fpregset32_t: the fnsave image (as illumos' fxsave_to_fnsave() makes
 * it: full tag word, cs and ds), mxcsr, and %xmm0-7.
 */
static void fx_to_fpregset32(const u8 *fx, u8 *out)
{
	u32 *w = (u32 *)out;
	u16 fsw = *(const u16 *)(fx + 2);
	u8 tags = fx[4];
	unsigned int i, top = (fsw >> 11) & 7, ftw = 0;

	memset(out, 0, 380);
	w[0] = *(const u16 *)fx;			/* fcw */
	w[1] = fsw;
	for (i = 0; i < 8; i++, tags >>= 1) {
		const u8 *st = fx + 32 + 16 * ((i - top + 8) & 7);
		u16 expo = *(const u16 *)(st + 8) & 0x7fff;
		bool ibit = st[7] >> 7;
		static const u8 zero[10];

		if (!(tags & 1))
			ftw |= 3 << (2 * i);		/* empty */
		else if (ibit && expo && expo != 0x7fff)
			;				/* valid */
		else if (memcmp(st, zero, 10))
			ftw |= 2 << (2 * i);		/* special */
		else
			ftw |= 1 << (2 * i);		/* zero */
	}
	w[2] = ftw;
	w[3] = *(const u32 *)(fx + 8);			/* fip */
	w[4] = __USER32_CS | (u32)*(const u16 *)(fx + 6) << 16; /* cs, fop */
	w[5] = *(const u32 *)(fx + 16);			/* fdp */
	w[6] = __USER_DS;
	for (i = 0; i < 8; i++)
		memcpy(out + 28 + 10 * i, fx + 32 + 16 * i, 10);
	w[28] = 0;					/* status */
	w[29] = *(const u32 *)(fx + 24);		/* mxcsr */
	memcpy(out + 128, fx + 160, 128);		/* xmm0-7 */
}

/* the reverse, for a 32-bit PCSFPREG: fpregset32_t -> fxsave */
static void fpregset32_to_fx(const u8 *in, u8 *fx)
{
	const u32 *w = (const u32 *)in;
	unsigned int i, ftw = w[2];
	u8 tags = 0;

	memset(fx, 0, FXSAVE);
	*(u16 *)fx = w[0];
	*(u16 *)(fx + 2) = w[1];
	for (i = 0; i < 8; i++)
		if (((ftw >> (2 * i)) & 3) != 3)
			tags |= 1 << i;
	fx[4] = tags;
	*(u16 *)(fx + 6) = w[4] >> 16;
	*(u64 *)(fx + 8) = w[3];
	*(u64 *)(fx + 16) = w[5];
	*(u32 *)(fx + 24) = w[29];
	*(u32 *)(fx + 28) = 0xffff;			/* mxcsr_mask */
	for (i = 0; i < 8; i++)
		memcpy(fx + 32 + 16 * i, in + 28 + 10 * i, 10);
	memcpy(fx + 160, in + 128, 128);
}
#endif

static void lwpstatus_to32(const struct il_lwpstatus *s,
			   struct il_lwpstatus32 *d, struct task_struct *t)
{
	int i;

	memset(d, 0, sizeof(*d));
	d->pr_flags = s->pr_flags; d->pr_lwpid = s->pr_lwpid;
	d->pr_why = s->pr_why; d->pr_what = s->pr_what;
	d->pr_cursig = s->pr_cursig;
	siginfo_to32(s->pr_info, d->pr_info);
	memcpy(d->pr_lwppend, s->pr_lwppend, 16);
	memcpy(d->pr_lwphold, s->pr_lwphold, 16);
	sigact_to32(s->pr_action, d->pr_action);
	d->ss_sp = s->ss_sp; d->ss_size = s->ss_size;
	d->ss_flags = s->ss_flags;
	d->pr_oldcontext = s->pr_oldcontext;
	d->pr_syscall = s->pr_syscall; d->pr_nsysarg = s->pr_nsysarg;
	d->pr_errno = s->pr_errno;
	for (i = 0; i < 8; i++)
		d->pr_sysarg[i] = s->pr_sysarg[i];
	d->pr_rval1 = s->pr_rval1; d->pr_rval2 = s->pr_rval2;
	memcpy(d->pr_clname, s->pr_clname, sizeof(d->pr_clname));
	TS32(d->pr_tstamp, s->pr_tstamp); TS32(d->pr_utime, s->pr_utime);
	TS32(d->pr_stime, s->pr_stime);
	d->pr_errpriv = s->pr_errpriv;
	d->pr_ustack = s->pr_ustack; d->pr_instr = s->pr_instr;
	greg_to32(s->pr_reg, d->pr_reg, t);
	fx_to_fpregset32(s->pr_fpreg, d->pr_fpreg);
}

static void pstatus_to32(const struct il_pstatus *s, struct il_pstatus32 *d,
			 struct task_struct *t)
{
	memset(d, 0, sizeof(*d));
	d->pr_flags = s->pr_flags; d->pr_nlwp = s->pr_nlwp;
	d->pr_pid = s->pr_pid; d->pr_ppid = s->pr_ppid;
	d->pr_pgid = s->pr_pgid; d->pr_sid = s->pr_sid;
	d->pr_aslwpid = s->pr_aslwpid; d->pr_agentid = s->pr_agentid;
	memcpy(d->pr_sigpend, s->pr_sigpend, 16);
	d->pr_brkbase = s->pr_brkbase; d->pr_brksize = s->pr_brksize;
	d->pr_stkbase = s->pr_stkbase; d->pr_stksize = s->pr_stksize;
	TS32(d->pr_utime, s->pr_utime); TS32(d->pr_stime, s->pr_stime);
	TS32(d->pr_cutime, s->pr_cutime); TS32(d->pr_cstime, s->pr_cstime);
	memcpy(d->pr_sigtrace, s->pr_sigtrace, 16);
	memcpy(d->pr_flttrace, s->pr_flttrace, 16);
	memcpy(d->pr_sysentry, s->pr_sysentry, 64);
	memcpy(d->pr_sysexit, s->pr_sysexit, 64);
	d->pr_dmodel = s->pr_dmodel;
	d->pr_taskid = s->pr_taskid; d->pr_projid = s->pr_projid;
	d->pr_nzomb = s->pr_nzomb; d->pr_zoneid = s->pr_zoneid;
	lwpstatus_to32(&s->pr_lwp, &d->pr_lwp, t);
}

static ssize_t to32(struct ilnode *n, struct task_struct *t, void **data,
		    ssize_t len)
{
	void *in = *data, *o = NULL;
	ssize_t olen = 0;
	size_t i, cnt;

	switch (n->kind) {
	case N_PSINFO:
		o = kzalloc(sizeof(struct il_psinfo32), GFP_KERNEL);
		if (o)
			psinfo_to32(in, o);
		olen = sizeof(struct il_psinfo32);
		break;
	case N_LWPSINFO:
		o = kzalloc(sizeof(struct il_lwpsinfo32), GFP_KERNEL);
		if (o)
			lwpsinfo_to32(in, o);
		olen = sizeof(struct il_lwpsinfo32);
		break;
	case N_LPSINFO: {
		u64 *h = in;
		u32 *h32;

		cnt = h[0];
		olen = 8 + cnt * sizeof(struct il_lwpsinfo32);
		o = kvzalloc(olen, GFP_KERNEL);
		if (!o)
			break;
		h32 = o;
		h32[0] = cnt;
		h32[1] = sizeof(struct il_lwpsinfo32);
		for (i = 0; i < cnt; i++)
			lwpsinfo_to32((struct il_lwpsinfo *)(h + 2) + i,
				      (struct il_lwpsinfo32 *)(h32 + 2) + i);
		break;
	}
	case N_USAGE:
	case N_LWPUSAGE: {
		struct il_prusage *u = in;
		struct il_prusage32 *u32p;

		olen = sizeof(*u32p);
		o = kzalloc(olen, GFP_KERNEL);
		if (!o)
			break;
		u32p = o;
		u32p->pr_lwpid = u->pr_lwpid;
		u32p->pr_count = u->pr_count;
		for (i = 0; i < U_NTIME; i++)
			TS32(u32p->t[i], u->t[i]);
		for (i = 0; i < U_NCOUNT; i++)
			u32p->c[i] = u->c[i];
		break;
	}
	case N_AUXV: {
		struct abi_auxv *v = in;
		u32 *a;

		cnt = len / sizeof(*v);
		olen = cnt * 8;
		o = kzalloc(olen ?: 1, GFP_KERNEL);
		if (!o)
			break;
		a = o;
		for (i = 0; i < cnt; i++) {
			if (v[i].val > U32_MAX) {
				kfree(o);
				o = NULL;
				olen = -EOVERFLOW;
				break;
			}
			a[2 * i] = v[i].type;
			a[2 * i + 1] = v[i].val;
		}
		break;
	}
	case N_STATUS: case N_LSTATUS: case N_LWPSTATUS: case N_MAP:
	case N_RMAP: case N_SIGACT: case N_XMAP:
		/* as on illumos: not of a 64-bit process to a 32-bit reader */
		if (!t || !task_is32(t)) {
			olen = -EOVERFLOW;
			break;
		}
		switch (n->kind) {
		case N_STATUS:
			olen = sizeof(struct il_pstatus32);
			o = kzalloc(olen, GFP_KERNEL);
			if (o)
				pstatus_to32(in, o, t);
			break;
		case N_LWPSTATUS:
			olen = sizeof(struct il_lwpstatus32);
			o = kzalloc(olen, GFP_KERNEL);
			if (o)
				lwpstatus_to32(in, o, t);
			break;
		case N_LSTATUS: {
			u64 *h = in;
			u32 *h32;

			cnt = h[0];
			olen = 8 + cnt * sizeof(struct il_lwpstatus32);
			o = kvzalloc(olen, GFP_KERNEL);
			if (!o)
				break;
			h32 = o;
			h32[0] = cnt;
			h32[1] = sizeof(struct il_lwpstatus32);
			for (i = 0; i < cnt; i++)
				lwpstatus_to32((struct il_lwpstatus *)(h + 2) + i,
					       (struct il_lwpstatus32 *)(h32 + 2) + i, t);
			break;
		}
		case N_MAP: case N_RMAP: {
			struct il_prmap *m = in;
			struct il_prmap32 *m32;

			cnt = len / sizeof(*m);
			olen = cnt * sizeof(*m32);
			o = kvzalloc(olen ?: 1, GFP_KERNEL);
			if (!o)
				break;
			m32 = o;
			for (i = 0; i < cnt; i++) {
				m32[i].pr_vaddr = m[i].pr_vaddr;
				m32[i].pr_size = m[i].pr_size;
				memcpy(m32[i].pr_mapname, m[i].pr_mapname, 64);
				m32[i].pr_offset = m[i].pr_offset;
				m32[i].pr_mflags = m[i].pr_mflags;
				m32[i].pr_pagesize = m[i].pr_pagesize;
				m32[i].pr_shmid = m[i].pr_shmid;
			}
			break;
		}
		case N_XMAP: {
			struct il_prxmap *x = in;
			struct il_prxmap32 *x32;

			cnt = len / sizeof(*x);
			olen = cnt * sizeof(*x32);
			o = kvzalloc(olen ?: 1, GFP_KERNEL);
			if (!o)
				break;
			x32 = o;
			for (i = 0; i < cnt; i++) {
				x32[i].pr_vaddr = x[i].pr_vaddr;
				x32[i].pr_size = x[i].pr_size;
				memcpy(x32[i].pr_mapname, x[i].pr_mapname, 64);
				x32[i].pr_offset = x[i].pr_offset;
				x32[i].pr_mflags = x[i].pr_mflags;
				x32[i].pr_pagesize = x[i].pr_pagesize;
				x32[i].pr_shmid = x[i].pr_shmid;
				x32[i].pr_dev = x[i].pr_dev == (u64)-1 ? (u32)-1 :
					(x[i].pr_dev >> 32 & 0x3fff) << 18 |
					(x[i].pr_dev & 0x3ffff);
				x32[i].pr_ino = x[i].pr_ino;
				x32[i].pr_rss = x[i].pr_rss;
				x32[i].pr_anon = x[i].pr_anon;
				x32[i].pr_locked = x[i].pr_locked;
				x32[i].pr_hatpagesize = x[i].pr_hatpagesize;
			}
			break;
		}
		case N_SIGACT:
			cnt = len / 32;
			olen = len;
			o = kzalloc(olen ?: 1, GFP_KERNEL);
			if (!o)
				break;
			for (i = 0; i < cnt; i++)
				sigact_to32((u8 *)in + 32 * i, (u32 *)o + 8 * i);
			break;
		}
		break;
	default:
		return len;		/* the same in both models */
	}
	kvfree(in);
	*data = o;
	if (olen >= 0 && !o)
		return -ENOMEM;
	return olen;
}

static ssize_t gen_file(struct ilnode *n, void **out)
{
	ssize_t len = gen_file64(n, out);
	struct task_struct *t;

	if (len < 0 || !abi_user32(current_pt_regs()))
		return len;
	t = n->kind >= N_LWP ? node_thread(n) : node_task(n);
	len = to32(n, t, out, len);
	if (t)
		put_task_struct(t);
	return len;
}

static int file_open(struct inode *inode, struct file *file)
{
	struct genbuf *g = kzalloc(sizeof(*g), GFP_KERNEL);
	ssize_t len;

	if (!g)
		return -ENOMEM;
	len = gen_file(ILN(inode), &g->data);
	if (len < 0) {
		kfree(g);
		return len;
	}
	g->len = len;
	mutex_init(&g->lock);
	file->private_data = g;
	return 0;
}

static int file_release(struct inode *inode, struct file *file)
{
	struct genbuf *g = file->private_data;

	if (g) {
		kvfree(g->data);
		kfree(g);
	}
	return 0;
}

static ssize_t file_read(struct file *file, char __user *u, size_t n,
			 loff_t *pos)
{
	struct genbuf *g = file->private_data;
	struct ilnode *in = ILN(file_inode(file));
	void *data = NULL;
	ssize_t len;

	/* the states change: debuggers pread them at 0 again and again */
	mutex_lock(&g->lock);
	if (*pos == 0 && in->kind != N_CRED && in->kind != N_MAP &&
	    in->kind != N_RMAP && in->kind != N_XMAP) {
		len = gen_file(in, &data);
		if (len < 0) {
			mutex_unlock(&g->lock);
			return len;
		}
		kvfree(g->data);
		g->data = data;
		g->len = len;
	}
	len = simple_read_from_buffer(u, n, pos, g->data, g->len);
	mutex_unlock(&g->lock);
	return len;
}

/* the size of the contents, as illumos gives it: libproc reads that much */
static int file_getattr(struct mnt_idmap *idmap, const struct path *path,
			struct kstat *stat, u32 request_mask,
			unsigned int query_flags)
{
	struct inode *inode = d_inode(path->dentry);
	void *data = NULL;
	ssize_t len;

	generic_fillattr(idmap, request_mask, inode, stat);
	len = gen_file(ILN(inode), &data);
	kvfree(data);
	if (len > 0)
		stat->size = len;
	return 0;
}

static const struct inode_operations file_iops = {
	.getattr	= file_getattr,
};

static const struct file_operations file_fops = {
	.open		= file_open,
	.release	= file_release,
	.read		= file_read,
	.llseek		= default_llseek,
};

/*
 * ctl and lwpctl: messages of a long code and its operand (prctl.c does
 * the stopping).  On the process file, the operations on one LWP go to
 * the representative one: a stopped LWP, else the main thread.
 */
enum {
	PCSTOP = 1, PCDSTOP, PCWSTOP, PCTWSTOP, PCRUN, PCCSIG, PCCFAULT,
	PCSSIG, PCKILL, PCUNKILL, PCSHOLD, PCSTRACE, PCSFAULT, PCSENTRY,
	PCSEXIT, PCSET, PCUNSET, PCSREG, PCSFPREG, PCSXREG, PCNICE,
	PCWATCH = 23, PCAGENT, PCREAD, PCWRITE,
};

/* PCREAD, PCWRITE: a priovec_t */
struct il_priovec {
	u64	pio_base;	/* in the controlling process */
	u64	pio_len;
	s64	pio_offset;	/* address in the target */
};

/* may the caller control @t? (ptrace_may_access is not exported) */
static bool ctl_may_access(struct task_struct *t)
{
	struct mm_struct *mm;
	bool ok;

	if (capable(CAP_SYS_PTRACE))
		return true;
	if (!uid_eq(task_uid(t), current_uid()))
		return false;
	mm = get_task_mm(t);
	if (!mm)
		return true;
	ok = get_dumpable(mm) == SUID_DUMP_USER;
	mmput(mm);
	return ok;
}

struct ctlfile {
	struct ilctl	*c;
	struct pid	*pid;
	struct pid	*tid;		/* lwpctl: the LWP */
};

static int ctl_open(struct inode *inode, struct file *file)
{
	struct ilnode *n = ILN(inode);
	struct task_struct *t = node_task(n);
	struct ctlfile *cf;

	if (!t)
		return -ENOENT;
	if (!ctl_may_access(t)) {
		put_task_struct(t);
		return -EACCES;
	}
	cf = kzalloc(sizeof(*cf), GFP_KERNEL);
	if (cf)
		cf->c = ilctl_get(t);
	put_task_struct(t);
	if (!cf || !cf->c) {
		kfree(cf);
		return -ENOMEM;
	}
	cf->pid = get_pid(n->pid);
	if (n->kind == N_LWPCTL)
		cf->tid = get_pid(n->tid);
	spin_lock_irq(&cf->c->lock);
	cf->c->nwriters++;
	spin_unlock_irq(&cf->c->lock);
	file->private_data = cf;
	return 0;
}

static int ctl_release(struct inode *inode, struct file *file)
{
	struct ctlfile *cf = file->private_data;
	bool last;

	spin_lock_irq(&cf->c->lock);
	last = --cf->c->nwriters == 0;
	spin_unlock_irq(&cf->c->lock);
	if (last)
		ilctl_last_close(cf->c);
	ilctl_put(cf->c);
	put_pid(cf->pid);
	put_pid(cf->tid);
	kfree(cf);
	return 0;
}

/* the size of the operand of @code, or -1 if not done here */
static int ctl_argsize(long code)
{
	switch (code) {
	case PCSTOP: case PCDSTOP: case PCWSTOP: case PCCSIG: case PCCFAULT:
		return 0;
	case PCSSIG:
		return 256;		/* siginfo_t */
	case PCTWSTOP: case PCRUN: case PCKILL: case PCUNKILL: case PCSET:
	case PCUNSET: case PCNICE:
		return 8;
	case PCSHOLD: case PCSTRACE: case PCSFAULT:
		return 16;
	case PCSENTRY: case PCSEXIT:
		return 64;
	case PCSREG:
	case PCAGENT:
		return IL_NGREG * 8;	/* prgregset_t */
	case PCSFPREG:
		return IL_FPREGSZ;	/* fpregset_t, prfpregset_t */
	case PCREAD:
	case PCWRITE:
		return sizeof(struct il_priovec);
	case PCWATCH:
		return 24;		/* prwatch_t */
	}
	return -1;
}

/*
 * A 32-bit process's libc system calls were int $0x91 before compat32.c
 * made them int $0x80.  Debuggers see its code as it is in the file:
 * libproc's Psyscall() (the agent, pfiles) looks for int $0x91 to run,
 * and mdb shows it.  So in executable mappings of a 32-bit process an
 * int $0x80 reads as int $0x91, and an int $0x91 written is int $0x80.
 * (x86 only: on sparc 0x91 starts ta, a breakpoint among them.)
 */
static void text32_view(struct task_struct *t, unsigned long addr, u8 *k,
			int n, bool write)
{
#ifdef ABI_ARCH_SPARC
	return;
#endif
	u8 from = write ? 0x91 : 0x80, to = write ? 0x80 : 0x91;
	struct mm_struct *mm = NULL;
	int i;

	if (!task_is32(t))
		return;
	for (i = 0; i < n; i++) {
		struct vm_area_struct *vma;
		u8 prev;
		bool exec;

		if (k[i] != from)
			continue;
		if (i)
			prev = k[i - 1];
		else if (access_process_vm(t, addr - 1, &prev, 1, FOLL_FORCE) != 1)
			continue;
		if (prev != 0xcd)
			continue;
		if (!mm) {
			mm = get_task_mm(t);
			if (!mm)
				return;
		}
		mmap_read_lock(mm);
		vma = vma_lookup(mm, addr + i);
		exec = vma && (vma->vm_flags & VM_EXEC);
		mmap_read_unlock(mm);
		if (exec)
			k[i] = to;
	}
	if (mm)
		mmput(mm);
}

/*
 * PCREAD, PCWRITE: copy between the writer's buffer and the target's
 * address space (as the as file does), as libproc sets breakpoints.
 */
static int ctl_rw(struct task_struct *t, const struct il_priovec *io,
		  bool write)
{
	unsigned int flags = FOLL_FORCE | (write ? FOLL_WRITE : 0);
	u64 done = 0;
	char *k;
	int err = 0;

	if (io->pio_len > SZ_1M)
		return -EINVAL;
	k = (char *)__get_free_page(GFP_KERNEL);
	if (!k)
		return -ENOMEM;
	while (done < io->pio_len) {
		int n = min_t(u64, io->pio_len - done, PAGE_SIZE);
		void __user *u = (void __user *)(io->pio_base + done);

		if (write && copy_from_user(k, u, n)) {
			err = -EFAULT;
			break;
		}
		if (write)
			text32_view(t, io->pio_offset + done, k, n, true);
		if (access_process_vm(t, io->pio_offset + done, k, n,
				      flags) != n) {
			err = -EIO;
			break;
		}
		if (!write)
			text32_view(t, io->pio_offset + done, k, n, false);
		if (!write && copy_to_user(u, k, n)) {
			err = -EFAULT;
			break;
		}
		done += n;
	}
	free_page((unsigned long)k);
	return err;
}

/* the LWP an operation is about: lwpctl's, or the representative one */
static struct task_struct *ctl_lwp(struct ctlfile *cf)
{
	struct task_struct *t;

	if (cf->tid)
		return get_pid_task(cf->tid, PIDTYPE_PID);
	t = ilctl_stopped_lwp(cf->c);
	return t ? t : get_pid_task(cf->pid, PIDTYPE_PID);
}

static int ctl_op(struct ctlfile *cf, long code, const void *arg)
{
	struct ilctl *c = cf->c;
	struct task_struct *only = NULL, *t;
	long a = ctl_argsize(code) == 8 ? *(const long *)arg : 0;
	int err = 0, f = 0, why = 0, what = 0, sysnr = 0;

	if (cf->tid) {
		only = get_pid_task(cf->tid, PIDTYPE_PID);
		if (!only)
			return -ENOENT;
	} else if (code == PCSTOP || code == PCDSTOP || code == PCWSTOP ||
		   code == PCTWSTOP || code == PCRUN) {
		/* with an agent, the process's stop and run are the agent's */
		only = ilctl_agent(c);
	}
	switch (code) {
	case PCSTOP:
	case PCDSTOP:
	case PCWSTOP:
	case PCTWSTOP:
		if (code == PCSTOP || code == PCDSTOP)
			err = ilctl_dstop(c, only);
		if (err || code == PCDSTOP)
			break;
		/* waiting for oneself would never end */
		if (only ? only == current : c->tgid == task_tgid_nr(current)) {
			if (code != PCSTOP)
				err = -EBUSY;
			break;
		}
		err = ilctl_wstop(c, only, code == PCTWSTOP ? a : 0);
		break;
	case PCRUN:
		t = only ? only : ilctl_stopped_lwp(c);
		if (!t || !ilctl_is_stopped(c, t))
			err = -EBUSY;
		else if (!(a & IL_PRSTEP) || !(err = ilctl_step(c, t)))
			err = ilctl_run(c, only, a);
		if (t && !only)
			put_task_struct(t);
		break;
	case PCCSIG:
	case PCCFAULT:
	case PCSSIG:
		t = only ? only : ilctl_stopped_lwp(c);
		if (!t) {
			err = -EBUSY;
			break;
		}
		if (code == PCSSIG) {
			int isig = *(const int *)arg;
			kernel_siginfo_t ki;

			clear_siginfo(&ki);
			ki.si_signo = illumos_sig_to_linux(isig);
			ki.si_code = SI_USER;
			ki.si_pid = task_tgid_vnr(current);
			if (isig && !ki.si_signo)
				err = -EINVAL;
			else
				err = ilctl_set_sig(c, t, isig, &ki);
		} else {
			err = ilctl_clear(c, t, code == PCCSIG);
		}
		if (!only)
			put_task_struct(t);
		break;
	case PCKILL:
		if (!a || !illumos_sig_to_linux(a)) {
			err = -EINVAL;
			break;
		}
		if (only)
			err = send_sig(illumos_sig_to_linux(a), only, 1);
		else
			err = kill_pid(cf->pid, illumos_sig_to_linux(a), 1);
		break;
	case PCUNKILL:
		t = only ? only : get_pid_task(cf->pid, PIDTYPE_PID);
		if (!t) {
			err = -ENOENT;
			break;
		}
		err = ilctl_unkill(c, t, a, only != NULL);
		if (!only)
			put_task_struct(t);
		break;
	case PCSET:
	case PCUNSET:
		a &= IL_PR_FORK | IL_PR_RLC | IL_PR_KLC | IL_PR_ASYNC |
		     IL_PR_BPTADJ;
		spin_lock_irq(&c->lock);
		if (code == PCSET)
			c->flags |= a;
		else
			c->flags &= ~a;
		spin_unlock_irq(&c->lock);
		break;
	case PCNICE:
		t = ctl_lwp(cf);
		if (t) {
			set_user_nice(t, clamp_t(long, task_nice(t) + a,
						 MIN_NICE, MAX_NICE));
			put_task_struct(t);
		}
		break;
	case PCSHOLD:
		t = ctl_lwp(cf);
		err = t ? ilctl_set_hold(c, t, arg) : -ENOENT;
		if (t)
			put_task_struct(t);
		break;
	case PCSTRACE:
	case PCSFAULT:
	case PCSENTRY:
	case PCSEXIT:
		spin_lock_irq(&c->lock);
		memcpy(code == PCSTRACE ? c->sigtrace : code == PCSFAULT ?
		       c->flttrace : code == PCSENTRY ? c->sysentry : c->sysexit,
		       arg, ctl_argsize(code));
		spin_unlock_irq(&c->lock);
		break;
	case PCSREG:
		t = ctl_lwp(cf);
		if (!t) {
			err = -ENOENT;
			break;
		}
		ilctl_lwp_state(c, t, &f, &why, &what, &sysnr);
		if (!(f & IL_PR_STOPPED))
			err = -EBUSY;
		else
			greg_to_regs(t, arg, why == IL_PR_SYSENTRY || sysnr);
		put_task_struct(t);
		break;
	case PCSFPREG:
		t = ctl_lwp(cf);
		if (!t) {
			err = -ENOENT;
			break;
		}
		ilctl_lwp_state(c, t, &f, &why, &what, &sysnr);
		err = (f & IL_PR_STOPPED) ? fpregs_set(t, arg) : -EBUSY;
		put_task_struct(t);
		break;
	case PCSXREG:		/* the size was checked: the header's */
		t = ctl_lwp(cf);
		if (!t) {
			err = -ENOENT;
			break;
		}
		ilctl_lwp_state(c, t, &f, &why, &what, &sysnr);
		err = (f & IL_PR_STOPPED) ?
		      xregs_set(t, arg, ((const u32 *)arg)[1]) : -EBUSY;
		put_task_struct(t);
		break;
	case PCREAD:
	case PCWRITE:
		t = ctl_lwp(cf);
		if (!t) {
			err = -ENOENT;
			break;
		}
		err = ctl_rw(t, arg, code == PCWRITE);
		put_task_struct(t);
		break;
	case PCWATCH: {
		const u64 *w = arg;	/* pr_vaddr, pr_size, pr_wflags */

		t = ctl_lwp(cf);
		if (!t) {
			err = -ENOENT;
			break;
		}
		/* (pr_wflags: an int at offset 16, either byte order) */
		err = ilctl_watch(c, t, w[0], w[1], *(const s32 *)&w[2]);
		put_task_struct(t);
		break;
	}
	case PCAGENT: {
		struct pt_regs r;
		const u64 *g = arg;

		t = ctl_lwp(cf);
		if (!t) {
			err = -ENOENT;
			break;
		}
		r = *task_pt_regs(t);		/* for cs, ss and the rest */
		put_task_struct(t);
		greg_to_ptregs(&r, g, false);
		err = ilctl_agent_create(c, &r, g[IR_TLS]);
		break;
	}
	default:
		err = -EINVAL;
	}
	if (only)
		put_task_struct(only);
	return err;
}

/*
 * A 32-bit writer's messages (prwritectl32): an int code, the operands
 * with 32-bit words.  Each is widened into the 64-bit form at @out.
 */
static int ctl_argsize32(long code)
{
	switch (code) {
	case PCSSIG:			return 128;	/* siginfo32_t */
	case PCTWSTOP: case PCRUN: case PCKILL: case PCUNKILL: case PCSET:
	case PCUNSET: case PCNICE:	return 4;
	case PCSREG: case PCAGENT:	return IL_NGREG32 * 4;
	case PCSFPREG:			return IL_FPREGSZ32;
	case PCREAD: case PCWRITE:	return 12;	/* priovec32_t */
	case PCWATCH:			return 16;	/* prwatch32_t */
	}
	return ctl_argsize(code);	/* the same in both models */
}

static void ctl_widen32(long code, const void *in, void *out)
{
	const u32 *a = in;
	u64 *o = out;

	switch (code) {
	case PCSSIG:
		memset(out, 0, 256);
		*(s32 *)out = a[0];		/* only the number is used */
		break;
	case PCTWSTOP: case PCRUN: case PCKILL: case PCUNKILL: case PCSET:
	case PCUNSET: case PCNICE:
		*(s64 *)out = (s32)a[0];
		break;
	case PCSREG: case PCAGENT:
		greg_from32(a, o);
		break;
	case PCSFPREG:
		fpregset32_to_fx(in, out);
		break;
	case PCREAD: case PCWRITE:
		/* (pio_offset is an off32_t, but an address: the libraries
		 * are above 2 GB) */
		o[0] = a[0]; o[1] = a[1]; o[2] = a[2];
		break;
	case PCWATCH:			/* pr_wflags as in prwatch_t */
		o[0] = a[0]; o[1] = a[1]; o[2] = 0;
		*(s32 *)&o[2] = a[2];
		break;
	default:
		memcpy(out, in, ctl_argsize(code) > 0 ? ctl_argsize(code) : 0);
	}
}

/* PCSXREG's operand is as long as its header says (pr_size) */
static int ctl_xregsize(const void *p, size_t left)
{
	u32 sz;

	if (left < 32)
		return -1;
	sz = ((const u32 *)p)[1];
	return sz >= 32 && sz <= left ? sz : -1;
}

/*
 * Control messages: a long code and its operand, one after another.  A
 * writev() is one write, as on illumos (libproc sends PCSET, PCRUN, ...
 * in one), so this takes the whole iov_iter at once.
 */
static ssize_t ctl_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct ctlfile *cf = iocb->ki_filp->private_data;
	size_t n = iov_iter_count(from), off = 0;
	void *buf;
	int err = 0, sz;
	long code;

	if (n > 2 * PAGE_SIZE)		/* a prxregset_t with AVX-512 fits */
		return -E2BIG;
	buf = kmalloc(n ?: 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (!copy_from_iter_full(buf, n, from)) {
		kfree(buf);
		return -EFAULT;
	}
	if (abi_user32(current_pt_regs())) {
		/* the largest operand: fpregset_t */
		u64 wide[IL_FPREGSZ / 8];

		while (!err && off + 4 <= n) {
			code = *(s32 *)(buf + off);
			off += 4;
			sz = ctl_argsize32(code);
			if (code == PCSXREG)
				sz = ctl_xregsize(buf + off, n - off);
			if (sz < 0 || off + sz > n) {
				err = -EINVAL;
				break;
			}
			if (code == PCSXREG) {	/* the same in both models */
				err = ctl_op(cf, code, buf + off);
				off += sz;
				continue;
			}
			ctl_widen32(code, buf + off, wide);
			err = ctl_op(cf, code, wide);
			off += sz;
		}
		kfree(buf);
		return err ? err : n;
	}
	while (!err && off + sizeof(long) <= n) {
		code = *(long *)(buf + off);
		off += sizeof(long);
		sz = ctl_argsize(code);
		if (code == PCSXREG)
			sz = ctl_xregsize(buf + off, n - off);
		if (sz < 0 || off + sz > n) {
			err = -EINVAL;
			break;
		}
		err = ctl_op(cf, code, buf + off);
		off += sz;
	}
	kfree(buf);
	return err ? err : n;
}

static const struct file_operations ctl_fops = {
	.open		= ctl_open,
	.release	= ctl_release,
	.write_iter	= ctl_write_iter,
	.llseek		= noop_llseek,
};

/* as: the address space, at offsets that are addresses */
static int as_open(struct inode *inode, struct file *file)
{
	struct task_struct *t = node_task(ILN(inode));
	struct mm_struct *mm;

	if (!t)
		return -ENOENT;
	mm = get_task_mm(t);
	put_task_struct(t);
	if (!mm)
		return -ENOENT;
	file->private_data = mm;	/* holds mm_users */
	return 0;
}

static int as_release(struct inode *inode, struct file *file)
{
	if (file->private_data)
		mmput(file->private_data);
	return 0;
}

static ssize_t as_rw(struct file *file, char __user *u, size_t n,
		     loff_t *pos, bool write)
{
	struct task_struct *t = node_task(ILN(file_inode(file)));
	unsigned int flags = FOLL_FORCE | (write ? FOLL_WRITE : 0);
	char *k;
	ssize_t done = 0;

	if (!t)
		return -ENOENT;
	k = (char *)__get_free_page(GFP_KERNEL);
	if (!k) {
		put_task_struct(t);
		return -ENOMEM;
	}
	while (n) {
		int c = min_t(size_t, n, PAGE_SIZE), r;

		if (write && copy_from_user(k, u + done, c)) {
			done = done ?: -EFAULT;
			break;
		}
		if (write)
			text32_view(t, *pos, k, c, true);
		r = access_process_vm(t, *pos, k, c, flags);
		if (r <= 0) {
			done = done ?: -EIO;
			break;
		}
		if (!write)
			text32_view(t, *pos, k, r, false);
		if (!write && copy_to_user(u + done, k, r)) {
			done = done ?: -EFAULT;
			break;
		}
		done += r;
		*pos += r;
		n -= r;
		if (r < c)
			break;
	}
	free_page((unsigned long)k);
	put_task_struct(t);
	return done;
}

static ssize_t as_read(struct file *f, char __user *u, size_t n, loff_t *pos)
{
	return as_rw(f, u, n, pos, false);
}

static ssize_t as_write(struct file *f, const char __user *u, size_t n,
			loff_t *pos)
{
	return as_rw(f, (char __user *)u, n, pos, true);
}

static const struct file_operations as_fops;

/*
 * pread()/pwrite() of an as file at an address above LLONG_MAX, where
 * sparc64 Linux maps a 64-bit process's libraries: Linux's pread64
 * refuses a negative offset before the file is asked.  True if @fd is
 * such a file (the result in *@ret).
 */
bool illumos_as_prw(unsigned int fd, void __user *buf, size_t n, u64 off,
		    bool write, long *ret)
{
	CLASS(fd, f)(fd);
	loff_t pos = off;

	if (fd_empty(f) || fd_file(f)->f_op != &as_fops)
		return false;
	if (!(fd_file(f)->f_mode & (write ? FMODE_WRITE : FMODE_READ)))
		*ret = -EBADF;
	else
		*ret = as_rw(fd_file(f), buf, n, &pos, write);
	return true;
}

static const struct file_operations as_fops = {
	.open		= as_open,
	.release	= as_release,
	.read		= as_read,
	.write		= as_write,
	.llseek		= default_llseek,
	.fop_flags	= FOP_UNSIGNED_OFFSET,
};

/*
 * Links: self, cwd, root, path/N, fd/N (the path of the file)
 */

static const char *link_get(struct dentry *d, struct inode *inode,
			    struct delayed_call *done)
{
	struct ilnode *n = ILN(inode);
	struct task_struct *t;
	struct path p = {};
	struct file *f = NULL;
	char *buf, *s;
	int which = n->n;

	if (!d)
		return ERR_PTR(-ECHILD);
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return ERR_PTR(-ENOMEM);
	if (n->kind == N_SELF) {
		snprintf(buf, PATH_MAX, "%d", task_tgid_vnr(current));
		set_delayed_call(done, kfree_link, buf);
		return buf;
	}
	t = node_task(n);
	if (!t) {
		kfree(buf);
		return ERR_PTR(-ENOENT);
	}
	if (n->kind == N_OBJENT) {
		char name[64];

		put_task_struct(t);
		if (obj_find(n, d->d_name.name, 0, name, sizeof(name), &p)) {
			kfree(buf);
			return ERR_PTR(-ENOENT);
		}
		goto have_path;
	}
	if (n->kind == N_CWD)
		which = -2;
	else if (n->kind == N_ROOTLINK)
		which = -3;
	if (which == -1) {
		struct mm_struct *mm = get_task_mm(t);

		if (mm) {
			rcu_read_lock();
			f = get_file_rcu(&mm->exe_file);
			rcu_read_unlock();
			mmput(mm);
		}
	} else if (which == -2 || which == -3) {
		task_lock(t);
		if (t->fs) {
			if (which == -2)
				get_fs_pwd(t->fs, &p);
			else
				get_fs_root(t->fs, &p);
		}
		task_unlock(t);
	} else {
		unsigned int fd = which;

		f = fget_task_next(t, &fd);
		if (f && fd != which) {
			fput(f);
			f = NULL;
		}
	}
	put_task_struct(t);
	if (f) {
		p = f->f_path;
		path_get(&p);
		fput(f);
	}
have_path:
	if (!p.dentry) {
		kfree(buf);
		return ERR_PTR(-ENOENT);
	}
	s = d_path(&p, buf, PATH_MAX);
	path_put(&p);
	if (IS_ERR(s)) {
		kfree(buf);
		return s;
	}
	memmove(buf, s, strlen(s) + 1);
	set_delayed_call(done, kfree_link, buf);
	return buf;
}

static const struct inode_operations link_iops = {
	.get_link	= link_get,
};

/*
 * Directories
 */

static struct dentry *root_lookup(struct inode *dir, struct dentry *d,
				  unsigned int flags)
{
	struct task_struct *t;
	struct dentry *r;
	struct pid *pid;
	unsigned int nr;

	if (!strcmp(d->d_name.name, "self"))
		return node_splice(dir, d, N_SELF, NULL, NULL, 0);
	if (kstrtouint(d->d_name.name, 10, &nr))
		return ERR_PTR(-ENOENT);
	pid = find_get_pid(nr);
	t = pid ? get_pid_task(pid, PIDTYPE_TGID) : NULL;
	if (!t) {
		put_pid(pid);
		return ERR_PTR(-ENOENT);
	}
	put_task_struct(t);
	r = node_splice(dir, d, N_PID, pid, NULL, 0);
	put_pid(pid);
	return r;
}

static int root_iterate(struct file *file, struct dir_context *ctx)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	char name[16];
	struct pid *pid;
	int nr, len;

	if (!dir_emit_dots(file, ctx))
		return 0;
	if (ctx->pos == 2) {
		if (!dir_emit(ctx, "self", 4, 2, DT_LNK))
			return 0;
		ctx->pos = 3;
	}
	for (nr = ctx->pos - 3 + 1; ; nr++) {
		rcu_read_lock();
		pid = find_ge_pid(nr, ns);
		if (!pid) {
			rcu_read_unlock();
			break;
		}
		nr = pid_nr_ns(pid, ns);
		if (!pid_task(pid, PIDTYPE_TGID)) {
			rcu_read_unlock();
			continue;
		}
		rcu_read_unlock();
		len = snprintf(name, sizeof(name), "%d", nr);
		ctx->pos = nr + 3 - 1;
		if (!dir_emit(ctx, name, len, (u64)nr << 8, DT_DIR))
			return 0;
		ctx->pos = nr + 3;
	}
	ctx->pos = INT_MAX;
	return 0;
}

static unsigned char dtype(umode_t mode)
{
	return S_ISDIR(mode) ? DT_DIR : S_ISLNK(mode) ? DT_LNK : DT_REG;
}

static struct dentry *pid_lookup(struct inode *dir, struct dentry *d,
				 unsigned int flags)
{
	int k;

	for (k = N_PSINFO; k < N_NPIDFILES; k++)
		if (!strcmp(d->d_name.name, pidfiles[k].name))
			return node_splice(dir, d, k, ILN(dir)->pid, NULL, 0);
	return ERR_PTR(-ENOENT);
}

static int pid_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	int k;

	if (!pid_has_task(ILN(dir)->pid, PIDTYPE_TGID))
		return -ENOENT;
	if (!dir_emit_dots(file, ctx))
		return 0;
	for (k = ctx->pos - 2 + N_PSINFO; k < N_NPIDFILES; k++) {
		if (!dir_emit(ctx, pidfiles[k].name, strlen(pidfiles[k].name),
			      dir->i_ino + k, dtype(pidfiles[k].mode)))
			return 0;
		ctx->pos = k - N_PSINFO + 3;
	}
	return 0;
}

/* fd/ and path/: the open descriptors (path/ also a.out, cwd, root) */
static int fd_next(struct ilnode *n, unsigned int *fd)
{
	struct task_struct *t = node_task(n);
	struct file *f;

	if (!t)
		return -ENOENT;
	f = fget_task_next(t, fd);
	put_task_struct(t);
	if (!f)
		return -ENOENT;
	fput(f);
	return 0;
}

static struct dentry *fds_lookup(struct inode *dir, struct dentry *d, int kind)
{
	struct ilnode *n = ILN(dir);
	unsigned int fd, want;

	if (kind == N_PATHENT) {
		if (!strcmp(d->d_name.name, "a.out"))
			return node_splice(dir, d, kind, n->pid, NULL, -1);
		if (!strcmp(d->d_name.name, "cwd"))
			return node_splice(dir, d, kind, n->pid, NULL, -2);
		if (!strcmp(d->d_name.name, "root"))
			return node_splice(dir, d, kind, n->pid, NULL, -3);
	}
	if (kstrtouint(d->d_name.name, 10, &want) || want > INT_MAX)
		return ERR_PTR(-ENOENT);
	fd = want;
	if (fd_next(n, &fd) || fd != want)
		return ERR_PTR(-ENOENT);
	return node_splice(dir, d, kind, n->pid, NULL, want);
}

static int fds_iterate(struct file *file, struct dir_context *ctx, bool path,
		       unsigned int type)
{
	struct inode *dir = file_inode(file);
	static const char *const extra[] = { "a.out", "cwd", "root" };
	int base = path ? 3 : 0;
	unsigned int fd;
	char name[16];

	if (!dir_emit_dots(file, ctx))
		return 0;
	while (ctx->pos - 2 < base) {
		const char *s = extra[ctx->pos - 2];

		if (!dir_emit(ctx, s, strlen(s), dir->i_ino + ctx->pos, DT_LNK))
			return 0;
		ctx->pos++;
	}
	for (fd = ctx->pos - 2 - base; ; fd++) {
		int len;

		if (fd_next(ILN(dir), &fd))
			break;
		len = snprintf(name, sizeof(name), "%u", fd);
		ctx->pos = fd + 2 + base;
		if (!dir_emit(ctx, name, len, dir->i_ino + 16 + fd, type))
			return 0;
		ctx->pos = fd + 3 + base;
	}
	return 0;
}

static struct dentry *pathdir_lookup(struct inode *dir, struct dentry *d,
				     unsigned int flags)
{
	return fds_lookup(dir, d, N_PATHENT);
}

static struct dentry *fddir_lookup(struct inode *dir, struct dentry *d,
				   unsigned int flags)
{
	return fds_lookup(dir, d, N_FDENT);
}

static int pathdir_iterate(struct file *file, struct dir_context *ctx)
{
	return fds_iterate(file, ctx, true, DT_LNK);
}

static int fddir_iterate(struct file *file, struct dir_context *ctx)
{
	return fds_iterate(file, ctx, false, DT_LNK);
}

/* fdinfo/: a prfdinfo_t per descriptor (gen_fdinfo()) */
static struct dentry *fdinfodir_lookup(struct inode *dir, struct dentry *d,
				       unsigned int flags)
{
	return fds_lookup(dir, d, N_FDINFOENT);
}

static int fdinfodir_iterate(struct file *file, struct dir_context *ctx)
{
	return fds_iterate(file, ctx, false, DT_REG);
}

/*
 * object/: the files mapped into the process, by the names map gives
 * them, so libproc can read their symbol tables.  @want: find that one;
 * else @skip names are passed over and the next one is returned.
 */
static int obj_find(struct ilnode *n, const char *want, loff_t skip,
		    char *name, size_t len, struct path *pathp)
{
	struct task_struct *t = node_task(n);
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	struct file *exe, *last = NULL;
	int ret = -ENOENT;

	if (!t)
		return -ENOENT;
	mm = get_task_mm(t);
	put_task_struct(t);
	if (!mm)
		return -ENOENT;
	rcu_read_lock();
	exe = get_file_rcu(&mm->exe_file);
	rcu_read_unlock();
	mmap_read_lock(mm);
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
			if (!vma->vm_file || (last &&
			    file_inode(vma->vm_file) == file_inode(last)))
				continue;
			last = vma->vm_file;
			obj_name(vma->vm_file, exe, name, len);
			if (want ? strcmp(want, name) : skip-- > 0)
				continue;
			if (pathp) {
				*pathp = vma->vm_file->f_path;
				path_get(pathp);
			}
			ret = 0;
			break;
		}
	}
	mmap_read_unlock(mm);
	if (exe)
		fput(exe);
	mmput(mm);
	return ret;
}

static struct dentry *objdir_lookup(struct inode *dir, struct dentry *d,
				    unsigned int flags)
{
	char name[64];

	if (obj_find(ILN(dir), d->d_name.name, 0, name, sizeof(name), NULL))
		return ERR_PTR(-ENOENT);
	return node_splice(dir, d, N_OBJENT, ILN(dir)->pid, NULL, 0);
}

static int objdir_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	char name[64];

	if (!dir_emit_dots(file, ctx))
		return 0;
	while (!obj_find(ILN(dir), NULL, ctx->pos - 2, name, sizeof(name),
			 NULL)) {
		if (!dir_emit(ctx, name, strlen(name), dir->i_ino + ctx->pos,
			      DT_LNK))
			return 0;
		ctx->pos++;
	}
	return 0;
}

/* lwp/: one directory per thread */
static struct task_struct *find_lwp(struct ilnode *n, int id)
{
	struct task_struct *t = node_task(n), *th, *found = NULL;

	if (!t)
		return NULL;
	rcu_read_lock();
	for_each_thread(t, th)
		if (lwp_id(th) == id) {
			found = get_task_struct(th);
			break;
		}
	rcu_read_unlock();
	put_task_struct(t);
	return found;
}

static struct dentry *lwpdir_lookup(struct inode *dir, struct dentry *d,
				    unsigned int flags)
{
	struct task_struct *th;
	struct dentry *r;
	unsigned int id;

	if (!strcmp(d->d_name.name, "agent")) {
		struct task_struct *t = node_task(ILN(dir));
		struct ilctl *c = t ? ilctl_find(t) : NULL;

		th = c ? ilctl_agent(c) : NULL;
		if (c)
			ilctl_put(c);
		if (t)
			put_task_struct(t);
	} else if (kstrtouint(d->d_name.name, 10, &id) || id > INT_MAX) {
		return ERR_PTR(-ENOENT);
	} else {
		th = find_lwp(ILN(dir), id);
	}
	if (!th)
		return ERR_PTR(-ENOENT);
	r = node_splice(dir, d, N_LWP, ILN(dir)->pid, task_pid(th), 0);
	put_task_struct(th);
	return r;
}

static int lwpdir_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct task_struct *t = node_task(ILN(dir)), *th;
	int *ids, n = 0, i, max;
	char name[16];

	if (!t)
		return -ENOENT;
	if (!dir_emit_dots(file, ctx)) {
		put_task_struct(t);
		return 0;
	}
	max = get_nr_threads(t) + 8;
	ids = kcalloc(max, sizeof(*ids), GFP_KERNEL);
	if (!ids) {
		put_task_struct(t);
		return -ENOMEM;
	}
	rcu_read_lock();
	for_each_thread(t, th)
		if (n < max)
			ids[n++] = lwp_id(th);
	rcu_read_unlock();
	put_task_struct(t);
	for (i = ctx->pos - 2; i < n; i++) {
		int len = snprintf(name, sizeof(name), "%d", ids[i]);

		if (!dir_emit(ctx, name, len, dir->i_ino + 16 + i, DT_DIR))
			break;
		ctx->pos = i + 3;
	}
	kfree(ids);
	return 0;
}

static struct dentry *lwp_lookup(struct inode *dir, struct dentry *d,
				 unsigned int flags)
{
	struct ilnode *n = ILN(dir);

	if (!strcmp(d->d_name.name, "lwpsinfo"))
		return node_splice(dir, d, N_LWPSINFO, n->pid, n->tid, 0);
	if (!strcmp(d->d_name.name, "lwpstatus"))
		return node_splice(dir, d, N_LWPSTATUS, n->pid, n->tid, 0);
	if (!strcmp(d->d_name.name, "lwpctl"))
		return node_splice(dir, d, N_LWPCTL, n->pid, n->tid, 0);
	if (!strcmp(d->d_name.name, "xregs"))
		return node_splice(dir, d, N_XREGS, n->pid, n->tid, 0);
	if (!strcmp(d->d_name.name, "lwpusage"))
		return node_splice(dir, d, N_LWPUSAGE, n->pid, n->tid, 0);
	return ERR_PTR(-ENOENT);
}

static int lwp_iterate(struct file *file, struct dir_context *ctx)
{
	static const char *const names[] = { "lwpsinfo", "lwpstatus", "lwpctl",
					     "xregs", "lwpusage" };
	struct inode *dir = file_inode(file);

	if (!dir_emit_dots(file, ctx))
		return 0;
	while (ctx->pos - 2 < ARRAY_SIZE(names)) {
		const char *s = names[ctx->pos - 2];

		if (!dir_emit(ctx, s, strlen(s), dir->i_ino + ctx->pos, DT_REG))
			return 0;
		ctx->pos++;
	}
	return 0;
}

#define DIR_OPS(name)							\
	static const struct inode_operations name##_iops = {		\
		.lookup	= name##_lookup,				\
	};								\
	static const struct file_operations name##_fops = {		\
		.read		= generic_read_dir,			\
		.iterate_shared	= name##_iterate,			\
		.llseek		= generic_file_llseek,			\
	}

DIR_OPS(root);
DIR_OPS(pid);
DIR_OPS(pathdir);
DIR_OPS(fddir);
DIR_OPS(fdinfodir);
DIR_OPS(lwpdir);
DIR_OPS(lwp);
DIR_OPS(objdir);

/* entries go with their process, thread or descriptor */
static int node_revalidate(struct inode *dir, const struct qstr *name,
			   struct dentry *d, unsigned int flags)
{
	struct inode *inode = d_inode_rcu(d);
	struct ilnode *n;

	if (!inode)
		return 0;
	n = ILN(inode);
	if (n->kind == N_ROOT || n->kind == N_SELF)
		return 1;
	if (n->kind == N_FDENT || (n->kind == N_PATHENT && n->n >= 0))
		return 0;	/* looked up again each time */
	if (n->tid)
		return pid_has_task(n->tid, PIDTYPE_PID);
	return pid_has_task(n->pid, PIDTYPE_TGID);
}

static const struct dentry_operations node_dops = {
	.d_revalidate	= node_revalidate,
	.d_delete	= always_delete_dentry,
};

static void node_evict(struct inode *inode)
{
	struct ilnode *n = ILN(inode);

	clear_inode(inode);
	if (n) {
		put_pid(n->pid);
		put_pid(n->tid);
		kfree(n);
	}
}

static const struct super_operations node_sops = {
	.statfs		= simple_statfs,
	.evict_inode	= node_evict,
	.drop_inode	= generic_delete_inode,
};

/* the one superblock's device: stat() says "proc" for it */
static dev_t ilproc_dev;

bool illumos_is_proc_dev(dev_t dev)
{
	return ilproc_dev && dev == ilproc_dev;
}

static void ilproc_kill_sb(struct super_block *sb)
{
	ilproc_dev = 0;
	kill_anon_super(sb);
}

static int ilproc_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = ILPROC_MAGIC;
	sb->s_op = &node_sops;
	sb->s_time_gran = 1;
	set_default_d_op(sb, &node_dops);
	root = node_inode(sb, N_ROOT, NULL, NULL, 0);
	if (!root)
		return -ENOMEM;
	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;
	ilproc_dev = sb->s_dev;
	return 0;
}

/* one superblock: the files depend only on who looks */
static int ilproc_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, ilproc_fill_super);
}

static const struct fs_context_operations ilproc_context_ops = {
	.get_tree	= ilproc_get_tree,
};

static int ilproc_init_fs_context(struct fs_context *fc)
{
	fc->ops = &ilproc_context_ops;
	return 0;
}

static struct file_system_type ilproc_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "ilproc",
	.init_fs_context	= ilproc_init_fs_context,
	.kill_sb		= ilproc_kill_sb,
};

int illumos_proc_init(void)
{
	illumos_procfs_ksyms();
	return register_filesystem(&ilproc_fs_type);
}

void illumos_proc_exit(void)
{
	unregister_filesystem(&ilproc_fs_type);
}

MODULE_ALIAS_FS("ilproc");
