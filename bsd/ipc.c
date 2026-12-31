// SPDX-License-Identifier: GPL-2.0
/*
 * System V IPC for the BSDs: shared memory, semaphores and message
 * queues, on Linux's own.
 *
 * The calls, flags (IPC_CREAT, IPC_NOWAIT, SHM_RDONLY, SEM_UNDO,
 * MSG_NOERROR...), struct sembuf and struct msgbuf are the same as
 * Linux's.  What differs is the *ctl calls: the semctl command numbers,
 * SHM_LOCK on NetBSD and OpenBSD, the union semun argument (passed by
 * reference), and the id structures, whose layout depends on the
 * system and on the program's width.  Those are converted through a
 * neutral form (struct bsd_ipc), written or read field by field.
 *
 * Linux's structure is the 64-bit one (struct shmid64_ds...) for a
 * 64-bit task and the compat one for a 32-bit task; the "old" ctl calls
 * (32-bit arm, mips N32, mips n64) want IPC_64 in the command to use
 * it, the direct ones refuse it.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/ipc.h>
#include <linux/shm.h>
#include <uapi/linux/shm.h>
#include <linux/sem.h>
#include <linux/msg.h>
#include <linux/compat.h>
#include <asm/unistd.h>

#include <abiemu/abiemu.h>
#include <abiemu/bsd.h>

enum { BSD_SHM, BSD_SEM, BSD_MSG };

/* every field any of the three systems has */
struct bsd_ipc {
	s64	uid, gid, cuid, cgid, mode, seq, key;
	s64	segsz, nattch, nsems, cbytes, qnum, qbytes;
	s64	pid0, pid1;		/* shm: lpid, cpid; msg: lspid, lrpid */
	s64	t0, t1, t2;		/* shm: a/d/ctime; sem: o/c; msg: s/r/c */
};

#define BSD_IPC_MAX	256

/* a cursor over the program's structure, writing or reading */
struct bsd_pk {
	u8		*b;
	unsigned int	off;
	bool		rd;
	u8		lng, tim, amax;	/* long/pointer size, time_t, alignment */
};

static void pk(struct bsd_pk *p, unsigned int sz, s64 *v)
{
	u8 *q;

	p->off = ALIGN(p->off, min_t(unsigned int, sz, p->amax));
	if (p->off + sz > BSD_IPC_MAX)
		return;
	q = p->b + p->off;
	p->off += sz;
	if (!v)
		return;			/* a pointer or padding: left 0 */
	if (p->rd) {
		switch (sz) {
		case 2: *v = *(u16 *)q; break;
		case 4: *v = *(s32 *)q; break;
		case 8: *v = *(s64 *)q; break;
		}
		return;
	}
	switch (sz) {
	case 2: *(u16 *)q = *v; break;
	case 4: *(u32 *)q = *v; break;
	case 8: *(u64 *)q = *v; break;
	}
}

#define L(p, v)	pk(p, (p)->lng, v)	/* long, size_t, pointer */
#define T(p, v)	pk(p, (p)->tim, v)	/* time_t */

static void bsd_ipc_perm(struct bsd_pk *p, int os, struct bsd_ipc *k)
{
	if (os == BSD_IPC_NETBSD) {
		pk(p, 4, &k->uid); pk(p, 4, &k->gid);
		pk(p, 4, &k->cuid); pk(p, 4, &k->cgid);
	} else {
		pk(p, 4, &k->cuid); pk(p, 4, &k->cgid);
		pk(p, 4, &k->uid); pk(p, 4, &k->gid);
	}
	pk(p, os == BSD_IPC_FREEBSD ? 2 : 4, &k->mode);	/* mode_t */
	pk(p, 2, &k->seq);
	L(p, &k->key);
}

/* the program's struct shmid_ds, semid_ds or msqid_ds; its size */
static unsigned int bsd_ipc_layout(struct bsd_pk *p, int os, int kind,
				   struct bsd_ipc *k)
{
	int i;

	bsd_ipc_perm(p, os, k);
	switch (kind) {
	case BSD_SHM:
		if (os == BSD_IPC_OPENBSD)
			pk(p, 4, &k->segsz);		/* int */
		else
			L(p, &k->segsz);
		pk(p, 4, &k->pid0);
		pk(p, 4, &k->pid1);
		pk(p, os == BSD_IPC_OPENBSD ? 2 : 4, &k->nattch);
		T(p, &k->t0);
		if (os == BSD_IPC_OPENBSD)
			L(p, NULL);			/* __shm_atimensec */
		T(p, &k->t1);
		if (os == BSD_IPC_OPENBSD)
			L(p, NULL);
		T(p, &k->t2);
		if (os == BSD_IPC_OPENBSD)
			L(p, NULL);
		if (os != BSD_IPC_FREEBSD)
			L(p, NULL);			/* internal pointer */
		break;
	case BSD_SEM:
		if (os != BSD_IPC_NETBSD)
			L(p, NULL);			/* sem_base */
		pk(p, 2, &k->nsems);
		T(p, &k->t0);
		if (os == BSD_IPC_OPENBSD)
			L(p, NULL);			/* sem_pad1 */
		T(p, &k->t1);
		if (os == BSD_IPC_OPENBSD)
			for (i = 0; i < 5; i++)
				L(p, NULL);		/* pad2, pad3[4] */
		if (os == BSD_IPC_NETBSD)
			L(p, NULL);			/* _sem_base */
		break;
	case BSD_MSG:
		if (os == BSD_IPC_NETBSD) {
			L(p, &k->qnum);
			L(p, &k->qbytes);
		} else {
			L(p, NULL);			/* first, last */
			L(p, NULL);
			L(p, &k->cbytes);
			L(p, &k->qnum);
			L(p, &k->qbytes);
		}
		pk(p, 4, &k->pid0);
		pk(p, 4, &k->pid1);
		T(p, &k->t0);
		if (os == BSD_IPC_OPENBSD)
			L(p, NULL);
		T(p, &k->t1);
		if (os == BSD_IPC_OPENBSD)
			L(p, NULL);
		T(p, &k->t2);
		if (os == BSD_IPC_OPENBSD)
			for (i = 0; i < 5; i++)
				L(p, NULL);		/* pad3, pad4[4] */
		if (os == BSD_IPC_NETBSD) {
			L(p, NULL);
			L(p, NULL);
			L(p, &k->cbytes);
		}
		break;
	}
	return ALIGN(p->off, p->amax);
}

static void bsd_pk_init(struct abi_ctx *ctx, struct bsd_pk *p, u8 *b, bool rd)
{
	bool w32 = abi_user32(ctx->regs), i386 = abi_bsd_i386(ctx->regs);

	p->b = b;
	p->off = 0;
	p->rd = rd;
	p->lng = w32 ? 4 : 8;
	/* FreeBSD's i386 time_t is 32 bits, every other one 64 */
	p->tim = i386 && !abi_bsd_ops(ctx)->time64_32 ? 4 : 8;
	p->amax = i386 ? 4 : 8;
}

/* copy the neutral form out as the program's structure */
static long bsd_ipc_put(struct abi_ctx *ctx, int kind, void __user *u,
			struct bsd_ipc *k)
{
	struct bsd_pk p;
	unsigned int n;
	u8 *b = kzalloc(BSD_IPC_MAX, GFP_KERNEL);
	long ret = 0;

	if (!b)
		return -ENOMEM;
	bsd_pk_init(ctx, &p, b, false);
	n = bsd_ipc_layout(&p, abi_bsd_ops(ctx)->ipc, kind, k);
	if (copy_to_user(u, b, n))
		ret = -EFAULT;
	kfree(b);
	return ret;
}

static long bsd_ipc_get(struct abi_ctx *ctx, int kind, const void __user *u,
			struct bsd_ipc *k)
{
	struct bsd_pk p;
	unsigned int n;
	u8 *b = kzalloc(BSD_IPC_MAX, GFP_KERNEL);
	long ret = 0;

	if (!b)
		return -ENOMEM;
	/* the size first (a dry run), then the read */
	bsd_pk_init(ctx, &p, b, true);
	n = bsd_ipc_layout(&p, abi_bsd_ops(ctx)->ipc, kind, k);
	memset(k, 0, sizeof(*k));
	if (copy_from_user(b, u, n)) {
		ret = -EFAULT;
	} else {
		bsd_pk_init(ctx, &p, b, true);
		bsd_ipc_layout(&p, abi_bsd_ops(ctx)->ipc, kind, k);
	}
	kfree(b);
	return ret;
}

/* Linux's structures, as the native call reads and writes them */
union bsd_lx64 {
	struct shmid64_ds	shm;
	struct semid64_ds	sem;
	struct msqid64_ds	msg;
};

#ifdef CONFIG_COMPAT
union bsd_lx32 {
	struct compat_shmid64_ds shm;
	struct compat_semid64_ds sem;
	struct compat_msqid64_ds msg;
};
#define BSD_LX_SIZE	max(sizeof(union bsd_lx64), sizeof(union bsd_lx32))
#else
#define BSD_LX_SIZE	sizeof(union bsd_lx64)
#endif

#define BSD_PERM_FROM(k, pm) do {					\
	(k)->uid = (pm).uid; (k)->gid = (pm).gid;			\
	(k)->cuid = (pm).cuid; (k)->cgid = (pm).cgid;			\
	(k)->mode = (pm).mode & 0777; (k)->seq = (pm).seq;		\
	(k)->key = (s32)(pm).key;					\
} while (0)

#define BSD_PERM_TO(pm, k) do {						\
	(pm).uid = (k)->uid; (pm).gid = (k)->gid;			\
	(pm).mode = (k)->mode & 0777;					\
} while (0)

/* the high halves of the 32-bit times: unsigned, 0 for an old program */
#define HI(x)	((s64)(u64)(x) << 32)

static int bsd_lx_get(struct abi_ctx *ctx, int kind, const void __user *u,
		      struct bsd_ipc *k)
{
	memset(k, 0, sizeof(*k));
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs)) {
		union bsd_lx32 c;

		if (copy_from_user(&c, u, sizeof(c)))
			return -EFAULT;
		switch (kind) {
		case BSD_SHM:
			BSD_PERM_FROM(k, c.shm.shm_perm);
			k->segsz = c.shm.shm_segsz;
			k->pid0 = c.shm.shm_lpid;
			k->pid1 = c.shm.shm_cpid;
			k->nattch = c.shm.shm_nattch;
			k->t0 = c.shm.shm_atime | HI(c.shm.shm_atime_high);
			k->t1 = c.shm.shm_dtime | HI(c.shm.shm_dtime_high);
			k->t2 = c.shm.shm_ctime | HI(c.shm.shm_ctime_high);
			break;
		case BSD_SEM:
			BSD_PERM_FROM(k, c.sem.sem_perm);
			k->nsems = c.sem.sem_nsems;
			k->t0 = c.sem.sem_otime | HI(c.sem.sem_otime_high);
			k->t1 = c.sem.sem_ctime | HI(c.sem.sem_ctime_high);
			break;
		case BSD_MSG:
			BSD_PERM_FROM(k, c.msg.msg_perm);
			k->cbytes = c.msg.msg_cbytes;
			k->qnum = c.msg.msg_qnum;
			k->qbytes = c.msg.msg_qbytes;
			k->pid0 = c.msg.msg_lspid;
			k->pid1 = c.msg.msg_lrpid;
			k->t0 = c.msg.msg_stime | HI(c.msg.msg_stime_high);
			k->t1 = c.msg.msg_rtime | HI(c.msg.msg_rtime_high);
			k->t2 = c.msg.msg_ctime | HI(c.msg.msg_ctime_high);
			break;
		}
		return 0;
	}
#endif
	{
		union bsd_lx64 n;

		if (copy_from_user(&n, u, sizeof(n)))
			return -EFAULT;
		switch (kind) {
		case BSD_SHM:
			BSD_PERM_FROM(k, n.shm.shm_perm);
			k->segsz = n.shm.shm_segsz;
			k->pid0 = n.shm.shm_lpid;
			k->pid1 = n.shm.shm_cpid;
			k->nattch = n.shm.shm_nattch;
			k->t0 = n.shm.shm_atime;
			k->t1 = n.shm.shm_dtime;
			k->t2 = n.shm.shm_ctime;
			break;
		case BSD_SEM:
			BSD_PERM_FROM(k, n.sem.sem_perm);
			k->nsems = n.sem.sem_nsems;
			k->t0 = n.sem.sem_otime;
			k->t1 = n.sem.sem_ctime;
			break;
		case BSD_MSG:
			BSD_PERM_FROM(k, n.msg.msg_perm);
			k->cbytes = n.msg.msg_cbytes;
			k->qnum = n.msg.msg_qnum;
			k->qbytes = n.msg.msg_qbytes;
			k->pid0 = n.msg.msg_lspid;
			k->pid1 = n.msg.msg_lrpid;
			k->t0 = n.msg.msg_stime;
			k->t1 = n.msg.msg_rtime;
			k->t2 = n.msg.msg_ctime;
			break;
		}
	}
	return 0;
}

/* IPC_SET: the owner, the mode and a queue's size limit */
static int bsd_lx_put(struct abi_ctx *ctx, int kind, void __user *u,
		      const struct bsd_ipc *k)
{
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs)) {
		union bsd_lx32 c = { };

		switch (kind) {
		case BSD_SHM: BSD_PERM_TO(c.shm.shm_perm, k); break;
		case BSD_SEM: BSD_PERM_TO(c.sem.sem_perm, k); break;
		case BSD_MSG:
			BSD_PERM_TO(c.msg.msg_perm, k);
			c.msg.msg_qbytes = k->qbytes;
			break;
		}
		return copy_to_user(u, &c, sizeof(c)) ? -EFAULT : 0;
	}
#endif
	{
		union bsd_lx64 n = { };

		switch (kind) {
		case BSD_SHM: BSD_PERM_TO(n.shm.shm_perm, k); break;
		case BSD_SEM: BSD_PERM_TO(n.sem.sem_perm, k); break;
		case BSD_MSG:
			BSD_PERM_TO(n.msg.msg_perm, k);
			n.msg.msg_qbytes = k->qbytes;
			break;
		}
		return copy_to_user(u, &n, sizeof(n)) ? -EFAULT : 0;
	}
}

/* the "old" ctl calls want IPC_64 for the 64-bit structures */
static int bsd_ipc64(struct abi_ctx *ctx)
{
#if defined(ABI_ARCH_ARM64)
	return abi_user32(ctx->regs) ? IPC_64 : 0;
#elif defined(ABI_ARCH_MIPS)
	return abi_user32(ctx->regs) && abi_mips_o32() ? 0 : IPC_64;
#else
	return 0;
#endif
}

/* IPC_STAT done: Linux's structure in the gap (priv[0]) -> priv[1] */
static long bsd_ipc_stat_post(struct abi_ctx *ctx, long ret)
{
	struct bsd_ipc k;
	int kind = ctx->priv[2];

	if (ret < 0)
		return ret;
	if (bsd_lx_get(ctx, kind, (void __user *)ctx->priv[0], &k))
		return -EFAULT;
	return bsd_ipc_put(ctx, kind, (void __user *)ctx->priv[1], &k) ?: ret;
}

/*
 * The buffer of an IPC_STAT or IPC_SET: Linux's structure in the gap,
 * filled from the program's for IPC_SET.  Returns the gap address.
 */
static long bsd_ipc_buf(struct abi_ctx *ctx, int kind, int cmd,
			unsigned long ubuf, unsigned long *lbuf)
{
	void __user *g = abi_gap(ctx, BSD_LX_SIZE);
	struct bsd_ipc k;
	long ret;

	if (!g)
		return -EFAULT;
	*lbuf = (unsigned long)g;
	if (cmd == IPC_STAT) {
		ctx->priv[0] = (unsigned long)g;
		ctx->priv[1] = ubuf;
		ctx->priv[2] = kind;
		ctx->post = bsd_ipc_stat_post;
		return 0;
	}
	ret = bsd_ipc_get(ctx, kind, (const void __user *)ubuf, &k);
	return ret ?: bsd_lx_put(ctx, kind, g, &k);
}

/* shmget(key, size, flags), shmat(id, addr, flags), shmdt(addr) */
long bsd_sys_shmget(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_shmget, (s32)ctx->args[0], ctx->args[1],
			   ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_shmget);

long bsd_sys_shmat(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_shmat, ctx->args[0], ctx->args[1],
			   ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_shmat);

long bsd_sys_shmdt(struct abi_ctx *ctx)
{
	return abi_native1(ctx, __NR_shmdt, ctx->args[0]);
}
EXPORT_SYMBOL_GPL(bsd_sys_shmdt);

/* shmctl(id, cmd, buf) */
long bsd_sys_shmctl(struct abi_ctx *ctx)
{
	int cmd = ctx->args[1];
	unsigned long buf = 0;
	long ret;

	switch (cmd) {
	case IPC_RMID:
		break;
	case IPC_SET:
	case IPC_STAT:
		ret = bsd_ipc_buf(ctx, BSD_SHM, cmd, ctx->args[2], &buf);
		if (ret)
			return ret;
		break;
	case 3:			/* NetBSD's and OpenBSD's SHM_LOCK, UNLOCK */
	case 4:
		if (abi_bsd_ops(ctx)->ipc == BSD_IPC_FREEBSD)
			return -EINVAL;	/* FreeBSD's IPC_INFO, ... */
		cmd = cmd == 3 ? SHM_LOCK : SHM_UNLOCK;
		break;
	case SHM_LOCK:		/* FreeBSD's */
	case SHM_UNLOCK:
		if (abi_bsd_ops(ctx)->ipc == BSD_IPC_FREEBSD)
			break;
		fallthrough;
	default:
		return -EINVAL;
	}
	return abi_native3(ctx, __NR_shmctl, ctx->args[0], cmd | bsd_ipc64(ctx),
			   buf);
}
EXPORT_SYMBOL_GPL(bsd_sys_shmctl);

/* semget(key, nsems, flags), semop(id, sops, nsops) */
long bsd_sys_semget(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_semget, (s32)ctx->args[0], ctx->args[1],
			   ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_semget);

long bsd_sys_semop(struct abi_ctx *ctx)
{
	/* semtimedop without a timeout; a 32-bit task's semtimedop_time64 */
	if (abi_user32(ctx->regs))
		return abi_native4(ctx, ABI_NR_COMPAT + 420, ctx->args[0],
				   ctx->args[1], ctx->args[2], 0);
	return abi_native4(ctx, __NR_semtimedop, ctx->args[0], ctx->args[1],
			   ctx->args[2], 0);
}
EXPORT_SYMBOL_GPL(bsd_sys_semop);

/* semctl(id, num, cmd, union semun *arg): BSD GETNCNT..SETALL -> Linux */
static const u8 bsd_semcmd[] = {
	[3] = GETNCNT, [4] = GETPID, [5] = GETVAL, [6] = GETALL,
	[7] = GETZCNT, [8] = SETVAL, [9] = SETALL,
};

long bsd_sys_semctl(struct abi_ctx *ctx)
{
	int cmd = ctx->args[2];
	void __user *ua = (void __user *)ctx->args[3];
	unsigned long arg = 0;
	long ret;

	if (cmd >= 3 && cmd < ARRAY_SIZE(bsd_semcmd))
		cmd = bsd_semcmd[cmd];
	else if (cmd != IPC_RMID && cmd != IPC_SET && cmd != IPC_STAT)
		return -EINVAL;
	switch (cmd) {
	case SETVAL: {		/* int val, at the start of the union */
		s32 v;

		if (get_user(v, (s32 __user *)ua))
			return -EFAULT;
		arg = (u32)v;
		/* a 64-bit big-endian kernel takes it from the union's
		 * memory image: the upper half */
		if (IS_ENABLED(CONFIG_64BIT) && IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) &&
		    !abi_user32(ctx->regs))
			arg <<= 32;
		break;
	}
	case GETALL:		/* unsigned short *array */
	case SETALL:
	case IPC_STAT:		/* struct semid_ds *buf */
	case IPC_SET:
		if (abi_user32(ctx->regs)) {
			u32 v;

			if (get_user(v, (u32 __user *)ua))
				return -EFAULT;
			arg = v;
		} else if (get_user(arg, (unsigned long __user *)ua)) {
			return -EFAULT;
		}
		if (cmd == IPC_STAT || cmd == IPC_SET) {
			ret = bsd_ipc_buf(ctx, BSD_SEM, cmd, arg, &arg);
			if (ret)
				return ret;
		}
		break;
	}
	return abi_native4(ctx, __NR_semctl, ctx->args[0], ctx->args[1],
			   cmd | bsd_ipc64(ctx), arg);
}
EXPORT_SYMBOL_GPL(bsd_sys_semctl);

/* msgget(key, flags), msgsnd(id, msgp, size, flags),
 * msgrcv(id, msgp, size, type, flags) */
long bsd_sys_msgget(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_msgget, (s32)ctx->args[0], ctx->args[1]);
}
EXPORT_SYMBOL_GPL(bsd_sys_msgget);

long bsd_sys_msgsnd(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_msgsnd, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[3]);
}
EXPORT_SYMBOL_GPL(bsd_sys_msgsnd);

long bsd_sys_msgrcv(struct abi_ctx *ctx)
{
	return abi_native5(ctx, __NR_msgrcv, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[3], ctx->args[4]);
}
EXPORT_SYMBOL_GPL(bsd_sys_msgrcv);

/* msgctl(id, cmd, buf) */
long bsd_sys_msgctl(struct abi_ctx *ctx)
{
	int cmd = ctx->args[1];
	unsigned long buf = 0;
	long ret;

	if (cmd == IPC_SET || cmd == IPC_STAT) {
		ret = bsd_ipc_buf(ctx, BSD_MSG, cmd, ctx->args[2], &buf);
		if (ret)
			return ret;
	} else if (cmd != IPC_RMID) {
		return -EINVAL;
	}
	return abi_native3(ctx, __NR_msgctl, ctx->args[0], cmd | bsd_ipc64(ctx),
			   buf);
}
EXPORT_SYMBOL_GPL(bsd_sys_msgctl);
