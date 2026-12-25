// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - privileges and zones, as far as libc needs them
 *
 * libc's credential functions (ucred_*, door_ucred(), getpeerucred(),
 * priv_*) start by asking privsys(PRIVSYS_GETIMPLINFO) for the
 * privilege names and set sizes, and zone_getattr(ZONE_ATTR_PRIVSET)
 * for the zone's set; without them ucred_size() dereferences NULL.
 * Here: illumos' 85 privileges, every process in the global zone, root
 * holding all privileges and others the basic set.  Changing one's
 * privileges succeeds without effect.
 */
#include <linux/cred.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/net.h>
#include <linux/uaccess.h>
#include <net/sock.h>
#include "illumos.h"

#define PRIVSYS_SETPPRIV	0
#define PRIVSYS_GETPPRIV	1
#define PRIVSYS_GETIMPLINFO	2
#define PRIVSYS_SETPFLAGS	3
#define PRIVSYS_GETPFLAGS	4
#define PRIVSYS_ISSETUGID	5

#define PRIV_INFO_SETNAMES	1
#define PRIV_INFO_PRIVNAMES	2
#define PRIV_INFO_BASICPRIVS	3
#define PRIV_INFO_FLAGS		4

#define PRIV_LIMIT		3
#define PRIV_SETSIZE		3	/* 32 bit chunks: 96 >= 85 */

#define ZONE_GETATTR		2
#define ZONE_LIST		4
#define ZONE_LOOKUP		6
#define ZONE_ATTR_NAME		2
#define ZONE_ATTR_PRIVSET	4

/* from illumos' uts/common/os/priv_defs, in its order (the numbers) */
static const struct { const char *name; bool basic; } privs[] = {
	{ "contract_event", 0 },
	{ "contract_identity", 0 },
	{ "contract_observer", 0 },
	{ "cpc_cpu", 0 },
	{ "dtrace_kernel", 0 },
	{ "dtrace_proc", 0 },
	{ "dtrace_user", 0 },
	{ "file_chown", 0 },
	{ "file_chown_self", 0 },
	{ "file_dac_execute", 0 },
	{ "file_dac_read", 0 },
	{ "file_dac_search", 0 },
	{ "file_dac_write", 0 },
	{ "file_downgrade_sl", 0 },
	{ "file_flag_set", 0 },
	{ "file_link_any", 1 },
	{ "file_owner", 0 },
	{ "file_read", 1 },
	{ "file_setid", 0 },
	{ "file_upgrade_sl", 0 },
	{ "file_write", 1 },
	{ "graphics_access", 0 },
	{ "graphics_map", 0 },
	{ "ipc_dac_read", 0 },
	{ "ipc_dac_write", 0 },
	{ "ipc_owner", 0 },
	{ "net_access", 1 },
	{ "net_bindmlp", 0 },
	{ "net_icmpaccess", 0 },
	{ "net_mac_aware", 0 },
	{ "net_mac_implicit", 0 },
	{ "net_observability", 0 },
	{ "net_privaddr", 0 },
	{ "net_rawaccess", 0 },
	{ "proc_audit", 0 },
	{ "proc_chroot", 0 },
	{ "proc_clock_highres", 0 },
	{ "proc_exec", 1 },
	{ "proc_fork", 1 },
	{ "proc_info", 1 },
	{ "proc_lock_memory", 0 },
	{ "proc_meminfo", 0 },
	{ "proc_owner", 0 },
	{ "proc_prioup", 0 },
	{ "proc_priocntl", 0 },
	{ "proc_secflags", 1 },
	{ "proc_session", 1 },
	{ "proc_setid", 0 },
	{ "proc_taskid", 0 },
	{ "proc_zone", 0 },
	{ "sys_acct", 0 },
	{ "sys_admin", 0 },
	{ "sys_audit", 0 },
	{ "sys_config", 0 },
	{ "sys_devices", 0 },
	{ "sys_ipc_config", 0 },
	{ "sys_linkdir", 0 },
	{ "sys_mount", 0 },
	{ "sys_iptun_config", 0 },
	{ "sys_dl_config", 0 },
	{ "sys_ip_config", 0 },
	{ "sys_net_config", 0 },
	{ "sys_nfs", 0 },
	{ "sys_ppp_config", 0 },
	{ "sys_res_bind", 0 },
	{ "sys_res_config", 0 },
	{ "sys_resource", 0 },
	{ "sys_smb", 0 },
	{ "sys_suser_compat", 0 },
	{ "sys_time", 0 },
	{ "sys_trans_label", 0 },
	{ "virt_manage", 0 },
	{ "win_colormap", 0 },
	{ "win_config", 0 },
	{ "win_dac_read", 0 },
	{ "win_dac_write", 0 },
	{ "win_devices", 0 },
	{ "win_dga", 0 },
	{ "win_downgrade_sl", 0 },
	{ "win_fontpath", 0 },
	{ "win_mac_read", 0 },
	{ "win_mac_write", 0 },
	{ "win_selection", 0 },
	{ "win_upgrade_sl", 0 },
	{ "xvm_control", 0 },
};

static const char setnames[] = "Effective\0Inheritable\0Permitted\0Limit";

static_assert(ILLUMOS_PRPRIV_SIZE == 12 + 16 * PRIV_SETSIZE + 12);

struct priv_impl_info {
	u32 headersize, flags, nsets, setsize, max, infosize, globalinfosize;
};

static void set_add(u32 *set, unsigned int p)
{
	set[p / 32] |= 1U << (31 - p % 32);
}

static void set_fill(u32 *set, bool all)
{
	unsigned int i;

	memset(set, 0, 4 * PRIV_SETSIZE);
	for (i = 0; i < ARRAY_SIZE(privs); i++)
		if (all || privs[i].basic)
			set_add(set, i);
}

/* a names item: type, size, count, NUL separated names, 4 byte padded */
static size_t put_names(u8 *p, u32 type, const char *const *v, unsigned int n)
{
	size_t len = 12, i;

	for (i = 0; i < n; i++) {
		size_t l = strlen(v[i]) + 1;

		if (p)
			memcpy(p + len, v[i], l);
		len += l;
	}
	len = ALIGN(len, 4);
	if (p) {
		((u32 *)p)[0] = type;
		((u32 *)p)[1] = len;
		((u32 *)p)[2] = n;
	}
	return len;
}

/* the priv_impl_info_t and its global items; returns the size */
static size_t implinfo(u8 *p)
{
	const char *sn[4], *pn[ARRAY_SIZE(privs)];
	const char *s = setnames;
	size_t len = sizeof(struct priv_impl_info);
	unsigned int i;

	for (i = 0; i < 4; i++, s += strlen(s) + 1)
		sn[i] = s;
	for (i = 0; i < ARRAY_SIZE(privs); i++)
		pn[i] = privs[i].name;
	len += put_names(p ? p + len : NULL, PRIV_INFO_SETNAMES, sn, 4);
	len += put_names(p ? p + len : NULL, PRIV_INFO_PRIVNAMES, pn,
			 ARRAY_SIZE(privs));
	if (p) {
		u32 *b = (u32 *)(p + len);

		b[0] = PRIV_INFO_BASICPRIVS;
		b[1] = 8 + 4 * PRIV_SETSIZE;
		set_fill(b + 2, false);
	}
	len += 8 + 4 * PRIV_SETSIZE;
	if (p) {
		struct priv_impl_info *h = (void *)p;

		h->headersize = sizeof(*h);
		h->flags = 0;
		h->nsets = 4;
		h->setsize = PRIV_SETSIZE;
		h->max = ARRAY_SIZE(privs);
		h->infosize = 12;		/* a PRIV_INFO_FLAGS item */
		h->globalinfosize = len - sizeof(*h);
	}
	return len;
}

/*
 * /proc/N/priv: a prpriv_t (nsets, setsize, infosize), the Effective,
 * Inheritable, Permitted and Limit sets, then a PRIV_INFO_FLAGS item.
 * As privsys() reports them: root holds every privilege, others the
 * basic set.
 */
static size_t fill_prpriv(void *buf, bool root)
{
	u32 *p = buf, *set = p + 3;
	int i;

	p[0] = 4;
	p[1] = PRIV_SETSIZE;
	p[2] = 12;
	for (i = 0; i < 4; i++)
		set_fill(set + i * PRIV_SETSIZE, i == 3 || root);
	set += 4 * PRIV_SETSIZE;
	set[0] = PRIV_INFO_FLAGS;
	set[1] = 12;
	set[2] = 0;
	return ILLUMOS_PRPRIV_SIZE;
}

size_t illumos_fill_prpriv(struct task_struct *t, void *buf)
{
	bool root;

	rcu_read_lock();
	root = uid_eq(__task_cred(t)->euid, GLOBAL_ROOT_UID);
	rcu_read_unlock();
	return fill_prpriv(buf, root);
}

/*
 * ucredsys(): ucred_get(pid) and getpeerucred(fd).  A ucred_t is a
 * header with offsets to a prpriv_t and a prcred_t (with its groups,
 * last since it varies); no audit information or label (offset 0).
 */
#define UCREDSYS_UCREDGET	0
#define UCREDSYS_GETPEERUCRED	1
#define IL_NGROUPS_MAX		256	/* sysconfig()'s ngroups_max */

struct il_ucred {
	u32	uc_size, uc_credoff, uc_privoff;
	s32	uc_pid;
	u32	uc_audoff;
	s32	uc_zoneid, uc_projid;
	u32	uc_labeloff;
};

static long put_ucred(void __user *u, const struct cred *c, pid_t pid)
{
	struct user_namespace *ns = current_user_ns();
	struct group_info *gi = c->group_info;
	unsigned int ng = min_t(unsigned int, gi->ngroups, IL_NGROUPS_MAX), i;
	size_t credoff = sizeof(struct il_ucred) + ILLUMOS_PRPRIV_SIZE;
	size_t len = credoff + 4 * (7 + max(ng, 1U));
	struct il_ucred *uc;
	long err = 0;
	u32 *cr;

	/* no size from the caller (libproc's Psyscall() passes none): libc
	 * makes room for UCRED_SIZE, ngroups_max groups and more */
	uc = kzalloc(len, GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	uc->uc_size = len;
	uc->uc_privoff = sizeof(*uc);
	uc->uc_credoff = credoff;
	uc->uc_pid = pid;
	fill_prpriv(uc + 1, uid_eq(c->euid, GLOBAL_ROOT_UID));
	cr = (u32 *)((char *)uc + credoff);
	cr[0] = from_kuid_munged(ns, c->euid);
	cr[1] = from_kuid_munged(ns, c->uid);
	cr[2] = from_kuid_munged(ns, c->suid);
	cr[3] = from_kgid_munged(ns, c->egid);
	cr[4] = from_kgid_munged(ns, c->gid);
	cr[5] = from_kgid_munged(ns, c->sgid);
	cr[6] = ng;
	for (i = 0; i < ng; i++)
		cr[7 + i] = from_kgid_munged(ns, gi->gid[i]);
	if (copy_to_user(u, uc, len))
		err = -EFAULT;
	kfree(uc);
	return err;
}

/* the credentials of the process at the other end of socket @fd */
static long peer_ucred(int fd, void __user *u)
{
	const struct cred *c = NULL;
	struct socket *sock;
	struct file *f = fget(fd);
	pid_t pid = -1;
	long err;

	if (!f)
		return -EBADF;
	sock = sock_from_file(f);
	if (!sock || !sock->sk) {
		fput(f);
		return -ENOTSUPP;	/* a plain pipe or file has no peer */
	}
	spin_lock(&sock->sk->sk_peer_lock);
	if (sock->sk->sk_peer_cred) {
		c = get_cred(sock->sk->sk_peer_cred);
		pid = pid_vnr(sock->sk->sk_peer_pid);
	}
	spin_unlock(&sock->sk->sk_peer_lock);
	fput(f);
	if (!c)
		return -ENOTCONN;
	err = put_ucred(u, c, pid);
	put_cred(c);
	return err;
}

long il_ucredsys(struct abi_ctx *ctx)
{
	void __user *u = (void __user *)ctx->args[2];
	struct task_struct *t;
	const struct cred *c;
	pid_t pid = ctx->args[1];
	long err;

	switch (ctx->args[0]) {
	case UCREDSYS_UCREDGET:
		if (pid == -1)		/* P_MYID */
			pid = task_tgid_vnr(current);
		{
			struct pid *p = find_get_pid(pid);

			t = p ? get_pid_task(p, PIDTYPE_TGID) : NULL;
			put_pid(p);
		}
		if (!t)
			return -ESRCH;
		c = get_task_cred(t);
		put_task_struct(t);
		err = put_ucred(u, c, pid);
		put_cred(c);
		return err;
	case UCREDSYS_GETPEERUCRED:
		return peer_ucred(pid, u);
	}
	return -EINVAL;
}

/* privsys(code, op, type, buf, bufsize, itype) */
long il_privsys(struct abi_ctx *ctx)
{
	void __user *buf = (void __user *)ctx->args[3];
	size_t n = ctx->args[4];

	switch (ctx->args[0]) {
	case PRIVSYS_GETIMPLINFO: {
		size_t len = implinfo(NULL);
		u8 *p = kzalloc(len, GFP_KERNEL);
		long err = 0;

		if (!p)
			return -ENOMEM;
		implinfo(p);
		if (copy_to_user(buf, p, min(n, len)))
			err = -EFAULT;
		kfree(p);
		return err;
	}
	case PRIVSYS_GETPPRIV: {
		u32 set[PRIV_SETSIZE];

		if (ctx->args[2] > PRIV_LIMIT)
			return -EINVAL;
		set_fill(set, ctx->args[2] == PRIV_LIMIT ||
			 uid_eq(current_euid(), GLOBAL_ROOT_UID));
		return copy_to_user(buf, set, min_t(size_t, n, sizeof(set))) ?
		       -EFAULT : 0;
	}
	case PRIVSYS_SETPPRIV:
	case PRIVSYS_SETPFLAGS:
		return 0;
	case PRIVSYS_GETPFLAGS:
	case PRIVSYS_ISSETUGID:
		return 0;
	}
	return -EINVAL;
}

/* zone(cmd, a1, a2, a3, a4): the global zone (id 0) only */
long il_zone(struct abi_ctx *ctx)
{
	void __user *buf = (void __user *)ctx->args[3];
	size_t n = ctx->args[4];

	switch (ctx->args[0]) {
	case ZONE_LOOKUP:
		return 0;
	case ZONE_LIST: {		/* (zoneid_t *list, uint_t *nzones) */
		u32 __user *np = (u32 __user *)ctx->args[2];
		u32 cap;

		if (get_user(cap, np))
			return -EFAULT;
		if (cap && ctx->args[1] &&
		    put_user(0, (s32 __user *)ctx->args[1]))
			return -EFAULT;
		return put_user(1U, np) ? -EFAULT : 0;
	}
	case ZONE_GETATTR:
		if (ctx->args[1] != 0)
			return -EINVAL;
		if (ctx->args[2] == ZONE_ATTR_PRIVSET) {
			u32 set[PRIV_SETSIZE];

			set_fill(set, true);
			if (n < sizeof(set))
				return -EINVAL;
			return copy_to_user(buf, set, sizeof(set)) ? -EFAULT
								   : sizeof(set);
		}
		if (ctx->args[2] == ZONE_ATTR_NAME) {
			if (n < 7)
				return -EINVAL;
			return copy_to_user(buf, "global", 7) ? -EFAULT : 7;
		}
		return -EINVAL;
	}
	return -EINVAL;
}
