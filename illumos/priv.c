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
size_t illumos_fill_prpriv(struct task_struct *t, void *buf)
{
	u32 *p = buf, *set = p + 3;
	bool root;
	int i;

	rcu_read_lock();
	root = uid_eq(__task_cred(t)->euid, GLOBAL_ROOT_UID);
	rcu_read_unlock();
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
