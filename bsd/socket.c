// SPDX-License-Identifier: GPL-2.0
/*
 * abi_bsd - sockets
 *
 * FreeBSD, NetBSD and OpenBSD still use the 4.4BSD socket interface:
 *
 *  - struct sockaddr starts with a length byte and an 8 bit family;
 *    AF_INET6 differs between the systems (FreeBSD 28, the others 24)
 *  - SOL_SOCKET is 0xffff and the SO_* numbers are bit values
 *  - struct msghdr and struct cmsghdr use 32 bit lengths
 *  - the MSG_* flags are numbered differently
 *
 * Every call is converted and handed to the native one.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/socket.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/un.h>
#include <linux/tcp.h>
#include <linux/fcntl.h>
#include <linux/slab.h>
#include <linux/time.h>
#include <asm/unistd.h>

#include <abiemu/bsd.h>

#define BSD_AF_INET6_FREEBSD	28
#define BSD_SOL_SOCKET		0xffff
#define BSD_MAXSOCKADDR		255

static int bsd_af_to_linux(struct abi_ctx *ctx, int af)
{
	if (af == abi_bsd_ops(ctx)->af_inet6)
		return AF_INET6;
	switch (af) {
	case 0:	return AF_UNSPEC;
	case 1:	return AF_UNIX;
	case 2:	return AF_INET;
	case 17: return -1;		/* AF_ROUTE: none here */
	}
	return -1;
}

static int bsd_af_from_linux(struct abi_ctx *ctx, int af)
{
	switch (af) {
	case AF_UNIX:	return 1;
	case AF_INET:	return 2;
	case AF_INET6:	return abi_bsd_ops(ctx)->af_inet6;
	}
	return af;
}

/*
 * Socket addresses
 */

/* BSD sockaddr in user memory -> Linux sockaddr in the stack gap */
static void __user *bsd_sa_in(struct abi_ctx *ctx, unsigned long uaddr,
			      unsigned int len, int *llen)
{
	struct sockaddr_storage ss = { };
	u8 buf[BSD_MAXSOCKADDR + 1] = { };
	void __user *g;
	int af;

	if (!uaddr || len < 2)
		return ERR_PTR(-EINVAL);
	len = min(len, (unsigned int)BSD_MAXSOCKADDR);
	if (copy_from_user(buf, (void __user *)uaddr, len))
		return ERR_PTR(-EFAULT);
	af = bsd_af_to_linux(ctx, buf[1]);
	if (af < 0)
		return ERR_PTR(-EAFNOSUPPORT);
	ss.ss_family = af;
	/* everything after the first two bytes has the same layout */
	memcpy((u8 *)&ss + 2, buf + 2, min_t(size_t, len, sizeof(ss)) - 2);
	*llen = len;
	if (af == AF_UNIX) {
		/* BSD does not count the trailing NUL; Linux likes it */
		*llen = min_t(int, len + 1, sizeof(struct sockaddr_un));
	}
	g = abi_gap(ctx, sizeof(ss));
	if (copy_to_user(g, &ss, sizeof(ss)))
		return ERR_PTR(-EFAULT);
	return g;
}

/*
 * The kernel stored a Linux sockaddr of llen bytes at @lsa; give it to
 * the program at @uaddr with its length at @ulenp (as BSD would).
 */
static int bsd_sa_out(struct abi_ctx *ctx, void __user *lsa, int llen,
		      unsigned long uaddr, unsigned long ulenp)
{
	struct sockaddr_storage ss = { };
	u8 out[sizeof(ss)];
	u32 ulen;
	int blen;

	if (!uaddr || !ulenp)
		return 0;
	if (get_user(ulen, (u32 __user *)ulenp))
		return -EFAULT;
	llen = clamp_t(int, llen, 0, sizeof(ss));
	if (llen && copy_from_user(&ss, lsa, llen))
		return -EFAULT;
	memcpy(out, &ss, sizeof(ss));
	blen = llen;
	if (ss.ss_family == AF_UNIX && llen > 2) {
		/* the length BSD reports: up to and without the NUL */
		blen = 2 + strnlen((char *)&ss + 2, llen - 2);
	}
	blen = min(blen, BSD_MAXSOCKADDR);
	out[0] = blen;
	out[1] = bsd_af_from_linux(ctx, ss.ss_family);
	if (copy_to_user((void __user *)uaddr, out, min_t(u32, ulen, blen)) ||
	    put_user((u32)blen, (u32 __user *)ulenp))
		return -EFAULT;
	return 0;
}

/* gap space for a sockaddr the kernel fills in, and its length */
static void bsd_sa_gap(struct abi_ctx *ctx)
{
	int __user *glen = abi_gap(ctx, sizeof(int));
	void __user *gsa = abi_gap(ctx, sizeof(struct sockaddr_storage));

	put_user((int)sizeof(struct sockaddr_storage), glen);
	ctx->priv[0] = (unsigned long)gsa;
	ctx->priv[1] = (unsigned long)glen;
}

static long bsd_sa_post(struct abi_ctx *ctx, long ret, unsigned long uaddr,
			unsigned long ulenp)
{
	int llen;

	if (abi_is_error(ret) || !uaddr)
		return ret;
	if (get_user(llen, (int __user *)ctx->priv[1]))
		return -EFAULT;
	return bsd_sa_out(ctx, (void __user *)ctx->priv[0], llen, uaddr, ulenp) ?:
	       ret;
}

/*
 * socket(), socketpair()
 */
static int bsd_socket_type(struct abi_ctx *ctx, unsigned int type)
{
	const struct abi_bsd_ops *ops = abi_bsd_ops(ctx);
	int t = type & ~(ops->sock_cloexec | ops->sock_nonblock);

	t &= 0xff;		/* drop NetBSD SOCK_NOSIGPIPE, OpenBSD SOCK_DNS... */
	if (type & ops->sock_cloexec)
		t |= SOCK_CLOEXEC;
	if (type & ops->sock_nonblock)
		t |= SOCK_NONBLOCK;
	return t;
}

long bsd_sys_socket(struct abi_ctx *ctx)
{
	int af = bsd_af_to_linux(ctx, ctx->args[0]);

	if (af < 0)
		return -EAFNOSUPPORT;
	return abi_native3(ctx, __NR_socket, af,
			   bsd_socket_type(ctx, ctx->args[1]), ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_socket);

long bsd_sys_socketpair(struct abi_ctx *ctx)
{
	int af = bsd_af_to_linux(ctx, ctx->args[0]);

	if (af < 0)
		return -EAFNOSUPPORT;
	return abi_native4(ctx, __NR_socketpair, af,
			   bsd_socket_type(ctx, ctx->args[1]), ctx->args[2],
			   ctx->args[3]);
}
EXPORT_SYMBOL_GPL(bsd_sys_socketpair);

/*
 * connect(), bind(), listen(), shutdown()
 */
long bsd_sys_connect(struct abi_ctx *ctx)
{
	int llen;
	void __user *sa = bsd_sa_in(ctx, ctx->args[1], ctx->args[2], &llen);

	if (IS_ERR(sa))
		return PTR_ERR(sa);
	return abi_native3(ctx, __NR_connect, ctx->args[0], (unsigned long)sa,
			   llen);
}
EXPORT_SYMBOL_GPL(bsd_sys_connect);

long bsd_sys_bind(struct abi_ctx *ctx)
{
	int llen;
	void __user *sa = bsd_sa_in(ctx, ctx->args[1], ctx->args[2], &llen);

	if (IS_ERR(sa))
		return PTR_ERR(sa);
	return abi_native3(ctx, __NR_bind, ctx->args[0], (unsigned long)sa,
			   llen);
}
EXPORT_SYMBOL_GPL(bsd_sys_bind);

long bsd_sys_listen(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_listen, ctx->args[0], ctx->args[1]);
}
EXPORT_SYMBOL_GPL(bsd_sys_listen);

long bsd_sys_shutdown(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_shutdown, ctx->args[0], ctx->args[1]);
}
EXPORT_SYMBOL_GPL(bsd_sys_shutdown);

/*
 * accept(), accept4(), getsockname(), getpeername()
 */
static long bsd_accept_post(struct abi_ctx *ctx, long ret)
{
	return bsd_sa_post(ctx, ret, ctx->args[1], ctx->args[2]);
}

long bsd_sys_accept(struct abi_ctx *ctx)
{
	bsd_sa_gap(ctx);
	ctx->post = bsd_accept_post;
	return abi_native4(ctx, __NR_accept4, ctx->args[0], ctx->priv[0],
			   ctx->priv[1], 0);
}
EXPORT_SYMBOL_GPL(bsd_sys_accept);

/* accept4(fd, addr, len, flags); NetBSD's paccept has a mask in between */
long bsd_sys_accept4(struct abi_ctx *ctx)
{
	const struct abi_bsd_ops *ops = abi_bsd_ops(ctx);
	unsigned int flags = ctx->args[3], lflags = 0;

	if (flags & ops->sock_cloexec)
		lflags |= SOCK_CLOEXEC;
	if (flags & ops->sock_nonblock)
		lflags |= SOCK_NONBLOCK;
	bsd_sa_gap(ctx);
	ctx->post = bsd_accept_post;
	return abi_native4(ctx, __NR_accept4, ctx->args[0], ctx->priv[0],
			   ctx->priv[1], lflags);
}
EXPORT_SYMBOL_GPL(bsd_sys_accept4);

/* NetBSD paccept(fd, name, anamelen, const sigset_t *mask, flags) */
long bsd_sys_paccept(struct abi_ctx *ctx)
{
	ctx->args[3] = ctx->args[4];
	return bsd_sys_accept4(ctx);
}
EXPORT_SYMBOL_GPL(bsd_sys_paccept);

long bsd_sys_getsockname(struct abi_ctx *ctx)
{
	bsd_sa_gap(ctx);
	ctx->post = bsd_accept_post;
	return abi_native3(ctx, __NR_getsockname, ctx->args[0], ctx->priv[0],
			   ctx->priv[1]);
}
EXPORT_SYMBOL_GPL(bsd_sys_getsockname);

long bsd_sys_getpeername(struct abi_ctx *ctx)
{
	bsd_sa_gap(ctx);
	ctx->post = bsd_accept_post;
	return abi_native3(ctx, __NR_getpeername, ctx->args[0], ctx->priv[0],
			   ctx->priv[1]);
}
EXPORT_SYMBOL_GPL(bsd_sys_getpeername);

/*
 * Message flags
 */
static unsigned int bsd_msgflags(struct abi_ctx *ctx, unsigned int f, bool in)
{
	static const struct { unsigned int bsd, lx; } map[] = {
		{ 0x01, MSG_OOB }, { 0x02, MSG_PEEK }, { 0x04, MSG_DONTROUTE },
		{ 0x08, MSG_EOR }, { 0x10, MSG_TRUNC }, { 0x20, MSG_CTRUNC },
		{ 0x40, MSG_WAITALL }, { 0x80, MSG_DONTWAIT },
	};
	unsigned int out = 0, nosig = abi_bsd_ops(ctx)->msg_nosignal;
	int i;

	for (i = 0; i < ARRAY_SIZE(map); i++)
		if (f & (in ? map[i].bsd : map[i].lx))
			out |= in ? map[i].lx : map[i].bsd;
	if (in && (f & nosig))
		out |= MSG_NOSIGNAL;
	return out;
}

/* sendto(fd, buf, len, flags, to, tolen) */
long bsd_sys_sendto(struct abi_ctx *ctx)
{
	void __user *sa = NULL;
	int llen = 0;

	if (ctx->args[4]) {
		sa = bsd_sa_in(ctx, ctx->args[4], ctx->args[5], &llen);
		if (IS_ERR(sa))
			return PTR_ERR(sa);
	}
	return abi_native(ctx, __NR_sendto, ctx->args[0], ctx->args[1],
			  ctx->args[2], bsd_msgflags(ctx, ctx->args[3], true),
			  (unsigned long)sa, llen);
}
EXPORT_SYMBOL_GPL(bsd_sys_sendto);

static long bsd_recvfrom_post(struct abi_ctx *ctx, long ret)
{
	return bsd_sa_post(ctx, ret, ctx->args[4], ctx->args[5]);
}

/* recvfrom(fd, buf, len, flags, from, fromlenaddr) */
long bsd_sys_recvfrom(struct abi_ctx *ctx)
{
	unsigned long gsa = 0, glen = 0;

	if (ctx->args[4]) {
		bsd_sa_gap(ctx);
		gsa = ctx->priv[0];
		glen = ctx->priv[1];
	}
	ctx->post = bsd_recvfrom_post;
	return abi_native(ctx, __NR_recvfrom, ctx->args[0], ctx->args[1],
			  ctx->args[2], bsd_msgflags(ctx, ctx->args[3], true),
			  gsa, glen);
}
EXPORT_SYMBOL_GPL(bsd_sys_recvfrom);

/*
 * sendmsg(), recvmsg()
 *
 *	BSD msghdr: name(8) namelen(4) _ iov(8) iovlen(4) _ control(8)
 *		    controllen(4) flags(4)
 *	BSD cmsghdr: len(4) level(4) type(4), data aligned to 8
 */
struct bsd_msghdr {
	u64	name;
	u32	namelen;
	u64	iov;
	s32	iovlen;
	u64	control;
	u32	controllen;
	s32	flags;
};

struct bsd_cmsghdr {
	u32	len;
	s32	level;
	s32	type;
};

#define BSD_CMSG_ALIGN(n)	ALIGN(n, 8)
#define BSD_CMSG_DATA_OFF	BSD_CMSG_ALIGN(sizeof(struct bsd_cmsghdr))
#define BSD_SCM_RIGHTS		1
#define BSD_SCM_TIMESTAMP	2
#define BSD_SCM_CREDS		3

#define MAXCTL			1024

/* BSD control messages -> Linux, only SCM_RIGHTS is carried over */
static int bsd_cmsg_in(const u8 *in, size_t inlen, u8 *out, size_t *outlen)
{
	size_t i = 0, o = 0;

	while (i + sizeof(struct bsd_cmsghdr) <= inlen) {
		const struct bsd_cmsghdr *b = (const void *)(in + i);
		size_t dlen;
		struct cmsghdr *l;

		if (b->len < sizeof(*b) || i + b->len > inlen)
			return -EINVAL;
		dlen = b->len - BSD_CMSG_DATA_OFF;
		if (b->level == BSD_SOL_SOCKET && b->type == BSD_SCM_RIGHTS &&
		    b->len >= BSD_CMSG_DATA_OFF) {
			if (o + CMSG_SPACE(dlen) > MAXCTL)
				return -EINVAL;
			l = (struct cmsghdr *)(out + o);
			l->cmsg_len = CMSG_LEN(dlen);
			l->cmsg_level = SOL_SOCKET;
			l->cmsg_type = SCM_RIGHTS;
			memcpy(CMSG_DATA(l), in + i + BSD_CMSG_DATA_OFF, dlen);
			o += CMSG_SPACE(dlen);
		}
		i += BSD_CMSG_ALIGN(b->len);
	}
	*outlen = o;
	return 0;
}

static int bsd_cmsg_out(const u8 *in, size_t inlen, u8 *out, size_t room,
			size_t *outlen, bool *trunc)
{
	size_t i = 0, o = 0;

	while (i + sizeof(struct cmsghdr) <= inlen) {
		const struct cmsghdr *l = (const void *)(in + i);
		size_t dlen = l->cmsg_len - CMSG_LEN(0);
		struct bsd_cmsghdr *b;

		if (l->cmsg_len < sizeof(*l) || i + l->cmsg_len > inlen)
			break;
		if (l->cmsg_level == SOL_SOCKET && l->cmsg_type == SCM_RIGHTS) {
			if (o + BSD_CMSG_DATA_OFF + dlen > room) {
				*trunc = true;
				break;
			}
			b = (struct bsd_cmsghdr *)(out + o);
			b->len = BSD_CMSG_DATA_OFF + dlen;
			b->level = BSD_SOL_SOCKET;
			b->type = BSD_SCM_RIGHTS;
			memcpy(out + o + BSD_CMSG_DATA_OFF, CMSG_DATA(l), dlen);
			o += BSD_CMSG_ALIGN(b->len);
		}
		i += CMSG_ALIGN(l->cmsg_len);
	}
	*outlen = min(o, room);
	return 0;
}

/* Build a Linux msghdr in the gap from the BSD one at @umsg. */
static long bsd_msg_in(struct abi_ctx *ctx, unsigned long umsg, bool send,
		       struct bsd_msghdr *bm)
{
	struct user_msghdr lm = { };
	struct user_msghdr __user *glm;
	u8 *ctl = NULL, *lctl = NULL;
	size_t lctllen = 0;
	long err;

	if (copy_from_user(bm, (void __user *)umsg, sizeof(*bm)))
		return -EFAULT;
	lm.msg_iov = (void __user *)bm->iov;
	lm.msg_iovlen = bm->iovlen;

	if (bm->name) {
		if (send) {
			int llen;
			void __user *sa = bsd_sa_in(ctx, bm->name, bm->namelen, &llen);

			if (IS_ERR(sa))
				return PTR_ERR(sa);
			lm.msg_name = sa;
			lm.msg_namelen = llen;
		} else {
			lm.msg_name = abi_gap(ctx, sizeof(struct sockaddr_storage));
			lm.msg_namelen = sizeof(struct sockaddr_storage);
		}
	}
	if (bm->control && bm->controllen) {
		size_t n = min_t(size_t, bm->controllen, MAXCTL);

		lctl = kzalloc(MAXCTL, GFP_KERNEL);
		if (!lctl)
			return -ENOMEM;
		err = 0;
		if (send) {
			ctl = memdup_user((void __user *)bm->control, n);
			if (IS_ERR(ctl)) {
				err = PTR_ERR(ctl);
				ctl = NULL;
			} else {
				err = bsd_cmsg_in(ctl, n, lctl, &lctllen);
			}
		} else {
			lctllen = MAXCTL;	/* room for converted fds */
		}
		if (!err && lctllen) {
			lm.msg_control = abi_gap(ctx, lctllen);
			lm.msg_controllen = lctllen;
			if (send && copy_to_user(lm.msg_control, lctl, lctllen))
				err = -EFAULT;
		}
		kfree(ctl);
		kfree(lctl);
		if (err)
			return err;
	}
	glm = abi_gap(ctx, sizeof(lm));
	if (copy_to_user(glm, &lm, sizeof(lm)))
		return -EFAULT;
	ctx->priv[2] = (unsigned long)glm;
	return 0;
}

long bsd_sys_sendmsg(struct abi_ctx *ctx)
{
	struct bsd_msghdr bm;
	long err = bsd_msg_in(ctx, ctx->args[1], true, &bm);

	if (err)
		return err;
	return abi_native3(ctx, __NR_sendmsg, ctx->args[0], ctx->priv[2],
			   bsd_msgflags(ctx, ctx->args[2], true));
}
EXPORT_SYMBOL_GPL(bsd_sys_sendmsg);

static long bsd_recvmsg_post(struct abi_ctx *ctx, long ret)
{
	struct user_msghdr lm;
	struct bsd_msghdr bm;
	u8 *lctl = NULL, *bctl = NULL;
	bool trunc = false;
	long err;

	if (abi_is_error(ret))
		return ret;
	if (copy_from_user(&lm, (void __user *)ctx->priv[2], sizeof(lm)) ||
	    copy_from_user(&bm, (void __user *)ctx->args[1], sizeof(bm)))
		return -EFAULT;
	if (bm.name && lm.msg_name) {
		u32 __user *ulen = (u32 __user *)(ctx->args[1] +
						  offsetof(struct bsd_msghdr, namelen));

		err = bsd_sa_out(ctx, lm.msg_name, lm.msg_namelen, bm.name,
				 (unsigned long)ulen);
		if (err)
			return err;
		if (!lm.msg_namelen)
			put_user(0U, ulen);
	}
	bm.controllen = 0;
	if (bm.control && lm.msg_control && lm.msg_controllen) {
		size_t blen, room;

		err = -ENOMEM;
		lctl = kmalloc(MAXCTL, GFP_KERNEL);
		bctl = kzalloc(MAXCTL, GFP_KERNEL);
		if (!lctl || !bctl)
			goto out;
		err = -EFAULT;
		if (copy_from_user(lctl, lm.msg_control,
				   min_t(size_t, lm.msg_controllen, MAXCTL)))
			goto out;
		if (get_user(room, (u32 __user *)(ctx->args[1] +
				offsetof(struct bsd_msghdr, controllen))))
			goto out;
		bsd_cmsg_out(lctl, min_t(size_t, lm.msg_controllen, MAXCTL),
			     bctl, min_t(size_t, room, MAXCTL), &blen, &trunc);
		if (copy_to_user((void __user *)bm.control, bctl, blen))
			goto out;
		bm.controllen = blen;
	}
	bm.flags = bsd_msgflags(ctx, lm.msg_flags, false) | (trunc ? 0x20 : 0);
	err = put_user(bm.controllen, (u32 __user *)(ctx->args[1] +
			offsetof(struct bsd_msghdr, controllen))) ||
	      put_user(bm.flags, (s32 __user *)(ctx->args[1] +
			offsetof(struct bsd_msghdr, flags))) ? -EFAULT : ret;
out:
	kfree(lctl);
	kfree(bctl);
	return err;
}

long bsd_sys_recvmsg(struct abi_ctx *ctx)
{
	struct bsd_msghdr bm;
	long err = bsd_msg_in(ctx, ctx->args[1], false, &bm);

	if (err)
		return err;
	ctx->post = bsd_recvmsg_post;
	return abi_native3(ctx, __NR_recvmsg, ctx->args[0], ctx->priv[2],
			   bsd_msgflags(ctx, ctx->args[2], true));
}
EXPORT_SYMBOL_GPL(bsd_sys_recvmsg);

/*
 * Socket options
 */
static const struct { int bsd, lx; } bsd_so[] = {
	{ 0x0001, SO_DEBUG }, { 0x0002, SO_ACCEPTCONN }, { 0x0004, SO_REUSEADDR },
	{ 0x0008, SO_KEEPALIVE }, { 0x0010, SO_DONTROUTE },
	{ 0x0020, SO_BROADCAST }, { 0x0080, SO_LINGER },
	{ 0x0100, SO_OOBINLINE }, { 0x0200, SO_REUSEPORT },
	{ 0x0400, SO_TIMESTAMP_OLD }, { 0x1001, SO_SNDBUF }, { 0x1002, SO_RCVBUF },
	{ 0x1003, SO_SNDLOWAT }, { 0x1004, SO_RCVLOWAT },
	{ 0x1005, SO_SNDTIMEO_OLD }, { 0x1006, SO_RCVTIMEO_OLD },
	{ 0x1007, SO_ERROR }, { 0x1008, SO_TYPE },
};

/* IPPROTO_IP options that are numbered differently */
static const struct { int bsd, lx; } bsd_ipo[] = {
	{ 1, IP_OPTIONS }, { 2, IP_HDRINCL }, { 3, IP_TOS }, { 4, IP_TTL },
	{ 9, IP_MULTICAST_IF }, { 10, IP_MULTICAST_TTL },
	{ 11, IP_MULTICAST_LOOP }, { 12, IP_ADD_MEMBERSHIP },
	{ 13, IP_DROP_MEMBERSHIP },
};

/* Map (level, name); returns false if the option is not supported. */
static bool bsd_sockopt(struct abi_ctx *ctx, int *level, int *name)
{
	int i;

	switch (*level) {
	case BSD_SOL_SOCKET:
		*level = SOL_SOCKET;
		for (i = 0; i < ARRAY_SIZE(bsd_so); i++)
			if (bsd_so[i].bsd == *name) {
				*name = bsd_so[i].lx;
				return true;
			}
		return false;
	case IPPROTO_IP:
		for (i = 0; i < ARRAY_SIZE(bsd_ipo); i++)
			if (bsd_ipo[i].bsd == *name) {
				*name = bsd_ipo[i].lx;
				return true;
			}
		return false;
	case IPPROTO_IPV6:
		if (*name == 27) {		/* IPV6_V6ONLY */
			*name = IPV6_V6ONLY;
			return true;
		}
		return *name == 4 || *name == 9 || *name == 10; /* hop limits... */
	case IPPROTO_TCP:
		/* TCP_NODELAY 1 and TCP_MAXSEG 2 agree */
		return *name == TCP_NODELAY || *name == TCP_MAXSEG ||
		       *name == 0x10 /* TCP_KEEPINIT... ignored */;
	}
	return true;
}

/* setsockopt(fd, level, name, val, valsize) */
long bsd_sys_setsockopt(struct abi_ctx *ctx)
{
	int level = ctx->args[1], name = ctx->args[2];

	if (!bsd_sockopt(ctx, &level, &name)) {
		if (abi_trace)
			pr_info("abiemu: %s[%d]: setsockopt(%#lx, %#lx) ignored\n",
				ctx->pers->name, task_pid_nr(current),
				ctx->args[1], ctx->args[2]);
		return 0;
	}
	return abi_native5(ctx, __NR_setsockopt, ctx->args[0], level, name,
			   ctx->args[3], ctx->args[4]);
}
EXPORT_SYMBOL_GPL(bsd_sys_setsockopt);

static long bsd_getsockopt_post(struct abi_ctx *ctx, long ret)
{
	int v;

	if (ret || ctx->priv[0] != 1)
		return ret;
	/* SO_ERROR holds an errno, SO_TYPE needs no change */
	if (get_user(v, (int __user *)ctx->args[3]))
		return -EFAULT;
	if (v)
		v = abi_errno(ctx->pers, -v);
	return put_user(v, (int __user *)ctx->args[3]) ? -EFAULT : 0;
}

/* getsockopt(fd, level, name, val, avalsize) */
long bsd_sys_getsockopt(struct abi_ctx *ctx)
{
	int level = ctx->args[1], name = ctx->args[2];

	if (!bsd_sockopt(ctx, &level, &name))
		return -ENOPROTOOPT;
	ctx->priv[0] = level == SOL_SOCKET && name == SO_ERROR;
	ctx->post = bsd_getsockopt_post;
	return abi_native5(ctx, __NR_getsockopt, ctx->args[0], level, name,
			   ctx->args[3], ctx->args[4]);
}
EXPORT_SYMBOL_GPL(bsd_sys_getsockopt);
