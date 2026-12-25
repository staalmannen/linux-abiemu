// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - sockets
 *
 * illumos has socket system calls of its own (so_socket, bind, accept,
 * ... with a trailing "version" argument that is ignored here) that
 * libsocket wraps.  The structures are close to Linux:
 *
 *  - struct sockaddr has a 16 bit family, no length byte; AF_INET6 is
 *    26 and sockaddr_in6 is 32 bytes (an extra __sin6_src_id)
 *  - SOCK_STREAM and SOCK_DGRAM are swapped, SOCK_RAW is 4
 *  - SOL_SOCKET is 0xffff, SO_* are BSD style numbers
 *  - cmsghdr: 32 bit length, level, type; data aligned to 4 bytes
 *  - socketpair() makes two sockets and asks so_socketpair() to connect
 *    them; we hand back a fresh Linux pair instead (libsocket closes the
 *    two it made when the numbers come back different)
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/socket.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/un.h>
#include <linux/tcp.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/slab.h>
#include <net/sock.h>
#include <asm/unistd.h>
#include "illumos.h"

#define IL_AF_INET6		26
#define IL_SOL_SOCKET		0xffff
#define IL_SCM_RIGHTS		0x1010
#define IL_SOCK_CLOEXEC		0x080000
#define IL_SOCK_NONBLOCK	0x100000
#define IL_SOCK_NDELAY		0x200000
#define IL_SIN6_LEN		32
#define IL_MAXSOCKADDR		256

static int il_af_to_linux(int af)
{
	switch (af) {
	case 0:			return AF_UNSPEC;
	case 1:			return AF_UNIX;
	case 2:			return AF_INET;
	case IL_AF_INET6:	return AF_INET6;
	}
	return -1;
}

static int il_af_from_linux(int af)
{
	return af == AF_INET6 ? IL_AF_INET6 : af;
}

static int il_type_to_linux(unsigned int type)
{
	static const signed char map[] = {
		[1] = SOCK_DGRAM, [2] = SOCK_STREAM, [4] = SOCK_RAW,
		[5] = SOCK_RDM, [6] = SOCK_SEQPACKET,
	};
	unsigned int t = type & 0xffff;
	int lt;

	if (t >= ARRAY_SIZE(map) || !map[t])
		return -1;
	lt = map[t];
	if (type & IL_SOCK_CLOEXEC)
		lt |= SOCK_CLOEXEC;
	if (type & (IL_SOCK_NONBLOCK | IL_SOCK_NDELAY))
		lt |= SOCK_NONBLOCK;
	return lt;
}

static int il_type_from_linux(int t)
{
	switch (t) {
	case SOCK_STREAM:	return 2;
	case SOCK_DGRAM:	return 1;
	case SOCK_RAW:		return 4;
	case SOCK_RDM:		return 5;
	case SOCK_SEQPACKET:	return 6;
	}
	return t;
}

/* illumos sockaddr in user memory -> Linux sockaddr in the stack gap */
static void __user *il_sa_in(struct abi_ctx *ctx, unsigned long uaddr,
			     unsigned int len, int *llen)
{
	struct sockaddr_storage ss = { };
	void __user *g;
	int af;

	if (!uaddr || len < 2)
		return ERR_PTR(-EINVAL);
	len = min_t(unsigned int, len, sizeof(ss));
	if (copy_from_user(&ss, (void __user *)uaddr, len))
		return ERR_PTR(-EFAULT);
	af = il_af_to_linux(ss.ss_family);
	if (af < 0)
		return ERR_PTR(-EAFNOSUPPORT);
	ss.ss_family = af;
	if (af == AF_INET6)
		len = min_t(unsigned int, len, sizeof(struct sockaddr_in6));
	*llen = len;
	g = abi_gap(ctx, sizeof(ss));
	if (copy_to_user(g, &ss, sizeof(ss)))
		return ERR_PTR(-EFAULT);
	return g;
}

/* Linux sockaddr (llen bytes at lsa) -> the program's buffer and length */
static int il_sa_out(void __user *lsa, int llen, unsigned long uaddr,
		     unsigned long ulenp)
{
	struct sockaddr_storage ss = { };
	u32 ulen;
	int olen;

	if (!uaddr || !ulenp)
		return 0;
	if (get_user(ulen, (u32 __user *)ulenp))
		return -EFAULT;
	llen = clamp_t(int, llen, 0, sizeof(ss));
	if (llen && copy_from_user(&ss, lsa, llen))
		return -EFAULT;
	olen = llen;
	if (ss.ss_family == AF_INET6)
		olen = IL_SIN6_LEN;
	ss.ss_family = il_af_from_linux(ss.ss_family);
	if (copy_to_user((void __user *)uaddr, &ss, min_t(u32, ulen, olen)) ||
	    put_user((u32)olen, (u32 __user *)ulenp))
		return -EFAULT;
	return 0;
}

static void il_sa_gap(struct abi_ctx *ctx)
{
	int __user *glen = abi_gap(ctx, sizeof(int));
	void __user *gsa = abi_gap(ctx, sizeof(struct sockaddr_storage));

	put_user((int)sizeof(struct sockaddr_storage), glen);
	ctx->priv[0] = (unsigned long)gsa;
	ctx->priv[1] = (unsigned long)glen;
}

static long il_sa_post(struct abi_ctx *ctx, long ret, unsigned long uaddr,
		       unsigned long ulenp)
{
	int llen;

	if (abi_is_error(ret) || !uaddr)
		return ret;
	if (get_user(llen, (int __user *)ctx->priv[1]))
		return -EFAULT;
	return il_sa_out((void __user *)ctx->priv[0], llen, uaddr, ulenp) ?:
	       ret;
}

/* so_socket(domain, type, protocol, devpath, version) */
long il_so_socket(struct abi_ctx *ctx)
{
	int af = il_af_to_linux(ctx->args[0]);
	int type = il_type_to_linux(ctx->args[1]);

	if (af < 0)
		return -EAFNOSUPPORT;
	if (type < 0)
		return -EPROTOTYPE;
	return abi_native3(ctx, __NR_socket, af, type, ctx->args[2]);
}

/* give an unbound AF_UNIX socket an autobind name; returns its length */
static int il_autobind(struct socket *sock, struct sockaddr_storage *ss)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	int err;

	/* a bare family is Linux's autobind (an abstract name) */
	err = kernel_bind(sock, (struct sockaddr *)&a,
			  offsetof(struct sockaddr_un, sun_path));
	if (err && err != -EINVAL)	/* EINVAL: bound already */
		return err;
	memset(ss, 0, sizeof(*ss));
	return kernel_getsockname(sock, (struct sockaddr *)ss);
}

/*
 * so_socketpair(int sv[2]): connect the two AF_UNIX sockets libc made,
 * as illumos does.  Datagram sockets are connected to each other in
 * place.  For the others, sv[0] listens, sv[1] connects to it and the
 * accepted socket is passed out as a new sv[0]; libc sees the changed
 * descriptor and closes the listener.  So the descriptors come out as
 * on illumos: libc's two, or the second and the next free one.
 */
long il_so_socketpair(struct abi_ctx *ctx)
{
	struct socket *s0, *s1, *ns = NULL;
	struct sockaddr_storage n0, n1;
	struct file *nf;
	int sv[2], err, l0, l1, fd;
	unsigned int flags;
	bool cloexec;

	if (copy_from_user(sv, (void __user *)ctx->args[0], sizeof(sv)))
		return -EFAULT;
	s0 = sockfd_lookup(sv[0], &err);
	if (!s0)
		return err;
	s1 = sockfd_lookup(sv[1], &err);
	if (!s1) {
		sockfd_put(s0);
		return err;
	}
	err = -EOPNOTSUPP;
	if (s0->sk->sk_family != AF_UNIX || s1->sk->sk_family != AF_UNIX ||
	    s0->type != s1->type)
		goto out;
	l0 = il_autobind(s0, &n0);
	err = l0;
	if (l0 < 0)
		goto out;
	if (s0->type == SOCK_DGRAM) {
		l1 = il_autobind(s1, &n1);
		err = l1;
		if (l1 < 0)
			goto out;
		err = kernel_connect(s0, (struct sockaddr *)&n1, l1, 0);
		if (!err)
			err = kernel_connect(s1, (struct sockaddr *)&n0, l0, 0);
		goto out;
	}
	err = kernel_listen(s0, 1);
	if (!err)
		err = kernel_connect(s1, (struct sockaddr *)&n0, l0, 0);
	if (!err)
		err = kernel_accept(s0, &ns, O_NONBLOCK);
	if (err)
		goto out;
	/* the accepted socket takes sv[0]'s O_NONBLOCK and FD_CLOEXEC */
	flags = s0->file->f_flags & O_NONBLOCK;
	rcu_read_lock();
	cloexec = close_on_exec(sv[0], current->files);
	rcu_read_unlock();
	fd = get_unused_fd_flags(cloexec ? O_CLOEXEC : 0);
	if (fd < 0) {
		sock_release(ns);
		err = fd;
		goto out;
	}
	nf = sock_alloc_file(ns, flags, NULL);	/* releases ns on failure */
	if (IS_ERR(nf)) {
		put_unused_fd(fd);
		err = PTR_ERR(nf);
		goto out;
	}
	fd_install(fd, nf);
	if (put_user(fd, (int __user *)ctx->args[0])) {
		close_fd(fd);
		err = -EFAULT;
	}
out:
	sockfd_put(s1);
	sockfd_put(s0);
	return err;
}

/* bind(s, name, namelen, version), connect(s, name, namelen, version) */
long il_so_bind(struct abi_ctx *ctx)
{
	int llen;
	void __user *sa = il_sa_in(ctx, ctx->args[1], ctx->args[2], &llen);

	if (IS_ERR(sa))
		return PTR_ERR(sa);
	return abi_native3(ctx, __NR_bind, ctx->args[0], (unsigned long)sa,
			   llen);
}

long il_so_connect(struct abi_ctx *ctx)
{
	int llen;
	void __user *sa = il_sa_in(ctx, ctx->args[1], ctx->args[2], &llen);

	if (IS_ERR(sa))
		return PTR_ERR(sa);
	return abi_native3(ctx, __NR_connect, ctx->args[0], (unsigned long)sa,
			   llen);
}

long il_so_listen(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_listen, ctx->args[0], ctx->args[1]);
}

long il_so_shutdown(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_shutdown, ctx->args[0], ctx->args[1]);
}

static long il_addr_post(struct abi_ctx *ctx, long ret)
{
	return il_sa_post(ctx, ret, ctx->args[1], ctx->args[2]);
}

/* accept(s, addr, addrlen, version, flags) */
long il_so_accept(struct abi_ctx *ctx)
{
	unsigned int f = ctx->args[4], lf = 0;

	if (f & IL_SOCK_CLOEXEC)
		lf |= SOCK_CLOEXEC;
	if (f & (IL_SOCK_NONBLOCK | IL_SOCK_NDELAY))
		lf |= SOCK_NONBLOCK;
	il_sa_gap(ctx);
	ctx->post = il_addr_post;
	return abi_native4(ctx, __NR_accept4, ctx->args[0], ctx->priv[0],
			   ctx->priv[1], lf);
}

long il_so_getsockname(struct abi_ctx *ctx)
{
	il_sa_gap(ctx);
	ctx->post = il_addr_post;
	return abi_native3(ctx, __NR_getsockname, ctx->args[0], ctx->priv[0],
			   ctx->priv[1]);
}

long il_so_getpeername(struct abi_ctx *ctx)
{
	il_sa_gap(ctx);
	ctx->post = il_addr_post;
	return abi_native3(ctx, __NR_getpeername, ctx->args[0], ctx->priv[0],
			   ctx->priv[1]);
}

/*
 * Message flags
 */
static const struct { unsigned int il, lx; } il_msgmap[] = {
	{ 0x01, MSG_OOB }, { 0x02, MSG_PEEK }, { 0x04, MSG_DONTROUTE },
	{ 0x08, MSG_EOR }, { 0x10, MSG_CTRUNC }, { 0x20, MSG_TRUNC },
	{ 0x40, MSG_WAITALL }, { 0x80, MSG_DONTWAIT }, { 0x200, MSG_NOSIGNAL },
};

static unsigned int il_msgflags(unsigned int f, bool in)
{
	unsigned int out = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(il_msgmap); i++)
		if (f & (in ? il_msgmap[i].il : il_msgmap[i].lx))
			out |= in ? il_msgmap[i].lx : il_msgmap[i].il;
	return out;
}

/* recv(s, buf, len, flags), send(s, buf, len, flags) */
long il_so_recv(struct abi_ctx *ctx)
{
	return abi_native(ctx, __NR_recvfrom, ctx->args[0], ctx->args[1],
			  ctx->args[2], il_msgflags(ctx->args[3], true), 0, 0);
}

long il_so_send(struct abi_ctx *ctx)
{
	return abi_native(ctx, __NR_sendto, ctx->args[0], ctx->args[1],
			  ctx->args[2], il_msgflags(ctx->args[3], true), 0, 0);
}

/* sendto(s, buf, len, flags, to, tolen) */
long il_so_sendto(struct abi_ctx *ctx)
{
	void __user *sa = NULL;
	int llen = 0;

	if (ctx->args[4]) {
		sa = il_sa_in(ctx, ctx->args[4], ctx->args[5], &llen);
		if (IS_ERR(sa))
			return PTR_ERR(sa);
	}
	return abi_native(ctx, __NR_sendto, ctx->args[0], ctx->args[1],
			  ctx->args[2], il_msgflags(ctx->args[3], true),
			  (unsigned long)sa, llen);
}

static long il_recvfrom_post(struct abi_ctx *ctx, long ret)
{
	return il_sa_post(ctx, ret, ctx->args[4], ctx->args[5]);
}

/* recvfrom(s, buf, len, flags, from, fromlenp) */
long il_so_recvfrom(struct abi_ctx *ctx)
{
	unsigned long gsa = 0, glen = 0;

	if (ctx->args[4]) {
		il_sa_gap(ctx);
		gsa = ctx->priv[0];
		glen = ctx->priv[1];
	}
	ctx->post = il_recvfrom_post;
	return abi_native(ctx, __NR_recvfrom, ctx->args[0], ctx->args[1],
			  ctx->args[2], il_msgflags(ctx->args[3], true),
			  gsa, glen);
}

/*
 * sendmsg(), recvmsg()
 *
 *	msghdr: name(8) namelen(4) _ iov(8) iovlen(4) _ control(8)
 *		controllen(4) flags(4)		(the same shape as BSD)
 *	cmsghdr: len(4) level(4) type(4), data aligned to 4
 */
struct il_msghdr {
	u64	name;
	u32	namelen;
	u64	iov;
	s32	iovlen;
	u64	control;
	u32	controllen;
	s32	flags;
};

struct il_cmsghdr {
	u32	len;
	s32	level;
	s32	type;
};

#define IL_CMSG_ALIGN(n)	ALIGN(n, 4)
#define IL_CMSG_DATA_OFF	sizeof(struct il_cmsghdr)
#define MAXCTL			1024

/* illumos control messages -> Linux; only SCM_RIGHTS is carried over */
static int il_cmsg_in(const u8 *in, size_t inlen, u8 *out, size_t *outlen)
{
	size_t i = 0, o = 0;

	while (i + sizeof(struct il_cmsghdr) <= inlen) {
		const struct il_cmsghdr *c = (const void *)(in + i);
		struct cmsghdr *l;
		size_t dlen;

		if (c->len < sizeof(*c) || i + c->len > inlen)
			return -EINVAL;
		dlen = c->len - IL_CMSG_DATA_OFF;
		if (c->level == IL_SOL_SOCKET && c->type == IL_SCM_RIGHTS) {
			if (o + CMSG_SPACE(dlen) > MAXCTL)
				return -EINVAL;
			l = (struct cmsghdr *)(out + o);
			l->cmsg_len = CMSG_LEN(dlen);
			l->cmsg_level = SOL_SOCKET;
			l->cmsg_type = SCM_RIGHTS;
			memcpy(CMSG_DATA(l), in + i + IL_CMSG_DATA_OFF, dlen);
			o += CMSG_SPACE(dlen);
		}
		i += IL_CMSG_ALIGN(c->len);
	}
	*outlen = o;
	return 0;
}

static void il_cmsg_out(const u8 *in, size_t inlen, u8 *out, size_t room,
			size_t *outlen, bool *trunc)
{
	size_t i = 0, o = 0;

	while (i + sizeof(struct cmsghdr) <= inlen) {
		const struct cmsghdr *l = (const void *)(in + i);
		size_t dlen = l->cmsg_len - CMSG_LEN(0);
		struct il_cmsghdr *c;

		if (l->cmsg_len < sizeof(*l) || i + l->cmsg_len > inlen)
			break;
		if (l->cmsg_level == SOL_SOCKET && l->cmsg_type == SCM_RIGHTS) {
			if (o + IL_CMSG_DATA_OFF + dlen > room) {
				*trunc = true;
				break;
			}
			c = (struct il_cmsghdr *)(out + o);
			c->len = IL_CMSG_DATA_OFF + dlen;
			c->level = IL_SOL_SOCKET;
			c->type = IL_SCM_RIGHTS;
			memcpy(out + o + IL_CMSG_DATA_OFF, CMSG_DATA(l), dlen);
			o += IL_CMSG_ALIGN(c->len);
		}
		i += CMSG_ALIGN(l->cmsg_len);
	}
	*outlen = min(o, room);
}

static long il_msg_in(struct abi_ctx *ctx, unsigned long umsg, bool send)
{
	struct user_msghdr lm = { };
	struct user_msghdr __user *glm;
	struct il_msghdr m;
	u8 *ctl = NULL, *lctl = NULL;
	size_t lctllen = 0;
	long err = 0;

	if (copy_from_user(&m, (void __user *)umsg, sizeof(m)))
		return -EFAULT;
	lm.msg_iov = (void __user *)m.iov;
	lm.msg_iovlen = m.iovlen;
	if (m.name) {
		if (send) {
			int llen;
			void __user *sa = il_sa_in(ctx, m.name, m.namelen, &llen);

			if (IS_ERR(sa))
				return PTR_ERR(sa);
			lm.msg_name = sa;
			lm.msg_namelen = llen;
		} else {
			lm.msg_name = abi_gap(ctx, sizeof(struct sockaddr_storage));
			lm.msg_namelen = sizeof(struct sockaddr_storage);
		}
	}
	if (m.control && m.controllen) {
		size_t n = min_t(size_t, m.controllen, MAXCTL);

		lctl = kzalloc(MAXCTL, GFP_KERNEL);
		if (!lctl)
			return -ENOMEM;
		if (send) {
			ctl = memdup_user((void __user *)m.control, n);
			if (IS_ERR(ctl)) {
				err = PTR_ERR(ctl);
				ctl = NULL;
			} else {
				err = il_cmsg_in(ctl, n, lctl, &lctllen);
			}
		} else {
			lctllen = MAXCTL;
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

/* sendmsg(s, msg, flags) */
long il_so_sendmsg(struct abi_ctx *ctx)
{
	long err = il_msg_in(ctx, ctx->args[1], true);

	if (err)
		return err;
	return abi_native3(ctx, __NR_sendmsg, ctx->args[0], ctx->priv[2],
			   il_msgflags(ctx->args[2], true));
}

static long il_recvmsg_post(struct abi_ctx *ctx, long ret)
{
	unsigned long um = ctx->args[1];
	struct user_msghdr lm;
	struct il_msghdr m;
	u8 *lctl = NULL, *ictl = NULL;
	bool trunc = false;
	long err;

	if (abi_is_error(ret))
		return ret;
	if (copy_from_user(&lm, (void __user *)ctx->priv[2], sizeof(lm)) ||
	    copy_from_user(&m, (void __user *)um, sizeof(m)))
		return -EFAULT;
	if (m.name && lm.msg_name) {
		u32 __user *ulen = (u32 __user *)(um +
				offsetof(struct il_msghdr, namelen));

		err = il_sa_out(lm.msg_name, lm.msg_namelen, m.name,
				(unsigned long)ulen);
		if (err)
			return err;
		if (!lm.msg_namelen)
			put_user(0U, ulen);
	}
	m.controllen = m.controllen ? m.controllen : 0;
	if (m.control && lm.msg_control && lm.msg_controllen) {
		size_t len, room = min_t(size_t, m.controllen, MAXCTL);

		err = -ENOMEM;
		lctl = kmalloc(MAXCTL, GFP_KERNEL);
		ictl = kzalloc(MAXCTL, GFP_KERNEL);
		if (!lctl || !ictl)
			goto out;
		err = -EFAULT;
		if (copy_from_user(lctl, lm.msg_control,
				   min_t(size_t, lm.msg_controllen, MAXCTL)))
			goto out;
		il_cmsg_out(lctl, min_t(size_t, lm.msg_controllen, MAXCTL),
			    ictl, room, &len, &trunc);
		if (copy_to_user((void __user *)m.control, ictl, len))
			goto out;
		m.controllen = len;
	} else {
		m.controllen = 0;
	}
	m.flags = il_msgflags(lm.msg_flags, false) | (trunc ? 0x10 : 0);
	err = put_user(m.controllen, (u32 __user *)(um +
			offsetof(struct il_msghdr, controllen))) ||
	      put_user(m.flags, (s32 __user *)(um +
			offsetof(struct il_msghdr, flags))) ? -EFAULT : ret;
out:
	kfree(lctl);
	kfree(ictl);
	return err;
}

/* recvmsg(s, msg, flags) */
long il_so_recvmsg(struct abi_ctx *ctx)
{
	long err = il_msg_in(ctx, ctx->args[1], false);

	if (err)
		return err;
	ctx->post = il_recvmsg_post;
	return abi_native3(ctx, __NR_recvmsg, ctx->args[0], ctx->priv[2],
			   il_msgflags(ctx->args[2], true));
}

/*
 * 32-bit sendmsg(), recvmsg().  illumos' msghdr32, iovec32 and its
 * control messages (a 12 byte header, data aligned to 4) have the shape
 * of Linux's compat ones, so the call goes to the i386 sendmsg/recvmsg
 * with only the address, the flags and the levels and types renamed.
 */
struct il_msghdr32 {
	u32	name, namelen, iov;
	s32	iovlen;
	u32	control, controllen;
	s32	flags;
};

/* rename the SCM_RIGHTS headers in @buf (illumos <-> Linux), drop
 * the rest; returns the length kept */
static size_t il32_cmsg_fix(u8 *buf, size_t len, bool in)
{
	size_t i = 0, o = 0;

	while (i + sizeof(struct il_cmsghdr) <= len) {
		struct il_cmsghdr *c = (void *)(buf + i);
		size_t clen = c->len;

		if (clen < sizeof(*c) || i + clen > len)
			break;
		if (in ? (c->level == IL_SOL_SOCKET && c->type == IL_SCM_RIGHTS)
		       : (c->level == SOL_SOCKET && c->type == SCM_RIGHTS)) {
			c->level = in ? SOL_SOCKET : IL_SOL_SOCKET;
			c->type = in ? SCM_RIGHTS : IL_SCM_RIGHTS;
			memmove(buf + o, c, clen);
			o += IL_CMSG_ALIGN(clen);
		}
		i += IL_CMSG_ALIGN(clen);
	}
	return min(o, len);
}

static long il32_msg_in(struct abi_ctx *ctx, bool send)
{
	struct il_msghdr32 m, lm;
	struct il_msghdr32 __user *glm;
	u8 *ctl;

	if (copy_from_user(&m, (void __user *)ctx->args[1], sizeof(m)))
		return -EFAULT;
	lm = m;
	lm.flags = 0;
	if (m.name) {
		if (send) {
			int llen;
			void __user *sa = il_sa_in(ctx, m.name, m.namelen, &llen);

			if (IS_ERR(sa))
				return PTR_ERR(sa);
			lm.name = (unsigned long)sa;
			lm.namelen = llen;
		} else {
			lm.name = (unsigned long)abi_gap(ctx,
					sizeof(struct sockaddr_storage));
			lm.namelen = sizeof(struct sockaddr_storage);
		}
	}
	lm.control = lm.controllen = 0;
	if (m.control && m.controllen) {
		size_t n = min_t(size_t, m.controllen, MAXCTL);
		void __user *g = abi_gap(ctx, n);

		if (send) {
			ctl = memdup_user((void __user *)(unsigned long)m.control, n);
			if (IS_ERR(ctl))
				return PTR_ERR(ctl);
			n = il32_cmsg_fix(ctl, n, true);
			if (copy_to_user(g, ctl, n)) {
				kfree(ctl);
				return -EFAULT;
			}
			kfree(ctl);
		}
		if (n) {
			lm.control = (unsigned long)g;
			lm.controllen = n;
		}
	}
	glm = abi_gap(ctx, sizeof(lm));
	if (copy_to_user(glm, &lm, sizeof(lm)))
		return -EFAULT;
	ctx->priv[2] = (unsigned long)glm;
	return 0;
}

long il32_so_sendmsg(struct abi_ctx *ctx)
{
	long err = il32_msg_in(ctx, true);

	if (err)
		return err;
	return abi_native3(ctx, __NR_sendmsg, ctx->args[0], ctx->priv[2],
			   il_msgflags(ctx->args[2], true));
}

static long il32_recvmsg_post(struct abi_ctx *ctx, long ret)
{
	unsigned long um = ctx->args[1];
	struct il_msghdr32 lm, m;
	u8 *ctl = NULL;
	long err;

	if (abi_is_error(ret))
		return ret;
	if (copy_from_user(&lm, (void __user *)ctx->priv[2], sizeof(lm)) ||
	    copy_from_user(&m, (void __user *)um, sizeof(m)))
		return -EFAULT;
	if (m.name && lm.name) {
		unsigned long ulen = um + offsetof(struct il_msghdr32, namelen);

		err = il_sa_out((void __user *)(unsigned long)lm.name,
				lm.namelen, m.name, ulen);
		if (err)
			return err;
		if (!lm.namelen)
			put_user(0U, (u32 __user *)ulen);
	}
	m.controllen = 0;
	if (m.control && lm.control && lm.controllen) {
		ctl = memdup_user((void __user *)(unsigned long)lm.control,
				  lm.controllen);
		if (IS_ERR(ctl))
			return PTR_ERR(ctl);
		m.controllen = il32_cmsg_fix(ctl, lm.controllen, false);
		err = copy_to_user((void __user *)(unsigned long)m.control,
				   ctl, m.controllen) ? -EFAULT : 0;
		kfree(ctl);
		if (err)
			return err;
	}
	m.flags = il_msgflags(lm.flags, false);
	return put_user(m.controllen, (u32 __user *)(um +
			offsetof(struct il_msghdr32, controllen))) ||
	       put_user(m.flags, (s32 __user *)(um +
			offsetof(struct il_msghdr32, flags))) ? -EFAULT : ret;
}

long il32_so_recvmsg(struct abi_ctx *ctx)
{
	long err = il32_msg_in(ctx, false);

	if (err)
		return err;
	ctx->post = il32_recvmsg_post;
	return abi_native3(ctx, __NR_recvmsg, ctx->args[0], ctx->priv[2],
			   il_msgflags(ctx->args[2], true));
}

/*
 * Socket options
 */
enum { FIX_NONE, FIX_ERRNO, FIX_TYPE, FIX_DOMAIN };

static const struct { int il, lx, fix; } il_so[] = {
	{ 0x0001, SO_DEBUG }, { 0x0002, SO_ACCEPTCONN },
	{ 0x0004, SO_REUSEADDR }, { 0x0008, SO_KEEPALIVE },
	{ 0x0010, SO_DONTROUTE }, { 0x0020, SO_BROADCAST },
	{ 0x0080, SO_LINGER }, { 0x0100, SO_OOBINLINE },
	{ 0x1001, SO_SNDBUF }, { 0x1002, SO_RCVBUF },
	{ 0x1003, SO_SNDLOWAT }, { 0x1004, SO_RCVLOWAT },
	{ 0x1005, SO_SNDTIMEO_OLD }, { 0x1006, SO_RCVTIMEO_OLD },
	{ 0x1007, SO_ERROR, FIX_ERRNO }, { 0x1008, SO_TYPE, FIX_TYPE },
	{ 0x1009, SO_PROTOCOL }, { 0x100c, SO_DOMAIN, FIX_DOMAIN },
	{ 0x1013, SO_TIMESTAMP_OLD },
};

static const struct { int il, lx; } il_ipo[] = {
	{ 1, IP_OPTIONS }, { 2, IP_HDRINCL }, { 3, IP_TOS }, { 4, IP_TTL },
	{ 0x10, IP_MULTICAST_IF }, { 0x11, IP_MULTICAST_TTL },
	{ 0x12, IP_MULTICAST_LOOP }, { 0x13, IP_ADD_MEMBERSHIP },
	{ 0x14, IP_DROP_MEMBERSHIP }, { 0x1a, IP_PKTINFO },
};

static const struct { int il, lx; } il_ip6o[] = {
	{ 0x05, IPV6_UNICAST_HOPS }, { 0x06, IPV6_MULTICAST_IF },
	{ 0x07, IPV6_MULTICAST_HOPS }, { 0x08, IPV6_MULTICAST_LOOP },
	{ 0x09, IPV6_ADD_MEMBERSHIP }, { 0x0a, IPV6_DROP_MEMBERSHIP },
	{ 0x27, IPV6_V6ONLY },
};

static const struct { int il, lx; } il_tcpo[] = {
	{ 0x01, TCP_NODELAY }, { 0x02, TCP_MAXSEG }, { 0x22, TCP_KEEPIDLE },
	{ 0x23, TCP_KEEPCNT }, { 0x24, TCP_KEEPINTVL },
};

#define LOOKUP(tab, n) ({						\
	int _i, _r = -1;						\
	for (_i = 0; _i < ARRAY_SIZE(tab); _i++)			\
		if (tab[_i].il == (n)) { _r = _i; break; }		\
	_r; })

/* Map (level, name); false if the option is not supported. */
static bool il_sockopt(int *level, int *name, int *fix)
{
	int i;

	*fix = FIX_NONE;
	switch (*level) {
	case IL_SOL_SOCKET:
		*level = SOL_SOCKET;
		i = LOOKUP(il_so, *name);
		if (i < 0)
			return false;
		*name = il_so[i].lx;
		*fix = il_so[i].fix;
		return true;
	case IPPROTO_IP:
		i = LOOKUP(il_ipo, *name);
		if (i >= 0)
			*name = il_ipo[i].lx;
		return i >= 0;
	case IPPROTO_IPV6:
		i = LOOKUP(il_ip6o, *name);
		if (i >= 0)
			*name = il_ip6o[i].lx;
		return i >= 0;
	case IPPROTO_TCP:
		i = LOOKUP(il_tcpo, *name);
		if (i >= 0)
			*name = il_tcpo[i].lx;
		return i >= 0;
	}
	return true;
}

/* setsockopt(s, level, name, val, len, version) */
long il_so_setsockopt(struct abi_ctx *ctx)
{
	int level = ctx->args[1], name = ctx->args[2], fix;

	if (!il_sockopt(&level, &name, &fix)) {
		if (abi_trace)
			pr_info("abiemu: illumos[%d]: setsockopt(%#lx, %#lx) ignored\n",
				task_pid_nr(current), ctx->args[1], ctx->args[2]);
		return 0;
	}
	return abi_native5(ctx, __NR_setsockopt, ctx->args[0], level, name,
			   ctx->args[3], ctx->args[4]);
}

static long il_getsockopt_post(struct abi_ctx *ctx, long ret)
{
	int v;

	if (ret || ctx->priv[0] == FIX_NONE)
		return ret;
	if (get_user(v, (int __user *)ctx->args[3]))
		return -EFAULT;
	switch (ctx->priv[0]) {
	case FIX_ERRNO:
		if (v)
			v = abi_errno(ctx->pers, -v);
		break;
	case FIX_TYPE:
		v = il_type_from_linux(v);
		break;
	case FIX_DOMAIN:
		v = il_af_from_linux(v);
		break;
	}
	return put_user(v, (int __user *)ctx->args[3]) ? -EFAULT : 0;
}

/* getsockopt(s, level, name, val, lenp, version) */
long il_so_getsockopt(struct abi_ctx *ctx)
{
	int level = ctx->args[1], name = ctx->args[2], fix;

	if (!il_sockopt(&level, &name, &fix))
		return -ENOPROTOOPT;
	ctx->priv[0] = fix;
	ctx->post = il_getsockopt_post;
	return abi_native5(ctx, __NR_getsockopt, ctx->args[0], level, name,
			   ctx->args[3], ctx->args[4]);
}

/*
 * /proc/N/fdinfo/M of a socket: the pr_misc items pfiles prints
 * (PR_SOCKETNAME, PR_PEERSOCKNAME, PR_SOCKOPT_TYPE, the boolean options,
 * PR_SOCKOPT_LINGER, PR_SOCKOPT_SNDBUF and PR_SOCKOPT_RCVBUF), written
 * at @buf (@room bytes); returns their size, 0 for any other file.
 */
enum {
	IL_PR_SOCKETNAME = 1, IL_PR_PEERSOCKNAME, IL_PR_SOCKOPTS_BOOL_OPTS,
	IL_PR_SOCKOPT_LINGER, IL_PR_SOCKOPT_SNDBUF, IL_PR_SOCKOPT_RCVBUF,
	IL_PR_SOCKOPT_TYPE = 9,
};
#define IL_PR_SO_DEBUG		(1 << 0)
#define IL_PR_SO_REUSEADDR	(1 << 1)
#define IL_PR_SO_REUSEPORT	(1 << 2)
#define IL_PR_SO_KEEPALIVE	(1 << 3)
#define IL_PR_SO_DONTROUTE	(1 << 4)
#define IL_PR_SO_BROADCAST	(1 << 5)
#define IL_PR_SO_OOBINLINE	(1 << 7)
#define IL_PR_SO_ACCEPTCONN	(1 << 13)

static size_t misc_put(u8 *buf, size_t room, size_t off, u32 type,
		       const void *data, size_t len)
{
	size_t size = ALIGN(8 + len, 4);
	u32 *h = (u32 *)(buf + off);

	if (off + size > room)
		return off;
	h[0] = size;
	h[1] = type;
	memcpy(h + 2, data, len);
	memset((u8 *)(h + 2) + len, 0, size - 8 - len);
	return off + size;
}

/* a Linux address of @len bytes as illumos has it, as an item */
static size_t misc_sa(u8 *buf, size_t room, size_t off, u32 type,
		      struct sockaddr_storage *ss, int len)
{
	int olen = len;

	if (len <= 0)
		return off;
	if (ss->ss_family == AF_INET6) {
		olen = IL_SIN6_LEN;	/* with __sin6_src_id, zeroed */
		memset((u8 *)ss + len, 0, olen > len ? olen - len : 0);
	}
	ss->ss_family = il_af_from_linux(ss->ss_family);
	return misc_put(buf, room, off, type, ss, olen);
}

size_t il_sock_fdinfo(struct file *f, void *out, size_t room)
{
	struct socket *sock = sock_from_file(f);
	struct sockaddr_storage ss;
	struct sock *sk;
	u8 *buf = out;
	size_t off = 0;
	u32 opts = 0;
	int v, len;
	struct { int l_onoff, l_linger; } lg;

	if (!sock || !sock->sk)
		return 0;
	sk = sock->sk;
	memset(&ss, 0, sizeof(ss));
	len = kernel_getsockname(sock, (struct sockaddr *)&ss);
	off = misc_sa(buf, room, off, IL_PR_SOCKETNAME, &ss, len);
	memset(&ss, 0, sizeof(ss));
	len = kernel_getpeername(sock, (struct sockaddr *)&ss);
	off = misc_sa(buf, room, off, IL_PR_PEERSOCKNAME, &ss, len);
	v = il_type_from_linux(sock->type);
	off = misc_put(buf, room, off, IL_PR_SOCKOPT_TYPE, &v, sizeof(v));
	if (sock_flag(sk, SOCK_DBG))
		opts |= IL_PR_SO_DEBUG;
	if (sk->sk_reuse)
		opts |= IL_PR_SO_REUSEADDR;
	if (sk->sk_reuseport)
		opts |= IL_PR_SO_REUSEPORT;
	if (sock_flag(sk, SOCK_KEEPOPEN))
		opts |= IL_PR_SO_KEEPALIVE;
	if (sock_flag(sk, SOCK_LOCALROUTE))
		opts |= IL_PR_SO_DONTROUTE;
	if (sock_flag(sk, SOCK_BROADCAST))
		opts |= IL_PR_SO_BROADCAST;
	if (sock_flag(sk, SOCK_URGINLINE))
		opts |= IL_PR_SO_OOBINLINE;
	if (READ_ONCE(sk->sk_state) == TCP_LISTEN)
		opts |= IL_PR_SO_ACCEPTCONN;
	off = misc_put(buf, room, off, IL_PR_SOCKOPTS_BOOL_OPTS, &opts,
		       sizeof(opts));
	lg.l_onoff = sock_flag(sk, SOCK_LINGER);
	lg.l_linger = READ_ONCE(sk->sk_lingertime) / HZ;
	off = misc_put(buf, room, off, IL_PR_SOCKOPT_LINGER, &lg, sizeof(lg));
	v = READ_ONCE(sk->sk_sndbuf);
	off = misc_put(buf, room, off, IL_PR_SOCKOPT_SNDBUF, &v, sizeof(v));
	v = READ_ONCE(sk->sk_rcvbuf);
	off = misc_put(buf, room, off, IL_PR_SOCKOPT_RCVBUF, &v, sizeof(v));
	return off;
}
