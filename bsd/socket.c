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
#include <net/sock.h>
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
 * SO_NOSIGPIPE: writes to the socket fail with EPIPE without raising
 * SIGPIPE.  The flag is a bit of the socket's sk_flags above Linux's own
 * (on a 64-bit kernel), so it lives and dies with the socket and an
 * accepted socket inherits it, as on BSD.  sendto and sendmsg add
 * MSG_NOSIGNAL for such a socket; write and writev become them.
 */
#ifdef CONFIG_64BIT
#define BSD_SOCK_NOSIGPIPE	(BITS_PER_LONG - 1)

static bool bsd_nosigpipe_used;		/* set once, never cleared */

int bsd_nosigpipe_set(int fd, bool on)
{
	struct socket *sock;
	int err;

	BUILD_BUG_ON(SOCK_TIMESTAMPING_ANY >= BSD_SOCK_NOSIGPIPE);
	sock = sockfd_lookup(fd, &err);
	if (!sock)
		return err;
	if (on)
		WRITE_ONCE(bsd_nosigpipe_used, true);
	lock_sock(sock->sk);	/* (sock_set_flag's own bits change under it) */
	if (on)
		__set_bit(BSD_SOCK_NOSIGPIPE, &sock->sk->sk_flags);
	else
		__clear_bit(BSD_SOCK_NOSIGPIPE, &sock->sk->sk_flags);
	release_sock(sock->sk);
	sockfd_put(sock);
	return 0;
}

bool bsd_nosigpipe(int fd)
{
	struct socket *sock;

	if (!READ_ONCE(bsd_nosigpipe_used))
		return false;
	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return false;
	sock = sock_from_file(fd_file(f));
	return sock && sock->sk &&
	       test_bit(BSD_SOCK_NOSIGPIPE, &sock->sk->sk_flags);
}
#else
int bsd_nosigpipe_set(int fd, bool on)
{
	return -ENOPROTOOPT;
}

bool bsd_nosigpipe(int fd)
{
	return false;
}
#endif
EXPORT_SYMBOL_GPL(bsd_nosigpipe_set);
EXPORT_SYMBOL_GPL(bsd_nosigpipe);

/* NetBSD's SOCK_NOSIGPIPE: the new descriptor(s) get the flag */
static long bsd_socket_post(struct abi_ctx *ctx, long ret)
{
	int fds[2];

	if (abi_is_error(ret))
		return ret;
	if (ctx->nr != ctx->priv[4]) {		/* socket(): the result */
		bsd_nosigpipe_set(ret, true);
		return ret;
	}
	if (!copy_from_user(fds, (void __user *)ctx->args[3], sizeof(fds))) {
		bsd_nosigpipe_set(fds[0], true);
		bsd_nosigpipe_set(fds[1], true);
	}
	return ret;
}

/*
 * socket(), socketpair()
 */
/*
 * The BSDs number the socket types 1 stream, 2 datagram, 3 raw, 4 rdm,
 * 5 seqpacket; so does Linux, except on mips (stream 2, datagram 1).
 */
static const u8 bsd_socktypes[] = {
	[1] = SOCK_STREAM, [2] = SOCK_DGRAM, [3] = SOCK_RAW, [4] = SOCK_RDM,
	[5] = SOCK_SEQPACKET,
};

static int bsd_socktype_out(int lt)
{
	int i;

	for (i = 1; i < ARRAY_SIZE(bsd_socktypes); i++)
		if (bsd_socktypes[i] == lt)
			return i;
	return lt;
}

static int bsd_socket_type(struct abi_ctx *ctx, unsigned int type)
{
	const struct abi_bsd_ops *ops = abi_bsd_ops(ctx);
	int t = type & ~(ops->sock_cloexec | ops->sock_nonblock);

	t &= 0xff;		/* drop NetBSD SOCK_NOSIGPIPE, OpenBSD SOCK_DNS... */
	if (t > 0 && t < ARRAY_SIZE(bsd_socktypes))
		t = bsd_socktypes[t];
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
	if (ctx->args[1] & abi_bsd_ops(ctx)->sock_nosigpipe) {
		ctx->priv[4] = ~0UL;
		ctx->post = bsd_socket_post;
	}
	return abi_native3(ctx, __NR_socket, af,
			   bsd_socket_type(ctx, ctx->args[1]), ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_socket);

long bsd_sys_socketpair(struct abi_ctx *ctx)
{
	int af = bsd_af_to_linux(ctx, ctx->args[0]);

	if (af < 0)
		return -EAFNOSUPPORT;
	if (ctx->args[1] & abi_bsd_ops(ctx)->sock_nosigpipe) {
		ctx->priv[4] = ctx->nr;
		ctx->post = bsd_socket_post;
	}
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
	ret = bsd_sa_post(ctx, ret, ctx->args[1], ctx->args[2]);
	if (!abi_is_error(ret) && ctx->priv[4])	/* NetBSD SOCK_NOSIGPIPE */
		bsd_nosigpipe_set(ret, true);
	return ret;
}

long bsd_sys_accept(struct abi_ctx *ctx)
{
	ctx->priv[4] = 0;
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
	ctx->priv[4] = flags & ops->sock_nosigpipe;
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
			  ctx->args[2], bsd_msgflags(ctx, ctx->args[3], true) |
			  (bsd_nosigpipe(ctx->args[0]) ? MSG_NOSIGNAL : 0),
			  (unsigned long)sa, llen);
}
EXPORT_SYMBOL_GPL(bsd_sys_sendto);

/* write(fd, buf, n): to a SO_NOSIGPIPE socket, a send without SIGPIPE */
long bsd_sys_write(struct abi_ctx *ctx)
{
	if (bsd_nosigpipe(ctx->args[0]))
		return abi_native(ctx, __NR_sendto, ctx->args[0], ctx->args[1],
				  ctx->args[2], MSG_NOSIGNAL, 0, 0);
	return abi_native3(ctx, __NR_write, ctx->args[0], ctx->args[1],
			   ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_write);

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


#define BSD_SCM_RIGHTS		1
#define BSD_SCM_TIMESTAMP	2
#define BSD_SCM_CREDS		3

#define MAXCTL			1024

/*
 * i386 programs: the BSD msghdr has 4-byte pointers and lengths
 * (name, namelen, iov, iovlen, control, controllen, flags), control
 * messages are aligned to 4, and the native i386 sendmsg/recvmsg take
 * the same 32-bit forms.
 */
struct cmsg_fmt {
	size_t	hdr, align;	/* header size, alignment */
};

/*
 * @c32: 0 for a 64-bit program, else its control message alignment (4
 * on i386; on arm 8 for NetBSD and OpenBSD, 4 for FreeBSD)
 */
static void cmsg_fmts(unsigned int c32, struct cmsg_fmt *bf,
		      struct cmsg_fmt *lf)
{
	*bf = (struct cmsg_fmt){ 12, c32 ?: 8 };
	*lf = (struct cmsg_fmt){ c32 ? 12 : sizeof(struct cmsghdr),
				 c32 ? 4 : sizeof(long) };
}

static unsigned int bsd_cmsg32(struct abi_ctx *ctx)
{
	if (!abi_user32(ctx->regs))
		return 0;
	return abi_bsd_i386(ctx->regs) ? 4 : abi_bsd_ops(ctx)->a32_cmsg_align ?: 4;
}

#define FMT_ALIGN(f, n)		ALIGN(n, (f)->align)
#define FMT_DATA(f)		FMT_ALIGN(f, (f)->hdr)

/* read and write a cmsghdr of either form: len, level, type */
static void cmsg_hdr_get(const struct cmsg_fmt *f, const u8 *p, size_t *len,
			 int *level, int *type)
{
	if (f->hdr == 12) {
		*len = *(u32 *)p;
		*level = *(s32 *)(p + 4);
		*type = *(s32 *)(p + 8);
	} else {
		const struct cmsghdr *l = (const void *)p;

		*len = l->cmsg_len;
		*level = l->cmsg_level;
		*type = l->cmsg_type;
	}
}

static void cmsg_hdr_put(const struct cmsg_fmt *f, u8 *p, size_t len,
			 int level, int type)
{
	if (f->hdr == 12) {
		*(u32 *)p = len;
		*(s32 *)(p + 4) = level;
		*(s32 *)(p + 8) = type;
	} else {
		struct cmsghdr *l = (void *)p;

		l->cmsg_len = len;
		l->cmsg_level = level;
		l->cmsg_type = type;
	}
}

/* BSD control messages -> Linux, only SCM_RIGHTS is carried over */
static int bsd_cmsg_in(unsigned int c32, const u8 *in, size_t inlen, u8 *out,
		       size_t *outlen)
{
	struct cmsg_fmt bf, lf;
	size_t i = 0, o = 0;

	cmsg_fmts(c32, &bf, &lf);
	while (i + bf.hdr <= inlen) {
		size_t blen, dlen;
		int level, type;

		cmsg_hdr_get(&bf, in + i, &blen, &level, &type);
		if (blen < bf.hdr || i + blen > inlen)
			return -EINVAL;
		if (level == BSD_SOL_SOCKET && type == BSD_SCM_RIGHTS &&
		    blen >= FMT_DATA(&bf)) {
			dlen = blen - FMT_DATA(&bf);
			if (o + FMT_ALIGN(&lf, FMT_DATA(&lf) + dlen) > MAXCTL)
				return -EINVAL;
			cmsg_hdr_put(&lf, out + o, FMT_DATA(&lf) + dlen,
				     SOL_SOCKET, SCM_RIGHTS);
			memcpy(out + o + FMT_DATA(&lf), in + i + FMT_DATA(&bf),
			       dlen);
			o += FMT_ALIGN(&lf, FMT_DATA(&lf) + dlen);
		}
		i += FMT_ALIGN(&bf, blen);
	}
	*outlen = o;
	return 0;
}

static int bsd_cmsg_out(unsigned int c32, const u8 *in, size_t inlen, u8 *out,
			size_t room, size_t *outlen, bool *trunc)
{
	struct cmsg_fmt bf, lf;
	size_t i = 0, o = 0;

	cmsg_fmts(c32, &bf, &lf);
	while (i + lf.hdr <= inlen) {
		size_t llen, dlen;
		int level, type;

		cmsg_hdr_get(&lf, in + i, &llen, &level, &type);
		if (llen < lf.hdr || i + llen > inlen)
			break;
		if (level == SOL_SOCKET && type == SCM_RIGHTS &&
		    llen >= FMT_DATA(&lf)) {
			dlen = llen - FMT_DATA(&lf);
			if (o + FMT_DATA(&bf) + dlen > room) {
				*trunc = true;
				break;
			}
			cmsg_hdr_put(&bf, out + o, FMT_DATA(&bf) + dlen,
				     BSD_SOL_SOCKET, BSD_SCM_RIGHTS);
			memcpy(out + o + FMT_DATA(&bf), in + i + FMT_DATA(&lf),
			       dlen);
			o += FMT_ALIGN(&bf, FMT_DATA(&bf) + dlen);
		}
		i += FMT_ALIGN(&lf, llen);
	}
	*outlen = min(o, room);
	return 0;
}

/* where namelen, controllen and flags sit in the program's msghdr */
static unsigned long bsd_msg_off(struct abi_ctx *ctx, int field)
{
	static const u8 off64[] = { offsetof(struct bsd_msghdr, namelen),
				    offsetof(struct bsd_msghdr, controllen),
				    offsetof(struct bsd_msghdr, flags) };
	static const u8 off32[] = { 4, 20, 24 };

	return ctx->args[1] +
	       (abi_user32(ctx->regs) ? off32[field] : off64[field]);
}
enum { MSG_NAMELEN, MSG_CONTROLLEN, MSG_FLAGS };

static int bsd_msg_get(struct abi_ctx *ctx, unsigned long umsg,
		       struct bsd_msghdr *bm)
{
	u32 w[7];

	if (!abi_user32(ctx->regs))
		return copy_from_user(bm, (void __user *)umsg, sizeof(*bm)) ?
			-EFAULT : 0;
	if (copy_from_user(w, (void __user *)umsg, sizeof(w)))
		return -EFAULT;
	*bm = (struct bsd_msghdr){ .name = w[0], .namelen = w[1], .iov = w[2],
		.iovlen = w[3], .control = w[4], .controllen = w[5],
		.flags = w[6] };
	return 0;
}

/* the Linux msghdr in the gap, in the native call's form */
static int bsd_lmsg_put(struct abi_ctx *ctx, void __user *u,
			const struct user_msghdr *lm)
{
	if (abi_user32(ctx->regs)) {
		u32 w[7] = { (unsigned long)lm->msg_name, lm->msg_namelen,
			     (unsigned long)lm->msg_iov, lm->msg_iovlen,
			     (unsigned long)lm->msg_control,
			     lm->msg_controllen, lm->msg_flags };

		return copy_to_user(u, w, sizeof(w)) ? -EFAULT : 0;
	}
	return copy_to_user(u, lm, sizeof(*lm)) ? -EFAULT : 0;
}

static int bsd_lmsg_get(struct abi_ctx *ctx, const void __user *u,
			struct user_msghdr *lm)
{
	u32 w[7];

	if (!abi_user32(ctx->regs))
		return copy_from_user(lm, u, sizeof(*lm)) ? -EFAULT : 0;
	if (copy_from_user(w, u, sizeof(w)))
		return -EFAULT;
	*lm = (struct user_msghdr){
		.msg_name = (void __user *)(unsigned long)w[0],
		.msg_namelen = w[1],
		.msg_iov = (void __user *)(unsigned long)w[2],
		.msg_iovlen = w[3],
		.msg_control = (void __user *)(unsigned long)w[4],
		.msg_controllen = w[5], .msg_flags = w[6] };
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

	err = bsd_msg_get(ctx, umsg, bm);
	if (err)
		return err;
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
				err = bsd_cmsg_in(bsd_cmsg32(ctx), ctl, n,
						  lctl, &lctllen);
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
	if (bsd_lmsg_put(ctx, glm, &lm))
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
			   bsd_msgflags(ctx, ctx->args[2], true) |
			   (bsd_nosigpipe(ctx->args[0]) ? MSG_NOSIGNAL : 0));
}
EXPORT_SYMBOL_GPL(bsd_sys_sendmsg);

/* writev(fd, iov, n): the same, as a sendmsg of the program's iovecs */
long bsd_sys_writev(struct abi_ctx *ctx)
{
	struct user_msghdr lm = {
		.msg_iov = (struct iovec __user *)ctx->args[1],
		.msg_iovlen = ctx->args[2],
	};
	void __user *g;

	if (!bsd_nosigpipe(ctx->args[0]))
		return abi_native3(ctx, __NR_writev, ctx->args[0],
				   ctx->args[1], ctx->args[2]);
	g = abi_gap(ctx, sizeof(lm));
	if (!g || bsd_lmsg_put(ctx, g, &lm))
		return -EFAULT;
	return abi_native3(ctx, __NR_sendmsg, ctx->args[0], (unsigned long)g,
			   MSG_NOSIGNAL);
}
EXPORT_SYMBOL_GPL(bsd_sys_writev);

static long bsd_recvmsg_post(struct abi_ctx *ctx, long ret)
{
	struct user_msghdr lm;
	struct bsd_msghdr bm;
	u8 *lctl = NULL, *bctl = NULL;
	bool trunc = false;
	long err;

	if (abi_is_error(ret))
		return ret;
	if (bsd_lmsg_get(ctx, (void __user *)ctx->priv[2], &lm) ||
	    bsd_msg_get(ctx, ctx->args[1], &bm))
		return -EFAULT;
	if (bm.name && lm.msg_name) {
		u32 __user *ulen = (u32 __user *)bsd_msg_off(ctx, MSG_NAMELEN);

		err = bsd_sa_out(ctx, lm.msg_name, lm.msg_namelen, bm.name,
				 (unsigned long)ulen);
		if (err)
			return err;
		if (!lm.msg_namelen)
			put_user(0U, ulen);
	}
	bm.controllen = 0;
	if (bm.control && lm.msg_control && lm.msg_controllen) {
		size_t blen;
		u32 room;

		err = -ENOMEM;
		lctl = kmalloc(MAXCTL, GFP_KERNEL);
		bctl = kzalloc(MAXCTL, GFP_KERNEL);
		if (!lctl || !bctl)
			goto out;
		err = -EFAULT;
		if (copy_from_user(lctl, lm.msg_control,
				   min_t(size_t, lm.msg_controllen, MAXCTL)))
			goto out;
		if (get_user(room, (u32 __user *)bsd_msg_off(ctx, MSG_CONTROLLEN)))
			goto out;
		bsd_cmsg_out(bsd_cmsg32(ctx), lctl,
			     min_t(size_t, lm.msg_controllen, MAXCTL),
			     bctl, min_t(size_t, room, MAXCTL), &blen, &trunc);
		if (copy_to_user((void __user *)bm.control, bctl, blen))
			goto out;
		bm.controllen = blen;
	}
	bm.flags = bsd_msgflags(ctx, lm.msg_flags, false) | (trunc ? 0x20 : 0);
	err = put_user(bm.controllen,
		       (u32 __user *)bsd_msg_off(ctx, MSG_CONTROLLEN)) ||
	      put_user(bm.flags, (s32 __user *)bsd_msg_off(ctx, MSG_FLAGS)) ?
		-EFAULT : ret;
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

	if (level == BSD_SOL_SOCKET && name == 0x0800 &&	/* SO_NOSIGPIPE */
	    abi_bsd_ops(ctx)->nosigpipe) {
		int on;

		if (ctx->args[4] < sizeof(int))
			return -EINVAL;
		if (get_user(on, (int __user *)ctx->args[3]))
			return -EFAULT;
		return bsd_nosigpipe_set(ctx->args[0], on != 0);
	}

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

	if (ret || !ctx->priv[0])
		return ret;
	/* SO_ERROR holds an errno, SO_TYPE a type (different on mips) */
	if (get_user(v, (int __user *)ctx->args[3]))
		return -EFAULT;
	if (ctx->priv[0] == 2)
		v = bsd_socktype_out(v);
	else if (v)
		v = abi_errno(ctx->pers, -v);
	return put_user(v, (int __user *)ctx->args[3]) ? -EFAULT : 0;
}

/* getsockopt(fd, level, name, val, avalsize) */
long bsd_sys_getsockopt(struct abi_ctx *ctx)
{
	int level = ctx->args[1], name = ctx->args[2];

	if (level == BSD_SOL_SOCKET && name == 0x0800 &&	/* SO_NOSIGPIPE */
	    abi_bsd_ops(ctx)->nosigpipe) {
		int len;

		if (get_user(len, (int __user *)ctx->args[4]))
			return -EFAULT;
		if (len < (int)sizeof(int))
			return -EINVAL;
		if (put_user((int)bsd_nosigpipe(ctx->args[0]),
			     (int __user *)ctx->args[3]) ||
		    put_user((int)sizeof(int), (int __user *)ctx->args[4]))
			return -EFAULT;
		return 0;
	}

	if (!bsd_sockopt(ctx, &level, &name))
		return -ENOPROTOOPT;
	ctx->priv[0] = level != SOL_SOCKET ? 0 : name == SO_ERROR ? 1 :
		       name == SO_TYPE ? 2 : 0;
	ctx->post = bsd_getsockopt_post;
	return abi_native5(ctx, __NR_getsockopt, ctx->args[0], level, name,
			   ctx->args[3], ctx->args[4]);
}
EXPORT_SYMBOL_GPL(bsd_sys_getsockopt);
