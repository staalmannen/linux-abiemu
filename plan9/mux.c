// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - sharing one 9P channel between several mounts
 *
 * In Plan 9 a channel to a file server can be mounted any number of
 * times, each mount attaching to its own tree (rio mounts its channel
 * once per window, with the window id as the attach name); the mount
 * driver multiplexes them all over one conversation.  Linux's 9P client
 * owns the descriptor it is given, so here every Plan 9 mount gets its
 * own socket pair, and a multiplexer per channel joins them:
 *
 *	9P client --- session --+
 *	9P client --- session --+-- mux --- channel --- file server
 *
 * A writer thread per session passes requests on, renumbering tags
 * (into one shared table) and fids (session number in the top byte).
 * Tversion goes to the server once; later sessions are answered here.
 * A reader thread per channel passes each reply back to the session
 * that asked.  The mux lives until the server hangs up, or, as with
 * Plan 9's mount driver, until its last session ends while no process
 * holds the channel any more (rcpu's server exits, and its connection
 * must close so that the client sees the hangup).
 *
 * fauth(2) is a session of its own, driven from here: Tauth, then the
 * program's reads and writes of the descriptor it gets back become
 * Tread and Twrite on the auth fid.  A mount that names that
 * descriptor has its Tattach carry the auth fid, which the Linux 9P
 * client cannot send itself.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/net.h>
#include <net/sock.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/completion.h>
#include <linux/unaligned.h>
#include <linux/anon_inodes.h>

#include "plan9.h"

#define MUX_MSG		(128 * 1024 + 24)	/* largest message passed */
#define MUX_SESS	255
#define NOTAG		0xffff
#define NOFID		0xffffffffu

enum {
	Tversion = 100, Rversion, Tauth, Rauth, Tattach, Rattach,
	Rerror = 107, Tflush, Rflush, Twalk, Rwalk, Topen, Ropen,
	Tcreate, Rcreate, Tread, Rread, Twrite, Rwrite, Tclunk, Rclunk,
	Tremove, Rremove, Tstat, Rstat, Twstat, Rwstat,
};

struct mtag {
	u8	used;
	u8	sid;
	u16	otag;
	u32	flushof;	/* Tflush: the tag it flushes, + 1 */
	u32	rcount;		/* Tread: the count asked for */
};

struct msess;

struct mux {
	struct list_head list;
	struct file	*chan;
	struct mutex	wlock;		/* writes to the channel */
	spinlock_t	lock;		/* tags, sess */
	struct msess	*sess[MUX_SESS + 1];
	struct mtag	*tags;		/* [NOTAG] */
	unsigned int	tnext;
	wait_queue_head_t tagwait;
	struct mutex	vlock;
	int		vstate;		/* 0 none, 1 asked, 2 done */
	int		vsid;
	u32		msize;
	struct completion versioned;
	struct kref	ref;
	bool		dead;
	struct task_struct *reader;
};

struct msess {
	struct mux	*mx;
	int		sid;
	struct file	*k;		/* our end of the session's pair */
	struct mutex	wlock;		/* writes to k */
	u32		trunc[8];	/* fids just opened with OTRUNC */
	int		ntrunc;
	u32		afid;		/* for Tattach (server's numbering) */
};

static bool muxdebug;
module_param(muxdebug, bool, 0644);
MODULE_PARM_DESC(muxdebug, "log the 9P messages of shared mounts");

static void trace(const char *dir, int sid, const u8 *m, int n)
{
	if (!muxdebug)
		return;
	if (m[4] == Rerror && n > 9)
		pr_info("mux %s s%d Rerror tag %u: %.*s\n", dir, sid,
			get_unaligned_le16(m + 5),
			min_t(int, get_unaligned_le16(m + 7), n - 9), m + 9);
	else if (m[4] == Twrite && n > 23)
		pr_info("mux %s s%d Twrite fid %#x: %.*s\n", dir, sid,
			get_unaligned_le32(m + 7), min(n - 23, 80), m + 23);
	else
		pr_info("mux %s s%d type %u tag %u len %d %*ph\n", dir, sid, m[4],
			get_unaligned_le16(m + 5), n, min(n, 48), m);
}

/*
 * Linux follows an open with O_TRUNC by a wstat of the length, which
 * Plan 9's mount driver never sends and servers such as rio refuse
 * for their files.  OTRUNC in the open did the work: answer it here.
 */
static void note_trunc(struct msess *s, const u8 *m, int n)
{
	if (n >= 12 && (m[11] & 0x10))		/* Topen with OTRUNC */
		s->trunc[s->ntrunc++ % ARRAY_SIZE(s->trunc)] =
			get_unaligned_le32(m + 7);
}

static bool is_trunc_wstat(struct msess *s, const u8 *m, int n)
{
	u32 fid = get_unaligned_le32(m + 7);
	int i;

	/*
	 * stat at 13: size[2] type[2] dev[4] qid[13] mode[4] atime[4]
	 * mtime[4] length[8] and four empty strings; Linux sets the times
	 */
	if (n != 13 + 2 + 47)
		return false;
	if (memchr_inv(m + 15, 0xff, 38 - 15) || memchr_inv(m + 46, 0, 8) ||
	    memchr_inv(m + 54, 0, 8))
		return false;
	for (i = 0; i < ARRAY_SIZE(s->trunc); i++)
		if (s->trunc[i] == fid) {
			s->trunc[i] = NOFID;
			return true;
		}
	return false;
}

static void reply_wstat(struct msess *s, u16 tag);

static LIST_HEAD(muxes);
static DEFINE_MUTEX(muxes_lock);

/* ---- socket pairs ---- */

#define P9_PIPEBUF	(640 * 1024)

int p9_socketpair(struct file **a, struct file **b)
{
	struct socket *s1, *s2;
	int err;

	err = sock_create(AF_UNIX, SOCK_STREAM, 0, &s1);
	if (err)
		return err;
	err = sock_create(AF_UNIX, SOCK_STREAM, 0, &s2);
	if (err) {
		sock_release(s1);
		return err;
	}
	err = s1->ops->socketpair(s1, s2);
	if (err) {
		sock_release(s1);
		sock_release(s2);
		return err;
	}
	/*
	 * A Plan 9 pipe takes 256 kB each way before a write waits.  Here an
	 * skb's overhead counts too: a write of 4 kB costs over 8 kB.
	 */
	WRITE_ONCE(s1->sk->sk_sndbuf, P9_PIPEBUF);
	WRITE_ONCE(s2->sk->sk_sndbuf, P9_PIPEBUF);
	*a = sock_alloc_file(s1, 0, NULL);
	if (IS_ERR(*a)) {
		sock_release(s2);
		return PTR_ERR(*a);
	}
	*b = sock_alloc_file(s2, 0, NULL);
	if (IS_ERR(*b)) {
		fput(*a);
		return PTR_ERR(*b);
	}
	return 0;
}

/* ---- message I/O ---- */

static int read_full(struct file *f, u8 *buf, size_t n)
{
	loff_t pos = 0;
	ssize_t r;

	while (n) {
		r = kernel_read(f, buf, n, &pos);
		if (r <= 0)
			return r ? r : -EPIPE;
		buf += r;
		n -= r;
	}
	return 0;
}

static int write_full(struct file *f, const u8 *buf, size_t n)
{
	loff_t pos = 0;
	ssize_t r;

	while (n) {
		r = kernel_write(f, buf, n, &pos);
		if (r <= 0)
			return r ? r : -EPIPE;
		buf += r;
		n -= r;
	}
	return 0;
}

/* one 9P message into buf; returns its size */
static int read_msg(struct file *f, u8 *buf)
{
	u32 size;
	int err;

	err = read_full(f, buf, 4);
	if (err)
		return err;
	size = get_unaligned_le32(buf);
	if (size < 7 || size > MUX_MSG)
		return -EMSGSIZE;
	err = read_full(f, buf + 4, size - 4);
	return err ? err : size;
}

static void sess_send(struct msess *s, const u8 *buf, size_t n)
{
	mutex_lock(&s->wlock);
	write_full(s->k, buf, n);
	mutex_unlock(&s->wlock);
}

/* a reply made here: Rversion or Rflush */
static void reply_version(struct msess *s, u16 tag, u32 msize)
{
	u8 m[19];

	put_unaligned_le32(sizeof(m), m);
	m[4] = Rversion;
	put_unaligned_le16(tag, m + 5);
	put_unaligned_le32(msize, m + 7);
	put_unaligned_le16(6, m + 11);
	memcpy(m + 13, "9P2000", 6);
	sess_send(s, m, sizeof(m));
}

static void reply_wstat(struct msess *s, u16 tag)
{
	u8 m[7];

	put_unaligned_le32(sizeof(m), m);
	m[4] = Rwstat;
	put_unaligned_le16(tag, m + 5);
	sess_send(s, m, sizeof(m));
}

static void reply_flush(struct msess *s, u16 tag)
{
	u8 m[7];

	put_unaligned_le32(sizeof(m), m);
	m[4] = Rflush;
	put_unaligned_le16(tag, m + 5);
	sess_send(s, m, sizeof(m));
}

/* ---- the mux ---- */

static void mux_release(struct kref *kref)
{
	struct mux *mx = container_of(kref, struct mux, ref);

	fput(mx->chan);
	if (mx->reader)
		put_task_struct(mx->reader);
	vfree(mx->tags);
	kfree(mx);
	module_put(THIS_MODULE);
}

static void mux_put(struct mux *mx)
{
	kref_put(&mx->ref, mux_release);
}

/* a free tag for (sid, otag), or -1 */
static int tag_alloc(struct mux *mx, int sid, u16 otag)
{
	unsigned int i, t;

	spin_lock(&mx->lock);
	for (i = 0; i < NOTAG; i++) {
		t = (mx->tnext + i) % NOTAG;
		if (!mx->tags[t].used) {
			mx->tags[t] = (struct mtag){ 1, sid, otag, 0, U32_MAX };
			mx->tnext = t + 1;
			spin_unlock(&mx->lock);
			return t;
		}
	}
	spin_unlock(&mx->lock);
	return -1;
}

static int tag_find(struct mux *mx, int sid, u16 otag)
{
	unsigned int t;
	int found = -1;

	spin_lock(&mx->lock);
	for (t = 0; t < NOTAG; t++)
		if (mx->tags[t].used && mx->tags[t].sid == sid &&
		    mx->tags[t].otag == otag && !mx->tags[t].flushof) {
			found = t;
			break;
		}
	spin_unlock(&mx->lock);
	return found;
}

static int mux_reader(void *arg)
{
	struct mux *mx = arg;
	struct msess *s;
	struct mtag mt;
	u8 *buf = vmalloc(MUX_MSG);
	int n, sid;
	u16 tag;

	allow_signal(SIGKILL);		/* the hang up of an unused channel */
	while (buf && (n = read_msg(mx->chan, buf)) > 0) {
		tag = get_unaligned_le16(buf + 5);
		if (buf[4] == Rversion && tag == NOTAG) {
			mx->msize = get_unaligned_le32(buf + 7);
			spin_lock(&mx->lock);
			s = mx->sess[mx->vsid];
			spin_unlock(&mx->lock);
			if (s)
				sess_send(s, buf, n);
			mx->vstate = 2;
			complete_all(&mx->versioned);
			continue;
		}
		spin_lock(&mx->lock);
		mt = mx->tags[tag];
		if (!mt.used) {
			spin_unlock(&mx->lock);
			continue;
		}
		mx->tags[tag].used = 0;
		if (mt.flushof)
			mx->tags[mt.flushof - 1].used = 0;
		sid = mt.sid;
		s = mx->sess[sid];
		spin_unlock(&mx->lock);
		wake_up(&mx->tagwait);
		if (!s)
			continue;
		/*
		 * A server may answer a Tread with more than was asked for
		 * (rio does, for wctl).  Plan 9's mount driver cuts the
		 * data to the count; Linux's 9P client drops the whole
		 * connection.  Cut it here.
		 */
		if (buf[4] == Rread && n >= 11 &&
		    get_unaligned_le32(buf + 7) > mt.rcount) {
			put_unaligned_le32(mt.rcount, buf + 7);
			n = 11 + mt.rcount;
			put_unaligned_le32(n, buf);
		}
		put_unaligned_le16(mt.otag, buf + 5);
		trace("<-", sid, buf, n);
		sess_send(s, buf, n);
	}
	vfree(buf);

	/* the server is gone: hang up on every session */
	mutex_lock(&muxes_lock);
	list_del(&mx->list);
	mutex_unlock(&muxes_lock);
	spin_lock(&mx->lock);
	mx->dead = true;
	for (sid = 1; sid <= MUX_SESS; sid++) {
		s = mx->sess[sid];
		if (s)
			kernel_sock_shutdown(sock_from_file(s->k), SHUT_RDWR);
	}
	spin_unlock(&mx->lock);
	complete_all(&mx->versioned);
	mux_put(mx);
	return 0;
}

/* rewrite the fid at @off to this session's range */
static bool fix_fid(u8 *buf, int n, int off, int sid)
{
	u32 fid;

	if (off + 4 > n)
		return false;
	fid = get_unaligned_le32(buf + off);
	if (fid == NOFID)
		return true;
	if (fid >> 24)
		return false;
	put_unaligned_le32(fid | (u32)sid << 24, buf + off);
	return true;
}

static int mux_writer(void *arg)
{
	struct msess *s = arg;
	struct mux *mx = s->mx;
	u8 *buf = vmalloc(MUX_MSG);
	int n, t, ot;
	u16 tag;
	bool ok;

	while (buf && !mx->dead && (n = read_msg(s->k, buf)) > 0) {
		tag = get_unaligned_le16(buf + 5);
		trace("->", s->sid, buf, n);
		if (buf[4] == Tversion) {
			u32 want = n >= 11 ? get_unaligned_le32(buf + 7) : 8192;

			mutex_lock(&mx->vlock);
			if (mx->vstate == 0) {
				mx->vstate = 1;
				mx->vsid = s->sid;
				mutex_lock(&mx->wlock);
				write_full(mx->chan, buf, n);
				mutex_unlock(&mx->wlock);
				wait_for_completion(&mx->versioned);
				mutex_unlock(&mx->vlock);
				continue;
			}
			mutex_unlock(&mx->vlock);
			reply_version(s, tag, min(want, mx->msize));
			continue;
		}
		if (buf[4] == Topen)
			note_trunc(s, buf, n);
		if (buf[4] == Twstat && is_trunc_wstat(s, buf, n)) {
			reply_wstat(s, tag);
			continue;
		}
		switch (buf[4]) {
		case Tauth:
			ok = fix_fid(buf, n, 7, s->sid);
			break;
		case Tattach:
			if (s->afid != NOFID && n >= 15 &&
			    get_unaligned_le32(buf + 11) == NOFID) {
				ok = fix_fid(buf, n, 7, s->sid);
				put_unaligned_le32(s->afid, buf + 11);
				break;
			}
			fallthrough;
		case Twalk:
			ok = fix_fid(buf, n, 7, s->sid) &&
			     fix_fid(buf, n, 11, s->sid);
			break;
		case Tflush:
			ok = true;
			break;
		default:
			ok = fix_fid(buf, n, 7, s->sid);
		}
		if (!ok)
			continue;		/* not something we can pass */
		ot = -1;
		if (buf[4] == Tflush && n >= 9) {
			ot = tag_find(mx, s->sid, get_unaligned_le16(buf + 7));
			if (ot < 0) {
				reply_flush(s, tag);
				continue;
			}
			put_unaligned_le16(ot, buf + 7);
		}
		wait_event(mx->tagwait,
			   (t = tag_alloc(mx, s->sid, tag)) >= 0 || mx->dead);
		if (t < 0)
			break;
		if (ot >= 0)
			mx->tags[t].flushof = ot + 1;
		if (buf[4] == Tread && n >= 23)
			mx->tags[t].rcount = get_unaligned_le32(buf + 19);
		put_unaligned_le16(t, buf + 5);
		mutex_lock(&mx->wlock);
		n = write_full(mx->chan, buf, n);
		mutex_unlock(&mx->wlock);
		if (n)
			break;
	}
	vfree(buf);

	spin_lock(&mx->lock);
	mx->sess[s->sid] = NULL;
	for (t = 0; t < NOTAG; t++)
		if (mx->tags[t].used && mx->tags[t].sid == s->sid)
			mx->tags[t].used = 0;
	for (t = 1; t <= MUX_SESS && !mx->sess[t]; t++)
		;
	/* the last session, and nobody else holds the channel: hang up */
	if (t > MUX_SESS && !mx->dead && file_count(mx->chan) == 1)
		send_sig(SIGKILL, mx->reader, 1);
	spin_unlock(&mx->lock);
	wake_up(&mx->tagwait);
	fput(s->k);
	kfree(s);
	mux_put(mx);
	return 0;
}

static struct mux *mux_get(struct file *chan)
{
	struct mux *mx;
	struct task_struct *t;

	mutex_lock(&muxes_lock);
	list_for_each_entry(mx, &muxes, list)
		if (mx->chan == chan && !mx->dead) {
			kref_get(&mx->ref);
			mutex_unlock(&muxes_lock);
			return mx;
		}
	mx = kzalloc(sizeof(*mx), GFP_KERNEL);
	if (!mx || !try_module_get(THIS_MODULE)) {
		kfree(mx);
		mutex_unlock(&muxes_lock);
		return ERR_PTR(-ENOMEM);
	}
	mx->tags = vzalloc(sizeof(*mx->tags) * NOTAG);
	if (!mx->tags) {
		kfree(mx);
		module_put(THIS_MODULE);
		mutex_unlock(&muxes_lock);
		return ERR_PTR(-ENOMEM);
	}
	mx->chan = get_file(chan);
	mutex_init(&mx->wlock);
	mutex_init(&mx->vlock);
	spin_lock_init(&mx->lock);
	init_waitqueue_head(&mx->tagwait);
	init_completion(&mx->versioned);
	kref_init(&mx->ref);		/* the reader's */
	kref_get(&mx->ref);		/* the caller's */
	list_add(&mx->list, &muxes);
	t = kthread_create(mux_reader, mx, "p9mux");
	if (!IS_ERR(t)) {
		mx->reader = get_task_struct(t);
		wake_up_process(t);
	}
	if (IS_ERR(t)) {
		list_del(&mx->list);
		mutex_unlock(&muxes_lock);
		mux_put(mx);
		mux_put(mx);
		return ERR_CAST(t);
	}
	mutex_unlock(&muxes_lock);
	return mx;
}

/*
 * A new session on the channel @fd; *@theirs is the 9P client's end.
 * Returns the session number.
 */
static int mux_session(int fd, u32 afid, struct file **theirs_out)
{
	struct file *chan, *ours, *theirs;
	struct msess *s;
	struct mux *mx;
	int sid, err;

	chan = fget(fd);
	if (!chan)
		return -EBADF;
	mx = mux_get(chan);
	fput(chan);
	if (IS_ERR(mx))
		return PTR_ERR(mx);
	err = -ENOMEM;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		goto out_mux;
	err = p9_socketpair(&ours, &theirs);
	if (err)
		goto out_s;
	s->mx = mx;
	s->k = ours;
	s->afid = afid;
	memset(s->trunc, 0xff, sizeof(s->trunc));
	mutex_init(&s->wlock);
	err = -EMFILE;
	spin_lock(&mx->lock);
	for (sid = 1; sid <= MUX_SESS; sid++)
		if (!mx->sess[sid])
			break;
	if (sid <= MUX_SESS && !mx->dead) {
		s->sid = sid;
		mx->sess[sid] = s;
		err = 0;
	}
	spin_unlock(&mx->lock);
	if (err)
		goto out_files;
	/* the writer owns s, ours and the caller's mux reference */
	if (IS_ERR(kthread_run(mux_writer, s, "p9mux/%d", sid))) {
		err = -ENOMEM;
		goto out_sess;
	}
	*theirs_out = theirs;
	return sid;

out_sess:
	spin_lock(&mx->lock);
	mx->sess[sid] = NULL;
	spin_unlock(&mx->lock);
out_files:
	fput(ours);
	fput(theirs);
out_s:
	kfree(s);
out_mux:
	mux_put(mx);
	return err;
}

/*
 * A new session for a mount on the channel @fd, attaching with @afid
 * (NOFID for none): returns a descriptor (close on exec) for the 9P
 * client's end.
 */
int p9_mux_session(int fd, u32 afid)
{
	struct file *theirs;
	int ufd, sid;

	ufd = get_unused_fd_flags(O_CLOEXEC);
	if (ufd < 0)
		return ufd;
	sid = mux_session(fd, afid, &theirs);
	if (sid < 0) {
		put_unused_fd(ufd);
		return sid;
	}
	fd_install(ufd, theirs);
	return ufd;
}

/* ---- fauth ---- */

#define AUTH_IOUNIT	8192

struct p9auth {
	struct file	*sess;		/* our end of the auth session */
	u32		afid;		/* the server's number for it */
	struct mutex	lock;
	u8		*buf;
	char		err[128];	/* the last Rerror */
};

/* one request in a->buf (n bytes) and its reply; returns its size */
static int auth_rpc(struct p9auth *a, int n)
{
	u8 type = a->buf[4];
	int r;

	put_unaligned_le32(n, a->buf);
	put_unaligned_le16(1, a->buf + 5);
	r = write_full(a->sess, a->buf, n);
	if (r)
		return r;
	r = read_msg(a->sess, a->buf);
	if (r < 0)
		return r;
	if (a->buf[4] == Rerror && r >= 9) {
		int len = min_t(int, get_unaligned_le16(a->buf + 7), r - 9);

		len = min_t(int, len, sizeof(a->err) - 1);
		memcpy(a->err, a->buf + 9, len);
		a->err[len] = 0;
		return -EREMOTEIO;
	}
	return a->buf[4] == type + 1 ? r : -EPROTO;
}

static int put_str(u8 *p, const char *str)
{
	int len = strlen(str);

	put_unaligned_le16(len, p);
	memcpy(p + 2, str, len);
	return 2 + len;
}

static ssize_t auth_read(struct file *f, char __user *ubuf, size_t n,
			 loff_t *pos)
{
	struct p9auth *a = f->private_data;
	ssize_t r;

	n = min_t(size_t, n, AUTH_IOUNIT);
	mutex_lock(&a->lock);
	a->buf[4] = Tread;
	put_unaligned_le32(a->afid & 0xffffff, a->buf + 7);
	put_unaligned_le64(*pos, a->buf + 11);
	put_unaligned_le32(n, a->buf + 19);
	r = auth_rpc(a, 23);
	if (r >= 11) {
		u32 count = get_unaligned_le32(a->buf + 7);

		r = min_t(u32, count, min_t(size_t, n, r - 11));
		if (copy_to_user(ubuf, a->buf + 11, r))
			r = -EFAULT;
		else
			*pos += r;
	} else if (r >= 0) {
		r = -EPROTO;
	} else if (r == -EREMOTEIO) {
		r = -EPERM;
	}
	mutex_unlock(&a->lock);
	return r;
}

static ssize_t auth_write(struct file *f, const char __user *ubuf, size_t n,
			  loff_t *pos)
{
	struct p9auth *a = f->private_data;
	ssize_t r;

	n = min_t(size_t, n, AUTH_IOUNIT);
	mutex_lock(&a->lock);
	a->buf[4] = Twrite;
	put_unaligned_le32(a->afid & 0xffffff, a->buf + 7);
	put_unaligned_le64(*pos, a->buf + 11);
	put_unaligned_le32(n, a->buf + 19);
	if (copy_from_user(a->buf + 23, ubuf, n)) {
		mutex_unlock(&a->lock);
		return -EFAULT;
	}
	r = auth_rpc(a, 23 + n);
	if (r >= 11) {
		r = min_t(u32, get_unaligned_le32(a->buf + 7), n);
		*pos += r;
	} else if (r >= 0) {
		r = -EPROTO;
	} else if (r == -EREMOTEIO) {
		r = -EPERM;
	}
	mutex_unlock(&a->lock);
	return r;
}

static int auth_release(struct inode *inode, struct file *f)
{
	struct p9auth *a = f->private_data;

	a->buf[4] = Tclunk;
	put_unaligned_le32(a->afid & 0xffffff, a->buf + 7);
	auth_rpc(a, 11);
	fput(a->sess);		/* ends the session's writer */
	kvfree(a->buf);
	kfree(a);
	return 0;
}

static const struct file_operations auth_fops = {
	.owner		= THIS_MODULE,
	.read		= auth_read,
	.write		= auth_write,
	.release	= auth_release,
	.llseek		= noop_llseek,
};

/*
 * fauth: Tauth on the channel @fd as @uname for @aname.  Returns a
 * descriptor for the auth file; on the server's Rerror, -EREMOTEIO
 * with its message in @err.
 */
int p9_mux_auth(int fd, const char *uname, const char *aname, char *err,
		size_t errlen)
{
	struct p9auth *a;
	struct file *f;
	int sid, n, r, ufd;

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return -ENOMEM;
	a->buf = kvmalloc(AUTH_IOUNIT + 64, GFP_KERNEL);
	if (!a->buf) {
		kfree(a);
		return -ENOMEM;
	}
	mutex_init(&a->lock);
	sid = mux_session(fd, NOFID, &a->sess);
	if (sid < 0) {
		r = sid;
		goto out_free;
	}
	a->afid = (u32)sid << 24;

	/* Tversion (answered by the mux once the channel has one) */
	a->buf[4] = Tversion;
	put_unaligned_le32(AUTH_IOUNIT + 24, a->buf + 7);
	n = 11 + put_str(a->buf + 11, "9P2000");
	put_unaligned_le32(n, a->buf);
	put_unaligned_le16(NOTAG, a->buf + 5);
	r = write_full(a->sess, a->buf, n);
	if (!r)
		r = read_msg(a->sess, a->buf);
	if (r < 0)
		goto out_sess;

	/* Tauth afid uname aname */
	a->buf[4] = Tauth;
	put_unaligned_le32(0, a->buf + 7);	/* the mux makes it a->afid */
	n = 11 + put_str(a->buf + 11, uname);
	n += put_str(a->buf + n, aname);
	r = auth_rpc(a, n);
	if (r < 0) {
		if (r == -EREMOTEIO)
			strscpy(err, a->err, errlen);
		goto out_sess;
	}

	ufd = get_unused_fd_flags(O_CLOEXEC);
	if (ufd < 0) {
		r = ufd;
		goto out_sess;
	}
	f = anon_inode_getfile("p9auth", &auth_fops, a, O_RDWR);
	if (IS_ERR(f)) {
		put_unused_fd(ufd);
		r = PTR_ERR(f);
		goto out_sess;
	}
	fd_install(ufd, f);
	return ufd;

out_sess:
	fput(a->sess);
out_free:
	kvfree(a->buf);
	kfree(a);
	return r;
}

/* the auth fid behind a descriptor from fauth, or NOFID */
u32 p9_mux_afid(int fd)
{
	struct file *f = fget(fd);
	u32 afid = NOFID;

	if (f) {
		if (f->f_op == &auth_fops)
			afid = ((struct p9auth *)f->private_data)->afid;
		fput(f);
	}
	return afid;
}
