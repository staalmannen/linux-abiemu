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
 * that asked.  The mux lives until the server hangs up.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/net.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/completion.h>
#include <linux/unaligned.h>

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
};

struct msess {
	struct mux	*mx;
	int		sid;
	struct file	*k;		/* our end of the session's pair */
	struct mutex	wlock;		/* writes to k */
	u32		trunc[8];	/* fids just opened with OTRUNC */
	int		ntrunc;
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
	t = kthread_run(mux_reader, mx, "p9mux");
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
 * A new session on the channel @fd: returns a descriptor (close on
 * exec) for the 9P client's end.
 */
int p9_mux_session(int fd)
{
	struct file *chan, *ours, *theirs;
	struct msess *s;
	struct mux *mx;
	int sid, err, ufd;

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
	ufd = get_unused_fd_flags(O_CLOEXEC);
	if (ufd < 0) {
		err = ufd;
		goto out_sess;
	}
	/* the writer owns s, ours and the caller's mux reference */
	if (IS_ERR(kthread_run(mux_writer, s, "p9mux/%d", sid))) {
		put_unused_fd(ufd);
		err = -ENOMEM;
		goto out_sess;
	}
	fd_install(ufd, theirs);
	return ufd;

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
