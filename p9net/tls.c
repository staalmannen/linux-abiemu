// SPDX-License-Identifier: GPL-2.0
/*
 * abi_p9net - /net/tls, Plan 9's TLS record layer (devtls, #a)
 *
 * Plan 9 does the TLS handshake in user space (libsec's tlshand.c) and
 * the record layer in the kernel.  A program opens /net/tls/clone,
 * reads the connection number, and writes "fd N version" to hand the
 * device a network connection.  The handshake then goes through the
 * hand file, one handshake message per record; "secret hashalg encalg
 * isclient base64" sets the keys, "changecipher" sends the change
 * cipher spec (and starts encrypting), and "opened" lets application
 * data through the data file.
 *
 *	/net/tls/clone		open: a new connection (the file is its ctl)
 *	/net/tls/encalgs	the ciphers known here
 *	/net/tls/hashalgs	the MACs known here
 *	/net/tls/N/ctl		reading gives N; the messages above, alert,
 *				hangup
 *	/net/tls/N/data		application data
 *	/net/tls/N/hand		handshake messages (one opener at a time)
 *	/net/tls/N/status	state, version, ciphers
 *	/net/tls/N/stats	bytes through data and hand
 *
 * This follows 9front's devtls closely (states, alerts, the order of
 * checks, error strings), with Linux's crypto API in place of libsec:
 * AES-CBC with HMAC-SHA1 or HMAC-SHA256, AES-GCM and ChaCha20-Poly1305
 * (RFC 7539), the ciphers 9front's tlshand.c offers.  SSL 3, RC4,
 * 3DES and the draft 64-bit-nonce ChaCha are left out; tlshand.c
 * reads encalgs and does not offer what is not there.
 *
 * Records are read from the network connection into a buffer that is
 * only consumed once a whole record is there, so a signal while
 * waiting loses nothing.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/uio.h>
#include <linux/poll.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/unaligned.h>
#include <crypto/aead.h>
#include <crypto/hash.h>
#include <crypto/skcipher.h>
#include <crypto/algapi.h>

#include "p9net.h"

enum {
	MaxRecLen	= 1 << 14,	/* largest record payload */
	MaxCipherRecLen	= MaxRecLen + 2048,
	RecHdrLen	= 5,
	MaxMacLen	= 32,
	RecBuf		= RecHdrLen + MaxCipherRecLen + 64,
	MaxTls		= 256,

	SSL3Version	= 0x0300,
	TLS11Version	= 0x0302,
	MinProtoVersion	= 0x0300,	/* what a record may carry */
	MaxProtoVersion	= 0x03ff,

	/* connection states */
	SHandshake	= 1 << 0,
	SOpen		= 1 << 1,
	SRClose		= 1 << 2,
	SLClose		= 1 << 3,
	SAlert		= 1 << 5,
	SError		= 1 << 6,
	SClosed		= 1 << 7,

	/* record types */
	RChangeCipherSpec = 20,
	RAlert,
	RHandshake,
	RApplication,

	/* alerts */
	ECloseNotify		= 0,
	EUnexpectedMessage	= 10,
	EBadRecordMac		= 20,
	EDecryptionFailed	= 21,
	ERecordOverflow		= 22,
	EDecompressionFailure	= 30,
	EHandshakeFailure	= 40,
	ENoCertificate		= 41,
	EBadCertificate		= 42,
	EUnsupportedCertificate	= 43,
	ECertificateRevoked	= 44,
	ECertificateExpired	= 45,
	ECertificateUnknown	= 46,
	EIllegalParameter	= 47,
	EUnknownCa		= 48,
	EAccessDenied		= 49,
	EDecodeError		= 50,
	EDecryptError		= 51,
	EExportRestriction	= 60,
	EProtocolVersion	= 70,
	EInsufficientSecurity	= 71,
	EInternalError		= 80,
	EUserCanceled		= 90,
	ENoRenegotiation	= 100,
	EUnrecognizedName	= 112,
};

static const struct {
	u8		err, tlserr, fatal;
	const char	*msg;
} tlserrs[] = {
	{ ECloseNotify, ECloseNotify, 0, "close notify" },
	{ EUnexpectedMessage, EUnexpectedMessage, 1, "unexpected message" },
	{ EBadRecordMac, EBadRecordMac, 1, "bad record mac" },
	{ EDecryptionFailed, EDecryptionFailed, 1, "decryption failed" },
	{ ERecordOverflow, ERecordOverflow, 1, "record too long" },
	{ EDecompressionFailure, EDecompressionFailure, 1, "decompression failed" },
	{ EHandshakeFailure, EHandshakeFailure, 1, "could not negotiate acceptable security parameters" },
	{ ENoCertificate, ECertificateUnknown, 1, "no appropriate certificate available" },
	{ EBadCertificate, EBadCertificate, 1, "corrupted or invalid certificate" },
	{ EUnsupportedCertificate, EUnsupportedCertificate, 1, "unsupported certificate type" },
	{ ECertificateRevoked, ECertificateRevoked, 1, "revoked certificate" },
	{ ECertificateExpired, ECertificateExpired, 1, "expired certificate" },
	{ ECertificateUnknown, ECertificateUnknown, 1, "unacceptable certificate" },
	{ EIllegalParameter, EIllegalParameter, 1, "illegal parameter" },
	{ EUnknownCa, EUnknownCa, 1, "unknown certificate authority" },
	{ EAccessDenied, EAccessDenied, 1, "access denied" },
	{ EDecodeError, EDecodeError, 1, "error decoding message" },
	{ EDecryptError, EDecryptError, 1, "error decrypting message" },
	{ EExportRestriction, EExportRestriction, 1, "export restriction violated" },
	{ EProtocolVersion, EProtocolVersion, 1, "protocol version not supported" },
	{ EInsufficientSecurity, EInsufficientSecurity, 1, "stronger security routines required" },
	{ EInternalError, EInternalError, 1, "internal error" },
	{ EUserCanceled, EUserCanceled, 0, "handshake canceled by user" },
	{ ENoRenegotiation, ENoRenegotiation, 0, "no renegotiation" },
};

/* ---- error strings ---- */

/* abi_plan9's, when it is loaded: what a Plan 9 program's errstr says */
extern void p9_errsave_set(const char *s) __weak;

static int tls_err(const char *msg, int err)
{
	void (*set)(const char *) = symbol_get(p9_errsave_set);

	if (set) {
		set(msg);
		symbol_put(p9_errsave_set);
	}
	return err;
}

/* ---- algorithms ---- */

enum { K_CLEAR, K_CBC, K_AEAD };

struct secret {
	const char		*encalg, *hashalg;
	int			kind;
	bool			gcm;
	int			block;		/* CBC block size */
	int			maclen;		/* MAC or AEAD tag */
	int			recivlen;	/* explicit IV in each record */
	struct crypto_shash	*mac;
	struct crypto_sync_skcipher *cbc;
	struct crypto_aead	*aead;
	u8			iv[16];		/* CBC chaining */
	u8			nonce[12];	/* AEAD: the fixed part */
	u8			reqiv[16];	/* AEAD: this record's nonce */
	u8			aad[16];	/* AEAD: kept off the stack */
};

static const struct hashalg {
	const char	*name;
	int		maclen;
	const char	*crypto;
} hashtab[] = {
	{ "clear", 0, NULL },
	{ "md5", 16, "hmac(md5)" },
	{ "sha1", 20, "hmac(sha1)" },
	{ "sha256", 32, "hmac(sha256)" },
};

static const struct encalg {
	const char	*name;
	int		keylen, ivlen, kind;
	bool		gcm;
	const char	*crypto;
} enctab[] = {
	{ "clear", 0, 0, K_CLEAR, false, NULL },
	{ "aes_128_cbc", 16, 16, K_CBC, false, "cbc(aes)" },
	{ "aes_256_cbc", 32, 16, K_CBC, false, "cbc(aes)" },
	{ "ccpoly96_aead", 32, 12, K_AEAD, false, "rfc7539(chacha20,poly1305)" },
	{ "aes_128_gcm_aead", 16, 4, K_AEAD, true, "gcm(aes)" },
	{ "aes_256_gcm_aead", 32, 4, K_AEAD, true, "gcm(aes)" },
};

static char encalgs[256], hashalgs[64];

/* for tests: offer only these ciphers (space separated); empty: all */
static char tlsciphers[256];
module_param_string(tlsciphers, tlsciphers, sizeof(tlsciphers), 0644);
MODULE_PARM_DESC(tlsciphers, "offer only these /net/tls/encalgs");

static void free_secret(struct secret *s)
{
	if (!s)
		return;
	if (s->mac)
		crypto_free_shash(s->mac);
	if (s->cbc)
		crypto_free_sync_skcipher(s->cbc);
	if (s->aead)
		crypto_free_aead(s->aead);
	kfree_sensitive(s);
}

static struct secret *new_secret(const struct hashalg *ha,
				 const struct encalg *ea, const u8 *mackey,
				 const u8 *key, const u8 *iv)
{
	struct secret *s = kzalloc(sizeof(*s), GFP_KERNEL);
	int err = 0;

	if (!s)
		return ERR_PTR(-ENOMEM);
	s->encalg = ea->name;
	s->hashalg = ha->name;
	s->kind = ea->kind;
	s->gcm = ea->gcm;
	if (ha->crypto) {
		s->mac = crypto_alloc_shash(ha->crypto, 0, 0);
		if (IS_ERR(s->mac)) {
			err = PTR_ERR(s->mac);
			s->mac = NULL;
			goto out;
		}
		s->maclen = ha->maclen;
		err = crypto_shash_setkey(s->mac, mackey, ha->maclen);
		if (err)
			goto out;
	}
	switch (ea->kind) {
	case K_CBC:
		s->cbc = crypto_alloc_sync_skcipher(ea->crypto, 0, 0);
		if (IS_ERR(s->cbc)) {
			err = PTR_ERR(s->cbc);
			s->cbc = NULL;
			goto out;
		}
		err = crypto_sync_skcipher_setkey(s->cbc, key, ea->keylen);
		s->block = 16;
		memcpy(s->iv, iv, 16);
		break;
	case K_AEAD:
		/* synchronous only: requests are on this thread */
		s->aead = crypto_alloc_aead(ea->crypto, 0, CRYPTO_ALG_ASYNC);
		if (IS_ERR(s->aead)) {
			err = PTR_ERR(s->aead);
			s->aead = NULL;
			goto out;
		}
		err = crypto_aead_setkey(s->aead, key, ea->keylen) ?:
		      crypto_aead_setauthsize(s->aead, 16);
		s->maclen = 16;		/* the tag, whatever the hash */
		if (ea->gcm) {
			/* 4-byte salt; the rest, sent in each record */
			s->recivlen = 8;
			memcpy(s->nonce, iv, 4);
			get_random_bytes(s->nonce + 4, 8);
		} else {
			memcpy(s->nonce, iv, 12);
		}
		break;
	}
out:
	if (err) {
		free_secret(s);
		return ERR_PTR(err);
	}
	return s;
}

static int tls_mac(struct secret *s, const u8 *aad, int aadlen,
		   const u8 *body, int n, u8 *out)
{
	SHASH_DESC_ON_STACK(d, s->mac);

	d->tfm = s->mac;
	return crypto_shash_init(d) ?: crypto_shash_update(d, aad, aadlen) ?:
	       crypto_shash_update(d, body, n) ?: crypto_shash_final(d, out);
}

static int cbc_crypt(struct secret *s, u8 *buf, int n, bool enc)
{
	SYNC_SKCIPHER_REQUEST_ON_STACK(req, s->cbc);
	struct scatterlist sg;
	u8 iv[16], last[16];
	int err;

	if (n <= 0 || n % s->block)
		return -EINVAL;
	memcpy(iv, s->iv, 16);
	memcpy(last, buf + n - 16, 16);
	sg_init_one(&sg, buf, n);
	skcipher_request_set_sync_tfm(req, s->cbc);
	skcipher_request_set_callback(req, 0, NULL, NULL);
	skcipher_request_set_crypt(req, &sg, &sg, n, iv);
	err = enc ? crypto_skcipher_encrypt(req) : crypto_skcipher_decrypt(req);
	skcipher_request_zero(req);
	/* chain: the next record's IV is this one's last cipher block */
	memcpy(s->iv, enc ? buf + n - 16 : last, 16);
	return err;
}

/* CBC: pad to the block; the last byte says how much padding */
static int blockpad(u8 *buf, int n, int block)
{
	int nn = n + block, pad;

	nn -= nn % block;
	pad = nn - (n + 1);
	while (n < nn)
		buf[n++] = pad;
	return nn;
}

static int tlsunpad(const u8 *buf, int n, int block)
{
	int pad = buf[n - 1], nn = n - 1 - pad;

	if (nn <= 0 || n % block)
		return -1;
	while (--n > nn)
		if (pad != buf[n - 1])
			return -1;
	return nn;
}

/* encrypt n bytes in place; returns the new length */
static int sec_enc(struct secret *s, u8 *buf, int n)
{
	if (s->kind != K_CBC)
		return n;
	n = blockpad(buf, n, s->block);
	return cbc_crypt(s, buf, n, true) ?: n;
}

/* decrypt in place; returns the length without padding, or -1 */
static int sec_dec(struct secret *s, u8 *buf, int n)
{
	if (s->kind != K_CBC)
		return n;
	if (cbc_crypt(s, buf, n, false))
		return -1;
	return tlsunpad(buf, n, s->block);
}

/* this record's nonce: from the sequence number (aad[0..7]) */
static void aead_nonce(struct secret *s, const u8 *aad, const u8 *reciv)
{
	int i;

	memcpy(s->reqiv, s->nonce, 12);
	if (s->gcm && reciv) {			/* decrypting */
		memcpy(s->reqiv + 4, reciv, 8);
		return;
	}
	for (i = 0; i < 8; i++)
		s->reqiv[4 + i] ^= aad[i];
}

/*
 * AEAD in place.  Encrypting, len is the plain text and the tag goes
 * after it; decrypting, len includes the tag.  Returns the length of
 * the result, or a negative error.
 */
static int aead_crypt(struct secret *s, const u8 *aad, int aadlen, u8 *data,
		      int len, bool enc)
{
	struct aead_request *req;
	struct scatterlist sg[2];
	int err;

	if (!enc && len < s->maclen)
		return -EBADMSG;
	req = aead_request_alloc(s->aead, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	memcpy(s->aad, aad, aadlen);
	sg_init_table(sg, 2);
	sg_set_buf(&sg[0], s->aad, aadlen);
	sg_set_buf(&sg[1], data, enc ? len + s->maclen : len);
	aead_request_set_callback(req, 0, NULL, NULL);
	aead_request_set_ad(req, aadlen);
	aead_request_set_crypt(req, sg, sg, len, s->reqiv);
	err = enc ? crypto_aead_encrypt(req) : crypto_aead_decrypt(req);
	aead_request_free(req);
	if (err)
		return err;
	return enc ? len + s->maclen : len - s->maclen;
}

/* TLS: seq[8] type[1] version[2] length[2] */
static int pack_aad(u64 seq, const u8 *hdr, u8 *aad)
{
	put_unaligned_be64(seq, aad);
	memcpy(aad + 8, hdr, RecHdrLen);
	return 8 + RecHdrLen;
}

/* Plan 9's enc64 alphabet; '=' and anything else ends the input */
static int dec64(u8 *out, int lim, const char *in)
{
	unsigned int b24 = 0;
	int i = 0, n = 0, v;

	for (; *in; in++) {
		char c = *in;

		if (c >= 'A' && c <= 'Z')
			v = c - 'A';
		else if (c >= 'a' && c <= 'z')
			v = c - 'a' + 26;
		else if (c >= '0' && c <= '9')
			v = c - '0' + 52;
		else if (c == '+')
			v = 62;
		else if (c == '/')
			v = 63;
		else if (c == '\n' || c == ' ')
			continue;
		else
			break;
		b24 = b24 << 6 | v;
		if (++i == 4) {
			if (n + 3 > lim)
				return -1;
			out[n++] = b24 >> 16;
			out[n++] = b24 >> 8;
			out[n++] = b24;
			i = 0;
			b24 = 0;
		}
	}
	if (i == 2 && n < lim) {
		out[n++] = b24 >> 4;
	} else if (i == 3 && n + 2 <= lim) {
		out[n++] = b24 >> 10;
		out[n++] = b24 >> 2;
	}
	return n;
}

/* ---- connections ---- */

struct oneway {
	struct mutex	io;		/* the direction's records */
	struct mutex	seclock;	/* sec, new, seq */
	u64		seq;
	struct secret	*sec;		/* in use */
	struct secret	*new;		/* after the change cipher spec */
};

struct hmsg {
	struct list_head list;
	int		type;		/* RHandshake, or RAlert: an error */
	int		len;
	u8		data[];
};

struct tlsconv {
	int		id;
	int		ref;		/* open files; 0: free */
	struct mutex	lock;		/* ref */
	struct dentry	*dir;

	struct file	*chan;		/* the network connection */
	int		version;
	bool		verset, opened;
	spinlock_t	statelk;
	int		state;
	char		err[128];	/* for handshake reads */
	u64		handin, handout, datain, dataout;

	struct oneway	in, out;
	u8		*unproc;	/* read from chan, not yet a record */
	int		nunproc;
	u8		*inbuf;		/* the record being read */
	u8		*processed;	/* application data not yet read */
	int		plen;
	u8		*outbuf;	/* the record being written */

	/* the handshake queue, while hand is open */
	spinlock_t	hqlock;
	bool		hqopen;
	struct list_head hq;
	wait_queue_head_t hwait;
	struct mutex	hqread;
	struct hmsg	*hproc;		/* the message being read */
	int		hpoff;
};

static DEFINE_MUTEX(tls_lock);
static struct tlsconv *tlsconvs[MaxTls];
static struct dentry *tls_dir;

static void set_state(struct tlsconv *t, int new, int old)
{
	spin_lock(&t->statelk);
	if (t->state & old)
		t->state = new;
	spin_unlock(&t->statelk);
}

static int get_state(struct tlsconv *t)
{
	int s;

	spin_lock(&t->statelk);
	s = t->state;
	spin_unlock(&t->statelk);
	return s;
}

/* queue a message for the next hand read */
static void hand_put(struct tlsconv *t, int type, const void *data, int len)
{
	struct hmsg *m = kmalloc(struct_size(m, data, len + 1), GFP_KERNEL);

	if (!m)
		return;
	m->type = type;
	m->len = len;
	memcpy(m->data, data, len);
	m->data[len] = 0;
	spin_lock(&t->hqlock);
	if (t->hqopen) {
		list_add_tail(&m->list, &t->hq);
		m = NULL;
	}
	spin_unlock(&t->hqlock);
	kfree(m);
	wake_up_interruptible(&t->hwait);
}

/* make the next hand operation fail with msg */
static void alert_hand(struct tlsconv *t, const char *msg)
{
	hand_put(t, RAlert, msg, strlen(msg));
}

static void tls_error(struct tlsconv *t, const char *msg)
{
	int s;

	spin_lock(&t->statelk);
	s = t->state;
	t->state = SError;
	if (s != SError)
		strscpy(t->err, msg, sizeof(t->err));
	spin_unlock(&t->statelk);
	if (s != SError)
		alert_hand(t, msg);
}

static void tls_closed(struct tlsconv *t, int new)
{
	spin_lock(&t->statelk);
	if (t->state == SOpen || t->state == SHandshake)
		t->state = new;
	else if ((new | t->state) == (SRClose | SLClose))
		t->state = SClosed;
	spin_unlock(&t->statelk);
	alert_hand(t, "close notify");
}

static int checkstate(struct tlsconv *t, bool ishand, int ok)
{
	int state = get_state(t);

	if (state & ok)
		return 0;
	switch (state) {
	case SError:
	case SAlert:
		if (ishand) {
			char err[128];

			spin_lock(&t->statelk);
			strscpy(err, t->err, sizeof(err));
			spin_unlock(&t->statelk);
			return tls_err(err, -EIO);
		}
		return tls_err("tls error", -EIO);
	case SRClose:
	case SLClose:
	case SClosed:
		return tls_err("tls hungup", -EPIPE);
	}
	return tls_err("tls improperly configured", -EINVAL);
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

static void send_alert(struct tlsconv *t, int err);

/*
 * Write one record of n <= MaxRecLen bytes, encrypted with the
 * current secret.  A change cipher spec switches to the new one.
 */
static int recwrite(struct tlsconv *t, int type, const u8 *src, int n)
{
	struct oneway *out = &t->out;
	struct secret *sec;
	u8 *p = t->outbuf, aad[16];
	int err, ok, maclen = 0, ivlen = 0;

	if (mutex_lock_interruptible(&out->io))
		return -ERESTARTSYS;
	if (type == RApplication) {
		err = checkstate(t, false, SOpen);
		if (err)
			goto out;
	}
	ok = SHandshake | SOpen | SRClose;
	if (type == RAlert)
		ok |= SAlert;
	err = checkstate(t, type != RApplication, ok);
	if (err)
		goto out;

	mutex_lock(&out->seclock);
	if (type == RChangeCipherSpec && !out->new) {
		mutex_unlock(&out->seclock);
		err = tls_err("change cipher without a new cipher", -EINVAL);
		goto out;
	}
	sec = out->sec;
	if (sec) {
		maclen = sec->maclen;
		ivlen = sec->recivlen;
		if (t->version >= TLS11Version && !ivlen)
			ivlen = sec->block;
	}
	memcpy(p + RecHdrLen + ivlen, src, n);
	p[0] = type;
	put_unaligned_be16(t->version, p + 1);
	put_unaligned_be16(n, p + 3);
	if (sec) {
		int aadlen = pack_aad(out->seq++, p, aad);

		if (sec->kind == K_AEAD) {
			aead_nonce(sec, aad, NULL);
			if (sec->gcm)
				memcpy(p + RecHdrLen, sec->reqiv + 4, 8);
			n = aead_crypt(sec, aad, aadlen, p + RecHdrLen + ivlen,
				       n, true);
			if (n >= 0)
				n += ivlen;
		} else {
			if (ivlen)
				get_random_bytes(p + RecHdrLen, ivlen);
			if (maclen)
				err = tls_mac(sec, aad, aadlen,
					      p + RecHdrLen + ivlen, n,
					      p + RecHdrLen + ivlen + n);
			n = err ?: sec_enc(sec, p + RecHdrLen, ivlen + n + maclen);
		}
		if (n < 0) {
			mutex_unlock(&out->seclock);
			tls_error(t, "encryption failed");
			err = tls_err("encryption failed", n);
			goto out;
		}
		put_unaligned_be16(n, p + 3);
	}
	if (type == RChangeCipherSpec) {
		free_secret(out->sec);
		out->sec = out->new;
		out->new = NULL;
		out->seq = 0;
	}
	mutex_unlock(&out->seclock);

	err = write_full(t->chan, p, RecHdrLen + n);
	if (err) {
		tls_error(t, "channel error");
		err = tls_err("channel error", err == -ERESTARTSYS ? -EINTR : err);
	}
out:
	mutex_unlock(&out->io);
	return err;
}

static void send_alert(struct tlsconv *t, int err)
{
	const char *msg = "tls unknown alert";
	int i, fatal = 1;
	u8 b[2];

	for (i = 0; i < ARRAY_SIZE(tlserrs); i++)
		if (tlserrs[i].err == err) {
			msg = tlserrs[i].msg;
			err = tlserrs[i].tlserr;
			fatal = tlserrs[i].fatal;
			break;
		}
	b[0] = fatal + 1;
	b[1] = err;
	if (fatal)
		set_state(t, SAlert, SOpen | SHandshake | SRClose);
	recwrite(t, RAlert, b, 2);
	if (fatal)
		tls_error(t, msg);
}

/* a fatal alert from the other side */
static int rcv_alert(struct tlsconv *t, int err)
{
	const char *s = "unknown error";
	int i;

	for (i = 0; i < ARRAY_SIZE(tlserrs); i++)
		if (tlserrs[i].err == err) {
			s = tlserrs[i].msg;
			break;
		}
	tls_error(t, s);
	return tls_err(t->opened ? "tls error" : s, -EIO);
}

/* something wrong in what came in: tell the other side, and fail */
static __printf(3, 4) int rcv_error(struct tlsconv *t, int err,
				    const char *fmt, ...)
{
	char msg[128];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	send_alert(t, err);
	return tls_err(t->opened ? "tls error" : msg, -EIO);
}

/* have at least n bytes read from the connection */
static int ensure(struct tlsconv *t, int n)
{
	while (t->nunproc < n) {
		loff_t pos = 0;
		ssize_t r;

		r = kernel_read(t->chan, t->unproc + t->nunproc,
				RecBuf - t->nunproc, &pos);
		if (r == -ERESTARTSYS || r == -EINTR || r == -EAGAIN)
			return r;		/* what was read stays */
		if (r <= 0) {
			tls_error(t, "channel error");
			return tls_err("tls hungup", r ? r : -EPIPE);
		}
		t->nunproc += r;
	}
	return 0;
}

static void consume(struct tlsconv *t, int n)
{
	t->nunproc -= n;
	memmove(t->unproc, t->unproc + n, t->nunproc);
}

/* read and act on one record; with in.io held */
static int recread(struct tlsconv *t)
{
	struct oneway *in = &t->in;
	u8 hdr[RecHdrLen], aad[16], hmac[MaxMacLen], *p;
	int type, ver, len, unpad = 0, ivlen, err;
	struct secret *sec;

	err = ensure(t, RecHdrLen);
	if (err)
		return err;
	memcpy(hdr, t->unproc, RecHdrLen);
	if (t->handin == 0 && (hdr[0] & 0x80))
		return rcv_error(t, EProtocolVersion,
				 "SSL2-format records are not supported");
	type = hdr[0];
	ver = get_unaligned_be16(hdr + 1);
	len = get_unaligned_be16(hdr + 3);
	if (ver != t->version &&
	    (t->verset || ver < MinProtoVersion || ver > MaxProtoVersion))
		return rcv_error(t, EProtocolVersion,
				 "devtls expected ver=%x%s, saw (len=%d) type=%x ver=%x",
				 t->version, t->verset ? "/set" : "", len, type, ver);
	if (len > MaxCipherRecLen || len <= 0)
		return rcv_error(t, ERecordOverflow,
				 "bad record message length %d", len);
	err = ensure(t, RecHdrLen + len);
	if (err)
		return err;
	p = t->inbuf;
	memcpy(p, t->unproc + RecHdrLen, len);
	consume(t, RecHdrLen + len);

	mutex_lock(&in->seclock);
	sec = in->sec;
	if (sec) {
		int aadlen;

		if (sec->kind == K_AEAD)
			unpad = len;
		else
			unpad = sec_dec(sec, p, len);
		ivlen = sec->recivlen;
		if (t->version >= TLS11Version && !ivlen)
			ivlen = sec->block;
		len -= ivlen;
		if (len < 0) {
			mutex_unlock(&in->seclock);
			return rcv_error(t, EDecodeError, "runt record message");
		}
		unpad -= ivlen;
		p += ivlen;
		if (unpad >= sec->maclen)
			len = unpad - sec->maclen;
		put_unaligned_be16(len, hdr + 3);
		aadlen = pack_aad(in->seq++, hdr, aad);
		if (sec->kind == K_AEAD) {
			aead_nonce(sec, aad, p - ivlen);
			len = aead_crypt(sec, aad, aadlen, p, unpad, false);
			if (len < 0) {
				mutex_unlock(&in->seclock);
				return rcv_error(t, EBadRecordMac,
						 "record mac mismatch");
			}
		} else if (sec->maclen) {
			if (unpad < sec->maclen) {
				mutex_unlock(&in->seclock);
				return rcv_error(t, EBadRecordMac,
						 "short record mac");
			}
			if (tls_mac(sec, aad, aadlen, p, len, hmac) ||
			    crypto_memneq(hmac, p + len, sec->maclen)) {
				mutex_unlock(&in->seclock);
				return rcv_error(t, EBadRecordMac,
						 "record mac mismatch");
			}
		}
	}
	mutex_unlock(&in->seclock);
	if (len < 0)
		return rcv_error(t, EDecodeError, "runt record message");

	switch (type) {
	default:
		return rcv_error(t, EIllegalParameter,
				 "invalid record message %#x", type);
	case RChangeCipherSpec:
		if (len != 1 || p[0] != 1)
			return rcv_error(t, EDecodeError,
					 "invalid change cipher spec");
		mutex_lock(&in->seclock);
		if (!in->new) {
			mutex_unlock(&in->seclock);
			return rcv_error(t, EUnexpectedMessage,
					 "unexpected change cipher spec");
		}
		free_secret(in->sec);
		in->sec = in->new;
		in->new = NULL;
		in->seq = 0;
		mutex_unlock(&in->seclock);
		break;
	case RAlert:
		if (len != 2)
			return rcv_error(t, EDecodeError, "invalid alert");
		if (p[0] == 2)
			return rcv_alert(t, p[1]);
		if (p[0] != 1)
			return rcv_error(t, EIllegalParameter,
					 "invalid alert fatal code");
		/* pass the harmless ones to the handshaker */
		switch (p[1]) {
		case ECloseNotify:
			tls_closed(t, SRClose);
			return tls_err(t->opened ? "tls hungup" : "close notify",
				       -EPIPE);
		case ENoRenegotiation:
			alert_hand(t, "no renegotiation");
			break;
		case EUserCanceled:
			alert_hand(t, "handshake canceled by user");
			break;
		case EUnrecognizedName:
			break;		/* after SNI; can be ignored */
		default:
			return rcv_error(t, EIllegalParameter,
					 "invalid alert code");
		}
		break;
	case RHandshake:
		spin_lock(&t->hqlock);
		err = t->hqopen;
		spin_unlock(&t->hqlock);
		if (err)
			hand_put(t, RHandshake, p, len);
		else if (t->verset)
			send_alert(t, ENoRenegotiation);
		break;
	case RApplication:
		if (!t->opened)
			return rcv_error(t, EUnexpectedMessage,
					 "application message received before handshake completed");
		t->processed = p;
		t->plen = len;
		break;
	}
	return 0;
}

static void tls_hangup(struct tlsconv *t)
{
	mutex_lock(&t->in.io);
	t->nunproc = 0;
	t->plen = 0;
	mutex_unlock(&t->in.io);
	set_state(t, SClosed, ~0);
}

/* ---- files ---- */

enum { T_CTL, T_DATA, T_HAND, T_STATUS, T_STATS, T_NFILES };
static const char *const tls_files[] = {
	[T_CTL] = "ctl", [T_DATA] = "data", [T_HAND] = "hand",
	[T_STATUS] = "status", [T_STATS] = "stats",
};
static const struct file_operations tls_fops[T_NFILES];

static void tls_mkdir(struct tlsconv *t)
{
	char name[12];
	int i;

	if (!tls_dir || t->dir)
		return;
	snprintf(name, sizeof(name), "%d", t->id);
	t->dir = p9net_add(tls_dir, name, S_IFDIR | 0555, NULL, NULL);
	if (!t->dir)
		return;
	for (i = 0; i < T_NFILES; i++)
		p9net_add(t->dir, tls_files[i],
			  S_IFREG | (i >= T_STATUS ? 0444 : 0666),
			  &tls_fops[i], t);
}

static struct tlsconv *tls_alloc(void)
{
	struct tlsconv *t;
	int i;

	mutex_lock(&tls_lock);
	for (i = 0; i < MaxTls; i++) {
		t = tlsconvs[i];
		if (!t) {
			t = kzalloc(sizeof(*t), GFP_KERNEL);
			if (!t)
				break;
			t->unproc = kmalloc(RecBuf, GFP_KERNEL);
			t->inbuf = kmalloc(RecBuf, GFP_KERNEL);
			t->outbuf = kmalloc(RecBuf, GFP_KERNEL);
			if (!t->unproc || !t->inbuf || !t->outbuf) {
				kfree(t->unproc);
				kfree(t->inbuf);
				kfree(t->outbuf);
				kfree(t);
				break;
			}
			t->id = i;
			mutex_init(&t->lock);
			mutex_init(&t->in.io);
			mutex_init(&t->in.seclock);
			mutex_init(&t->out.io);
			mutex_init(&t->out.seclock);
			mutex_init(&t->hqread);
			spin_lock_init(&t->statelk);
			spin_lock_init(&t->hqlock);
			INIT_LIST_HEAD(&t->hq);
			init_waitqueue_head(&t->hwait);
			tlsconvs[i] = t;
			tls_mkdir(t);
		}
		mutex_lock(&t->lock);
		if (t->ref == 0) {
			t->ref = 1;
			t->state = SClosed;
			t->version = 0;
			t->verset = t->opened = false;
			t->err[0] = 0;
			t->handin = t->handout = t->datain = t->dataout = 0;
			t->in.seq = t->out.seq = 0;
			t->nunproc = t->plen = 0;
			mutex_unlock(&t->lock);
			mutex_unlock(&tls_lock);
			return t;
		}
		mutex_unlock(&t->lock);
	}
	mutex_unlock(&tls_lock);
	return NULL;
}

static void tls_put(struct tlsconv *t)
{
	mutex_lock(&t->lock);
	if (--t->ref > 0) {
		mutex_unlock(&t->lock);
		return;
	}
	if (t->chan && (get_state(t) & (SOpen | SHandshake | SRClose)))
		send_alert(t, ECloseNotify);
	tls_hangup(t);
	if (t->chan) {
		fput(t->chan);
		t->chan = NULL;
	}
	free_secret(t->in.sec);
	free_secret(t->in.new);
	free_secret(t->out.sec);
	free_secret(t->out.new);
	t->in.sec = t->in.new = t->out.sec = t->out.new = NULL;
	mutex_unlock(&t->lock);
}

static int tls_open(struct inode *inode, struct file *f)
{
	struct tlsconv *t = inode->i_private;
	struct hmsg *m, *n;
	bool busy = false;

	mutex_lock(&t->lock);
	if (t->ref == 0) {
		mutex_unlock(&t->lock);
		return tls_err("must open connection using clone", -ENOENT);
	}
	if (inode->i_fop == &tls_fops[T_HAND]) {
		spin_lock(&t->hqlock);
		if (t->hqopen) {
			busy = true;
		} else {
			t->hqopen = true;
			list_for_each_entry_safe(m, n, &t->hq, list) {
				list_del(&m->list);
				kfree(m);
			}
		}
		spin_unlock(&t->hqlock);
		if (busy) {
			mutex_unlock(&t->lock);
			return tls_err("device or object already in use", -EBUSY);
		}
	}
	t->ref++;
	mutex_unlock(&t->lock);
	f->private_data = t;
	/* as for a socket: a read and a write may wait at once */
	f->f_mode &= ~FMODE_ATOMIC_POS;
	return 0;
}

static int tls_release(struct inode *inode, struct file *f)
{
	struct tlsconv *t = f->private_data;
	struct hmsg *m, *n;
	LIST_HEAD(gone);

	if (inode->i_fop == &tls_fops[T_HAND]) {
		spin_lock(&t->hqlock);
		t->hqopen = false;
		list_splice_init(&t->hq, &gone);
		spin_unlock(&t->hqlock);
		list_for_each_entry_safe(m, n, &gone, list)
			kfree(m);
		mutex_lock(&t->hqread);
		kfree(t->hproc);
		t->hproc = NULL;
		mutex_unlock(&t->hqread);
	}
	tls_put(t);
	return 0;
}

static int clone_open(struct inode *inode, struct file *f)
{
	struct tlsconv *t = tls_alloc();

	if (!t)
		return tls_err("no free devices", -ENODEV);
	f->private_data = t;
	return 0;
}

static int clone_release(struct inode *inode, struct file *f)
{
	tls_put(f->private_data);
	return 0;
}

static ssize_t ctl_read(struct file *f, char __user *buf, size_t n,
			loff_t *pos)
{
	struct tlsconv *t = f->private_data;
	char s[16];

	snprintf(s, sizeof(s), "%d", t->id);
	return simple_read_from_buffer(buf, n, pos, s, strlen(s));
}

static const char *state_name(int s)
{
	switch (s) {
	case SHandshake:	return "Handshaking";
	case SOpen:		return "Established";
	case SRClose:		return "RemoteClosed";
	case SLClose:		return "LocalClosed";
	case SAlert:		return "Alerting";
	case SError:		return "Errored";
	case SClosed:		return "Closed";
	}
	return "Unknown";
}

static ssize_t status_read(struct file *f, char __user *buf, size_t n,
			   loff_t *pos)
{
	struct tlsconv *t = f->private_data;
	char *s = kmalloc(1024, GFP_KERNEL);
	size_t len = 0;
	ssize_t r;

	if (!s)
		return -ENOMEM;
	mutex_lock(&t->in.seclock);
	mutex_lock(&t->out.seclock);
	len += scnprintf(s + len, 1024 - len, "State: %s\nVersion: %#x\n",
			 state_name(get_state(t)), t->version);
	if (t->in.sec)
		len += scnprintf(s + len, 1024 - len, "EncIn: %s\nHashIn: %s\n",
				 t->in.sec->encalg, t->in.sec->hashalg);
	if (t->in.new)
		len += scnprintf(s + len, 1024 - len, "NewEncIn: %s\nNewHashIn: %s\n",
				 t->in.new->encalg, t->in.new->hashalg);
	if (t->out.sec)
		len += scnprintf(s + len, 1024 - len, "EncOut: %s\nHashOut: %s\n",
				 t->out.sec->encalg, t->out.sec->hashalg);
	if (t->out.new)
		len += scnprintf(s + len, 1024 - len, "NewEncOut: %s\nNewHashOut: %s\n",
				 t->out.new->encalg, t->out.new->hashalg);
	mutex_unlock(&t->out.seclock);
	mutex_unlock(&t->in.seclock);
	r = simple_read_from_buffer(buf, n, pos, s, len);
	kfree(s);
	return r;
}

static ssize_t stats_read(struct file *f, char __user *buf, size_t n,
			  loff_t *pos)
{
	struct tlsconv *t = f->private_data;
	char s[256];
	int len;

	len = scnprintf(s, sizeof(s),
			"DataIn: %llu\nDataOut: %llu\nHandIn: %llu\nHandOut: %llu\n",
			t->datain, t->dataout, t->handin, t->handout);
	return simple_read_from_buffer(buf, n, pos, s, len);
}

/*
 * data has iter operations, so that Linux's readers work on it too:
 * rcpu's server mounts the connection (mount -nc /fd/0 /mnt/term).
 */
static ssize_t data_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct tlsconv *t = iocb->ki_filp->private_data;
	size_t n = iov_iter_count(to);
	int err;

	if (mutex_lock_interruptible(&t->in.io))
		return -ERESTARTSYS;
	err = checkstate(t, false, SOpen);
	while (!err && !t->plen)
		err = recread(t);
	if (!err) {
		n = min_t(size_t, n, t->plen);
		if (copy_to_iter(t->processed, n, to) != n) {
			err = -EFAULT;
		} else {
			t->processed += n;
			t->plen -= n;
			t->datain += n;
		}
	}
	mutex_unlock(&t->in.io);
	return err ?: n;
}

static ssize_t hand_read(struct file *f, char __user *buf, size_t n,
			 loff_t *pos)
{
	struct tlsconv *t = f->private_data;
	struct hmsg *m;
	int err;

	if (mutex_lock_interruptible(&t->in.io))
		return -ERESTARTSYS;
	err = checkstate(t, true, SOpen | SHandshake | SLClose);
	while (!err && !t->opened && !READ_ONCE(t->hproc)) {
		bool empty;

		spin_lock(&t->hqlock);
		empty = list_empty(&t->hq);
		spin_unlock(&t->hqlock);
		if (!empty)
			break;
		err = recread(t);
	}
	mutex_unlock(&t->in.io);
	if (err)
		return err;

	if (mutex_lock_interruptible(&t->hqread))
		return -ERESTARTSYS;
	if (!t->hproc) {
		for (;;) {
			spin_lock(&t->hqlock);
			m = list_first_entry_or_null(&t->hq, struct hmsg, list);
			if (m)
				list_del(&m->list);
			spin_unlock(&t->hqlock);
			if (m)
				break;
			err = wait_event_interruptible(t->hwait,
						       !list_empty_careful(&t->hq));
			if (err) {
				mutex_unlock(&t->hqread);
				return err;
			}
		}
		if (m->type == RAlert) {
			mutex_unlock(&t->hqread);
			err = tls_err((char *)m->data, -EIO);
			kfree(m);
			return err;
		}
		t->hproc = m;
		t->hpoff = 0;
	}
	m = t->hproc;
	n = min_t(size_t, n, m->len - t->hpoff);
	if (copy_to_user(buf, m->data + t->hpoff, n)) {
		mutex_unlock(&t->hqread);
		return -EFAULT;
	}
	t->hpoff += n;
	if (t->hpoff >= m->len) {
		kfree(m);
		t->hproc = NULL;
	}
	mutex_unlock(&t->hqread);
	t->handin += n;
	return n;
}

/* data and hand: in records of at most MaxRecLen */
static ssize_t rec_write(struct file *f, struct iov_iter *from, int type)
{
	struct tlsconv *t = f->private_data;
	size_t done = 0, n = iov_iter_count(from);
	u8 *k;
	int err = 0;

	k = kmalloc(min_t(size_t, n, MaxRecLen) ?: 1, GFP_KERNEL);
	if (!k)
		return -ENOMEM;
	while (done < n) {
		size_t m = min_t(size_t, n - done, MaxRecLen);

		if (copy_from_iter(k, m, from) != m) {
			err = -EFAULT;
			break;
		}
		err = recwrite(t, type, k, m);
		if (err)
			break;
		done += m;
	}
	kfree_sensitive(k);
	if (type == RHandshake)
		t->handout += done;
	else
		t->dataout += done;
	return done ? done : err;
}

static ssize_t data_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	return rec_write(iocb->ki_filp, from, RApplication);
}

static ssize_t hand_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	return rec_write(iocb->ki_filp, from, RHandshake);
}

/* readable: data already decrypted, or something on the connection */
static __poll_t data_poll(struct file *f, poll_table *wait)
{
	struct tlsconv *t = f->private_data;
	__poll_t m = EPOLLOUT | EPOLLWRNORM;

	if (READ_ONCE(t->plen) || READ_ONCE(t->state) != SOpen)
		return m | EPOLLIN | EPOLLRDNORM;
	return m | (vfs_poll(t->chan, wait) & (EPOLLIN | EPOLLRDNORM | EPOLLHUP | EPOLLERR));
}

/* secret hashalg encalg isclient base64 */
static int ctl_secret(struct tlsconv *t, char **fv)
{
	const struct hashalg *ha = NULL;
	const struct encalg *ea = NULL;
	struct secret *tos, *toc;
	int i, m, need, mlen, klen, ivlen;
	u8 *x;

	for (i = 0; i < ARRAY_SIZE(hashtab); i++)
		if (!strcmp(fv[1], hashtab[i].name))
			ha = &hashtab[i];
	if (!ha)
		return tls_err("unsupported hash algorithm", -EINVAL);
	for (i = 0; i < ARRAY_SIZE(enctab); i++)
		if (!strcmp(fv[2], enctab[i].name))
			ea = &enctab[i];
	if (!ea)
		return tls_err("unsupported encryption algorithm", -EINVAL);

	mlen = ha->maclen;
	klen = ea->keylen;
	ivlen = ea->ivlen;
	need = 2 * mlen + 2 * klen + 2 * ivlen;
	m = strlen(fv[4]) * 3 / 4 + 3;
	x = kmalloc(m, GFP_KERNEL);
	if (!x)
		return -ENOMEM;
	m = dec64(x, m, fv[4]);
	memzero_explicit(fv[4], strlen(fv[4]));
	if (m < need) {
		kfree_sensitive(x);
		return tls_err("not enough secret data provided", -EINVAL);
	}
	tos = new_secret(ha, ea, x, x + 2 * mlen, x + 2 * mlen + 2 * klen);
	toc = new_secret(ha, ea, x + mlen, x + 2 * mlen + klen,
			 x + 2 * mlen + 2 * klen + ivlen);
	kfree_sensitive(x);
	if (IS_ERR(tos) || IS_ERR(toc)) {
		int err = IS_ERR(tos) ? PTR_ERR(tos) : PTR_ERR(toc);

		if (!IS_ERR(tos))
			free_secret(tos);
		if (!IS_ERR(toc))
			free_secret(toc);
		return tls_err("missing algorithm implementations", err);
	}
	free_secret(t->in.new);
	free_secret(t->out.new);
	if (simple_strtol(fv[3], NULL, 0) == 0) {
		t->in.new = tos;
		t->out.new = toc;
	} else {
		t->in.new = toc;
		t->out.new = tos;
	}
	return 0;
}

static int ctl_cmd(struct tlsconv *t, char *cmd)
{
	char *fv[6], *p = cmd;
	int nf = 0, m, err = 0;
	bool alert = false;

	while (nf < ARRAY_SIZE(fv)) {
		char *w;

		while (*p == ' ' || *p == '\t' || *p == '\n')
			p++;
		if (!*p)
			break;
		w = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\n')
			p++;
		if (*p)
			*p++ = 0;
		fv[nf++] = w;
	}
	if (nf < 1)
		return tls_err("short control request", -EINVAL);

	mutex_lock(&t->in.seclock);
	mutex_lock(&t->out.seclock);
	if (!strcmp(fv[0], "fd")) {
		struct file *f;

		if (nf != 3) {
			err = tls_err("usage: fd open-fd version", -EINVAL);
		} else if (t->chan) {
			err = tls_err("device or object already in use", -EBUSY);
		} else {
			m = simple_strtol(fv[2], NULL, 0);
			f = fget(simple_strtol(fv[1], NULL, 0));
			if (m < MinProtoVersion || m > MaxProtoVersion) {
				err = tls_err("unsupported version", -EINVAL);
				if (f)
					fput(f);
			} else if (!f) {
				err = tls_err("fd out of range or not open", -EBADF);
			} else {
				t->chan = f;
				t->version = m;
				set_state(t, SHandshake, SClosed);
			}
		}
	} else if (!strcmp(fv[0], "version")) {
		if (nf != 2)
			err = tls_err("usage: version vers", -EINVAL);
		else if (!t->chan)
			err = tls_err("must set fd before version", -EINVAL);
		else if (t->verset)
			err = tls_err("version already set", -EINVAL);
		else {
			m = simple_strtol(fv[1], NULL, 0);
			if (m <= SSL3Version || m > MaxProtoVersion) {
				err = tls_err("unsupported version", -EINVAL);
			} else {
				t->verset = true;
				t->version = m;
			}
		}
	} else if (!strcmp(fv[0], "secret")) {
		if (nf != 5)
			err = tls_err("usage: secret hashalg encalg isclient secretdata",
				      -EINVAL);
		else if (!t->chan || !t->verset)
			err = tls_err("must set fd and version before secrets",
				      -EINVAL);
		else
			err = ctl_secret(t, fv);
	} else if (!strcmp(fv[0], "changecipher")) {
		if (nf != 1)
			err = tls_err("usage: changecipher", -EINVAL);
		else if (!t->out.new)
			err = tls_err("cannot change cipher spec without setting secret",
				      -EINVAL);
		else {
			/* the switch happens as the record is written */
			mutex_unlock(&t->out.seclock);
			mutex_unlock(&t->in.seclock);
			return recwrite(t, RChangeCipherSpec, (const u8 *)"\1", 1);
		}
	} else if (!strcmp(fv[0], "opened")) {
		if (nf != 1) {
			err = tls_err("usage: opened", -EINVAL);
		} else if (!t->in.sec || !t->out.sec) {
			err = tls_err("cipher must be configured before enabling data messages",
				      -EINVAL);
		} else {
			spin_lock(&t->statelk);
			if (t->state != SHandshake && t->state != SOpen) {
				err = -EINVAL;
			} else {
				t->state = SOpen;
				t->opened = true;
			}
			spin_unlock(&t->statelk);
			if (err)
				err = tls_err("cannot enable data messages", err);
		}
	} else if (!strcmp(fv[0], "alert")) {
		if (nf != 2)
			err = tls_err("usage: alert n", -EINVAL);
		else {
			m = simple_strtol(fv[1], NULL, 0);
			alert = true;
		}
	} else if (!strcmp(fv[0], "hangup")) {
		m = ECloseNotify;
		alert = true;
	} else if (strcmp(fv[0], "debug")) {
		err = tls_err("bad arg in system call", -EINVAL);
	}
	mutex_unlock(&t->out.seclock);
	mutex_unlock(&t->in.seclock);

	if (alert && !err) {
		if (!t->chan)
			return tls_err("must set fd before sending alerts",
				       -EINVAL);
		send_alert(t, m);
		if (m == ECloseNotify)
			tls_closed(t, SLClose);
	}
	return err;
}

static ssize_t ctl_write(struct file *f, const char __user *buf, size_t n,
			 loff_t *pos)
{
	char *cmd;
	int err;

	if (n > 4096)
		return -EINVAL;
	cmd = memdup_user_nul(buf, n);
	if (IS_ERR(cmd))
		return PTR_ERR(cmd);
	err = ctl_cmd(f->private_data, cmd);
	kfree_sensitive(cmd);
	return err ?: n;
}

static bool word_in(const char *list, const char *w, size_t len)
{
	const char *p = list;

	while ((p = strstr(p, w))) {
		bool start = p == list || p[-1] == ' ';
		bool end = p[len] == 0 || p[len] == ' ' || p[len] == '\n';

		if (start && end && p[len - 1] != ' ')
			return true;
		p++;
	}
	return false;
}

static ssize_t algs_read(struct file *f, char __user *buf, size_t n,
			 loff_t *pos)
{
	const char *s = file_inode(f)->i_private;
	char out[256], w[64];
	const char *p;
	size_t len = 0;

	if (s != encalgs || !tlsciphers[0])
		return simple_read_from_buffer(buf, n, pos, s, strlen(s));
	/* encalgs, less what tlsciphers leaves out */
	for (p = s; *p; ) {
		size_t l = strcspn(p, " ");

		if (l && l < sizeof(w)) {
			memcpy(w, p, l);
			w[l] = 0;
			if (word_in(tlsciphers, w, l) || !strcmp(w, "clear"))
				len += scnprintf(out + len, sizeof(out) - len,
						 "%s%s", len ? " " : "", w);
		}
		p += l;
		while (*p == ' ')
			p++;
	}
	return simple_read_from_buffer(buf, n, pos, out, len);
}

static const struct file_operations tls_fops[T_NFILES] = {
	[T_CTL] = { .owner = THIS_MODULE, .open = tls_open,
		    .release = tls_release, .read = ctl_read,
		    .write = ctl_write, .llseek = default_llseek },
	[T_DATA] = { .owner = THIS_MODULE, .open = tls_open,
		     .release = tls_release, .read_iter = data_read_iter,
		     .write_iter = data_write_iter, .poll = data_poll,
		     .llseek = noop_llseek },
	[T_HAND] = { .owner = THIS_MODULE, .open = tls_open,
		     .release = tls_release, .read = hand_read,
		     .write_iter = hand_write_iter, .llseek = noop_llseek },
	[T_STATUS] = { .owner = THIS_MODULE, .open = tls_open,
		       .release = tls_release, .read = status_read,
		       .llseek = default_llseek },
	[T_STATS] = { .owner = THIS_MODULE, .open = tls_open,
		      .release = tls_release, .read = stats_read,
		      .llseek = default_llseek },
};

static const struct file_operations clone_fops = {
	.owner = THIS_MODULE, .open = clone_open, .release = clone_release,
	.read = ctl_read, .write = ctl_write, .llseek = default_llseek,
};

static const struct file_operations algs_fops = {
	.owner = THIS_MODULE, .read = algs_read, .llseek = default_llseek,
};

/* ---- the directory ---- */

void p9tls_fill(struct dentry *root)
{
	int i;

	tls_dir = p9net_add(root, "tls", S_IFDIR | 0555, NULL, NULL);
	if (!tls_dir)
		return;
	p9net_add(tls_dir, "clone", S_IFREG | 0666, &clone_fops, NULL);
	p9net_add(tls_dir, "encalgs", S_IFREG | 0444, &algs_fops, encalgs);
	p9net_add(tls_dir, "hashalgs", S_IFREG | 0444, &algs_fops, hashalgs);
	mutex_lock(&tls_lock);
	for (i = 0; i < MaxTls; i++)
		if (tlsconvs[i])
			tls_mkdir(tlsconvs[i]);
	mutex_unlock(&tls_lock);
}

void p9tls_kill(void)
{
	int i;

	mutex_lock(&tls_lock);
	tls_dir = NULL;
	for (i = 0; i < MaxTls; i++)
		if (tlsconvs[i])
			tlsconvs[i]->dir = NULL;
	mutex_unlock(&tls_lock);
}

/* list what this kernel can do (crypto modules load on demand) */
int p9tls_init(void)
{
	size_t len = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(enctab); i++) {
		const struct encalg *ea = &enctab[i];

		if (ea->kind == K_CBC && !crypto_has_skcipher(ea->crypto, 0, 0))
			continue;
		if (ea->kind == K_AEAD &&
		    !crypto_has_aead(ea->crypto, 0, CRYPTO_ALG_ASYNC))
			continue;
		len += scnprintf(encalgs + len, sizeof(encalgs) - len, "%s%s",
				 len ? " " : "", ea->name);
	}
	len = 0;
	for (i = 0; i < ARRAY_SIZE(hashtab); i++) {
		const struct hashalg *ha = &hashtab[i];

		if (ha->crypto && !crypto_has_shash(ha->crypto, 0, 0))
			continue;
		len += scnprintf(hashalgs + len, sizeof(hashalgs) - len, "%s%s",
				 len ? " " : "", ha->name);
	}
	return 0;
}

void p9tls_exit(void)
{
	int i;

	for (i = 0; i < MaxTls; i++) {
		struct tlsconv *t = tlsconvs[i];

		if (!t)
			continue;
		kfree(t->unproc);
		kfree(t->inbuf);
		kfree(t->outbuf);
		kfree(t);
	}
}
