// SPDX-License-Identifier: GPL-2.0
/*
 * abi_p9draw - the Plan 9 draw protocol (draw(3)) in the kernel
 *
 * This interprets the messages libdraw writes to /dev/draw/N/data and
 * renders into a screen image that is copied to a Linux frame buffer
 * on flush.  It is a compact reimplementation of the parts of devdraw
 * and libmemdraw that ordinary programs use: images in any channel
 * format, draw() with all Porter-Duff operators, replication, clipping
 * and masks, compressed and uncompressed loads, fonts and strings,
 * lines, polygons, ellipses, names, and windows as views of a screen
 * (without occlusion handling).
 */
#define pr_fmt(fmt) "p9draw: " fmt

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/math.h>
#include <linux/sort.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/uaccess.h>

#include <linux/unaligned.h>

#include "draw.h"

static char *fbdev = "/dev/fb0";
module_param(fbdev, charp, 0444);
MODULE_PARM_DESC(fbdev, "frame buffer to show the screen on");
static int width = 1024, height = 768;
module_param(width, int, 0444);
module_param(height, int, 0444);
MODULE_PARM_DESC(width, "screen width if there is no frame buffer");

struct dimg *screen_image;
DEFINE_MUTEX(draw_lock);

static struct file *fb_file;
static int fb_stride, fb_bpp;

/*
 * Channels
 */
int chan_depth(u32 chan)
{
	int d = 0;

	for (; chan; chan >>= 8) {
		int t = (chan >> 4) & 15, n = chan & 15;

		if (t > CIgnore || !n)
			return -1;
		d += n;
	}
	return d;
}

int chan_to_str(u32 chan, char *buf, size_t n)
{
	static const char names[] = "rgbkamx";
	char tmp[16];
	int i = 0, j;
	u32 c;

	/* the first channel is in the top byte */
	for (j = 3; j >= 0; j--) {
		c = (chan >> (8 * j)) & 0xff;
		if (!c)
			continue;
		tmp[i++] = names[(c >> 4) & 7];
		tmp[i++] = '0' + (c & 15);
	}
	tmp[i] = 0;
	return strscpy(buf, tmp, n);
}

static bool chan_has(u32 chan, int type)
{
	for (; chan; chan >>= 8)
		if (((chan >> 4) & 15) == type)
			return true;
	return false;
}

/* Plan 9's default colour map (libdraw/rgb.c) */
static u32 cmap2rgb(int c)
{
	int r = c >> 6, v = (c >> 4) & 3, j = (c - v + r) & 15;
	int g = j >> 2, b = j & 3, den = max3(r, g, b), num;

	if (den == 0) {
		v *= 17;
		return (v << 16) | (v << 8) | v;
	}
	num = 17 * (4 * den + v);
	return ((r * num / den) << 16) | ((g * num / den) << 8) | (b * num / den);
}

static u8 rgb2cmap_slow(int r, int g, int b)
{
	int i, best = 0, bd = INT_MAX;

	for (i = 0; i < 256; i++) {
		u32 c = cmap2rgb(i);
		int dr = r - (c >> 16), dg = g - ((c >> 8) & 255), db = b - (c & 255);
		int d = dr * dr + dg * dg + db * db;

		if (d < bd) {
			bd = d;
			best = i;
		}
	}
	return best;
}

static inline u32 argb(u32 a, u32 r, u32 g, u32 b)
{
	return a << 24 | r << 16 | g << 8 | b;
}
#define A(p)	((p) >> 24)
#define R(p)	(((p) >> 16) & 255)
#define G(p)	(((p) >> 8) & 255)
#define B(p)	((p) & 255)

/* raw pixel value in @chan -> premultiplied ARGB */
static u32 raw2argb(u32 chan, u32 v)
{
	int r = 0, g = 0, b = 0, a = 255, shift = 0;
	bool color = false;

	for (; chan; chan >>= 8) {
		int t = (chan >> 4) & 15, n = chan & 15;
		u32 x = (v >> shift) & ((1U << n) - 1);
		int x8 = n >= 8 ? x >> (n - 8) : x * 255 / ((1 << n) - 1);

		shift += n;
		switch (t) {
		case CRed:	r = x8; color = true; break;
		case CGreen:	g = x8; color = true; break;
		case CBlue:	b = x8; color = true; break;
		case CGrey:	r = g = b = x8; color = true; break;
		case CAlpha:	a = x8; break;
		case CMap: {
			u32 c = cmap2rgb(x);

			r = c >> 16; g = (c >> 8) & 255; b = c & 255;
			color = true;
			break;
		}
		}
	}
	if (!color)			/* alpha only: an alpha mask */
		r = g = b = 255;
	return argb(a, r * a / 255, g * a / 255, b * a / 255);
}

/* premultiplied ARGB -> raw pixel in @chan */
static u32 argb2raw(u32 chan, u32 p)
{
	int a = A(p), r = R(p), g = G(p), b = B(p), shift = 0;
	u32 v = 0;

	if (a && a < 255) {		/* un-premultiply */
		r = min(255, r * 255 / a);
		g = min(255, g * 255 / a);
		b = min(255, b * 255 / a);
	}
	for (; chan; chan >>= 8) {
		int t = (chan >> 4) & 15, n = chan & 15, x8 = 0;

		switch (t) {
		case CRed:	x8 = r; break;
		case CGreen:	x8 = g; break;
		case CBlue:	x8 = b; break;
		case CGrey:	x8 = (r * 299 + g * 587 + b * 114) / 1000; break;
		case CAlpha:	x8 = a; break;
		case CIgnore:	x8 = 0; break;
		case CMap:
			v |= (u32)rgb2cmap_slow(r, g, b) << shift;
			shift += n;
			continue;
		}
		v |= (u32)(n >= 8 ? x8 << (n - 8) : x8 >> (8 - n)) << shift;
		shift += n;
	}
	return v;
}

/*
 * Images
 */
struct dimg *dimg_alloc(u32 chan, bool repl, struct rect r, struct rect clipr,
			u32 color)
{
	struct dimg *i;
	size_t npx;
	u32 p;
	int depth = chan_depth(chan);

	s64 dx = (s64)r.max.x - r.min.x, dy = (s64)r.max.y - r.min.y;

	/*
	 * The area is what costs memory.  libdraw keeps the characters of a
	 * font side by side in one image, far wider than any screen.
	 */
	if (depth <= 0 || depth > 32 || rect_empty(&r) ||
	    dx > 1 << 24 || dy > 1 << 24 || dx * dy > 1 << 28)
		return NULL;
	npx = dx * dy;
	i = kzalloc(sizeof(*i), GFP_KERNEL);
	if (!i)
		return NULL;
	i->px = vmalloc(npx * sizeof(u32));
	if (!i->px) {
		kfree(i);
		return NULL;
	}
	i->ref = 1;
	i->owned = true;
	i->chan = chan;
	i->depth = depth;
	i->alpha = chan_has(chan, CAlpha);
	i->repl = repl;
	i->r = r;
	i->clipr = clipr;
	i->stride = rect_dx(&r);
	/* colours are rrggbbaa, premultiplied */
	p = argb(color & 255, color >> 24, (color >> 16) & 255, (color >> 8) & 255);
	p = raw2argb(chan, argb2raw(chan, p));
	memset32(i->px, p, npx);
	return i;
}

static void expose(struct dscreen *sc, struct rect sr);

static inline struct rect rect_add(struct rect r, struct pt d)
{
	return (struct rect){ { r.min.x + d.x, r.min.y + d.y },
			      { r.max.x + d.x, r.max.y + d.y } };
}

/* where a window is on its screen's image */
static inline struct rect screen_rect(struct dimg *w)
{
	return rect_add(w->r, w->delta);
}

void dscreen_put(struct dscreen *s)
{
	if (!s || --s->ref > 0)
		return;
	dimg_put(s->image);
	dimg_put(s->fill);
	kfree(s);
}

void dimg_put(struct dimg *i)
{
	if (!i || --i->ref > 0)
		return;
	if (i->screen) {
		/* a window goes away: show what it covered */
		list_del(&i->layer);
		expose(i->screen, screen_rect(i));
		dscreen_put(i->screen);
	}
	if (i->owned)
		vfree(i->px);
	kfree(i->fchar);
	kfree(i->name);
	kfree(i);
}

static struct dimg *opaque;	/* an all-ones mask */

/* Porter-Duff operators */
enum { DoutS = 1, SoutD = 2, DinS = 4, SinD = 8, SoverD = 11 };

static inline u32 *pixel(struct dimg *i, int x, int y)
{
	return i->px + (size_t)(y - i->r.min.y) * i->stride + (x - i->r.min.x);
}

/* pixel at (x, y) with replication */
static inline u32 fetch(struct dimg *i, int x, int y)
{
	if (i->repl) {
		int dx = rect_dx(&i->r), dy = rect_dy(&i->r);

		x = i->r.min.x + ((x - i->r.min.x) % dx + dx) % dx;
		y = i->r.min.y + ((y - i->r.min.y) % dy + dy) % dy;
	}
	return *pixel(i, x, y);
}

static inline u32 mask_alpha(struct dimg *m, u32 p)
{
	if (m->alpha)
		return A(p);
	return (R(p) * 299 + G(p) * 587 + B(p) * 114) / 1000;
}

/*
 * Windows.  Everything that changes pixels of an image ends in
 * changed(), which copies a window's new pixels, and those of the
 * windows above it, to its screen's image and goes on from there, or
 * notes what to copy to the frame buffer at the next flush.
 */
static struct rect dirty;
static bool have_dirty;
static int quiet;		/* changed() is called by the caller */

/* copy the part of window @w inside @sr (screen coordinates) to @dst */
static void blit(struct dimg *dst, struct rect sr, struct dimg *w)
{
	struct rect wr = screen_rect(w);
	int y, n;

	if (!rect_clip(&sr, &wr) || !rect_clip(&sr, &dst->r))
		return;
	n = rect_dx(&sr) * sizeof(u32);
	for (y = sr.min.y; y < sr.max.y; y++)
		memcpy(pixel(dst, sr.min.x, y),
		       pixel(w, sr.min.x - w->delta.x, y - w->delta.y), n);
}

static void changed(struct dimg *d, struct rect r)
{
	struct dscreen *sc = d->screen;
	struct dimg *w;
	struct rect sr;

	if (quiet || rect_empty(&r))
		return;
	if (d == screen_image) {
		if (!rect_clip(&r, &d->r))
			return;
		if (!have_dirty) {
			dirty = r;
			have_dirty = true;
		} else {
			dirty.min.x = min(dirty.min.x, r.min.x);
			dirty.min.y = min(dirty.min.y, r.min.y);
			dirty.max.x = max(dirty.max.x, r.max.x);
			dirty.max.y = max(dirty.max.y, r.max.y);
		}
		return;
	}
	if (!sc || !rect_clip(&r, &d->r))
		return;
	sr = rect_add(r, d->delta);
	if (!rect_clip(&sr, &sc->image->r))
		return;
	/* this window, then whatever lies on top of it */
	w = d;
	list_for_each_entry_from(w, &sc->windows, layer)
		blit(sc->image, sr, w);
	changed(sc->image, sr);
}

static void memdraw(struct dimg *dst, struct rect r, struct dimg *src,
		    struct pt sp, struct dimg *mask, struct pt mp, int op);

/* repaint @sr of a screen: the fill, then every window, bottom first */
static void expose(struct dscreen *sc, struct rect sr)
{
	struct dimg *w;

	if (!rect_clip(&sr, &sc->image->r))
		return;
	quiet++;
	memdraw(sc->image, sr, sc->fill, sr.min, opaque, (struct pt){ 0, 0 },
		SinD | SoutD);
	quiet--;
	list_for_each_entry(w, &sc->windows, layer)
		blit(sc->image, sr, w);
	changed(sc->image, sr);
}


static inline u32 compose(u32 s, u32 d, int m, int op, bool dalpha)
{
	u32 sa, da, fs, fd, ra, rr, rg, rb;

	if (m != 255)
		s = argb(A(s) * m / 255, R(s) * m / 255, G(s) * m / 255,
			 B(s) * m / 255);
	sa = A(s);
	da = A(d);
	if (op == SoverD && sa == 255)
		return s;
	fs = ((op & SinD) ? da : 0) + ((op & SoutD) ? 255 - da : 0);
	fd = ((op & DinS) ? sa : 0) + ((op & DoutS) ? 255 - sa : 0);
	ra = min(255U, (sa * fs + da * fd) / 255);
	rr = min(255U, (R(s) * fs + R(d) * fd) / 255);
	rg = min(255U, (G(s) * fs + G(d) * fd) / 255);
	rb = min(255U, (B(s) * fs + B(d) * fd) / 255);
	if (!dalpha)
		ra = 255;
	return argb(ra, rr, rg, rb);
}

/*
 * memdraw: dst[r] = src[sp...] op dst, through mask[mp...]
 */
static void memdraw(struct dimg *dst, struct rect r, struct dimg *src, struct pt sp,
	     struct dimg *mask, struct pt mp, int op)
{
	struct rect c;
	u32 *tmp = NULL;
	int x, y, dx;

	/* clip to the destination */
	c = r;
	if (!rect_clip(&c, &dst->clipr) || !rect_clip(&c, &dst->r))
		return;
	sp.x += c.min.x - r.min.x; sp.y += c.min.y - r.min.y;
	mp.x += c.min.x - r.min.x; mp.y += c.min.y - r.min.y;
	r = c;

	/* clip to the source and the mask, in destination space */
	for (x = 0; x < 2; x++) {
		struct dimg *i = x ? mask : src;
		struct pt *p = x ? &mp : &sp;
		struct rect ir = i->clipr;

		if (!i->repl)
			rect_clip(&ir, &i->r);
		ir.min.x += r.min.x - p->x; ir.max.x += r.min.x - p->x;
		ir.min.y += r.min.y - p->y; ir.max.y += r.min.y - p->y;
		c = r;
		if (!rect_clip(&c, &ir))
			return;
		sp.x += c.min.x - r.min.x; sp.y += c.min.y - r.min.y;
		mp.x += c.min.x - r.min.x; mp.y += c.min.y - r.min.y;
		r = c;
	}

	dx = rect_dx(&r);
	/* scrolling within one image: take a copy of the source first */
	if (src == dst && !src->repl) {
		tmp = vmalloc(array_size(dx, rect_dy(&r)) * sizeof(u32));
		if (!tmp)
			return;
		for (y = 0; y < rect_dy(&r); y++)
			for (x = 0; x < dx; x++)
				tmp[y * dx + x] = fetch(src, sp.x + x, sp.y + y);
	}

	for (y = 0; y < rect_dy(&r); y++) {
		u32 *d = pixel(dst, r.min.x, r.min.y + y);

		for (x = 0; x < dx; x++) {
			u32 s = tmp ? tmp[y * dx + x] : fetch(src, sp.x + x, sp.y + y);
			int m = mask_alpha(mask, fetch(mask, mp.x + x, mp.y + y));

			if (!m && op == SoverD)
				continue;
			d[x] = compose(s, d[x], m, op, dst->alpha);
		}
	}
	vfree(tmp);
	changed(dst, r);
}

/* Fill spans [x0, x1) on row y with src aligned so that sp sits at org. */

static void span(struct dimg *dst, int y, int x0, int x1, struct dimg *src,
		 struct pt sp, struct pt org, int op)
{
	struct rect r = { { x0, y }, { x1, y + 1 } };
	struct pt p = { sp.x + x0 - org.x, sp.y + y - org.y };

	if (x0 < x1)
		memdraw(dst, r, src, p, opaque, (struct pt){ 0, 0 }, op);
}

/*
 * Polygons: scan conversion at pixel centres, non-zero or even-odd.
 */
static int xs_cmp(const void *a, const void *b)
{
	return *(const int *)a - *(const int *)b;
}

static void fillpoly(struct dimg *dst, const struct pt *p, int n, bool wind,
		     struct dimg *src, struct pt sp, struct pt org, int op)
{
	int y, ymin = INT_MAX, ymax = INT_MIN, i, k;
	int *xs, *dir;

	if (n < 3)
		return;
	xs = kmalloc_array(n, sizeof(int), GFP_KERNEL);
	dir = kmalloc_array(n, sizeof(int), GFP_KERNEL);
	if (!xs || !dir)
		goto out;
	for (i = 0; i < n; i++) {
		ymin = min(ymin, p[i].y);
		ymax = max(ymax, p[i].y);
	}
	ymin = max(ymin, dst->clipr.min.y);
	ymax = min(ymax, dst->clipr.max.y);
	for (y = ymin; y < ymax; y++) {
		long yc = 2 * y + 1;	/* doubled, to sample at y + 0.5 */

		for (k = 0, i = 0; i < n; i++) {
			/* long: as int, 2 * (by - ay) can wrap to a 0 divisor */
			long ax = p[i].x, ay = p[i].y;
			long bx = p[(i + 1) % n].x, by = p[(i + 1) % n].y;

			if ((2 * ay <= yc) == (2 * by <= yc))
				continue;
			xs[k] = ax + (yc - 2 * ay) * (bx - ax) / (2 * (by - ay));
			dir[k++] = by > ay ? 1 : -1;
		}
		if (!wind) {
			sort(xs, k, sizeof(int), xs_cmp, NULL);
			for (i = 0; i + 1 < k; i += 2)
				span(dst, y, xs[i], xs[i + 1], src, sp, org, op);
		} else {
			/* non-zero: sort crossings together with their direction */
			int j, w = 0, start = 0;

			for (i = 1; i < k; i++)
				for (j = i; j > 0 && xs[j - 1] > xs[j]; j--) {
					swap(xs[j - 1], xs[j]);
					swap(dir[j - 1], dir[j]);
				}
			for (i = 0; i < k; i++) {
				if (!w)
					start = xs[i];
				w += dir[i];
				if (!w)
					span(dst, y, start, xs[i], src, sp, org, op);
			}
		}
	}
out:
	kfree(xs);
	kfree(dir);
}

/*
 * A one pixel wide line that leaves the image by far, walked along its longer
 * side inside the clip rectangle only.  The coordinates are the program's:
 * stepping through all of them could take the kernel minutes.
 */
static void longline(struct dimg *dst, struct pt p0, struct pt p1,
		     struct dimg *src, struct pt sp, int op)
{
	long dx = (long)p1.x - p0.x, dy = (long)p1.y - p0.y, i, lo, hi, o;
	u64 ax = abs(dx), ay = abs(dy);

	if (ax >= ay) {
		lo = max_t(long, min(p0.x, p1.x), dst->clipr.min.x);
		hi = min_t(long, max(p0.x, p1.x), (long)dst->clipr.max.x - 1);
		for (i = lo; i <= hi; i++) {
			o = mul_u64_u64_div_u64(abs(i - p0.x), ay, ax);
			o = p0.y + (dy < 0 ? -o : o);
			if (o >= dst->clipr.min.y && o < dst->clipr.max.y)
				span(dst, o, i, i + 1, src, sp, p0, op);
		}
	} else {
		lo = max_t(long, min(p0.y, p1.y), dst->clipr.min.y);
		hi = min_t(long, max(p0.y, p1.y), (long)dst->clipr.max.y - 1);
		for (i = lo; i <= hi; i++) {
			o = mul_u64_u64_div_u64(abs(i - p0.y), ax, ay);
			o = p0.x + (dx < 0 ? -o : o);
			if (o >= dst->clipr.min.x && o < dst->clipr.max.x)
				span(dst, i, o, o + 1, src, sp, p0, op);
		}
	}
}

static inline bool far_away(struct pt p)
{
	return p.x < -32768 || p.x > 32767 || p.y < -32768 || p.y > 32767;
}

static void line(struct dimg *dst, struct pt p0, struct pt p1, int radius,
		 struct dimg *src, struct pt sp, int op)
{
	if (radius <= 0 && (far_away(p0) || far_away(p1))) {
		longline(dst, p0, p1, src, sp, op);
	} else if (radius <= 0) {
		/* Bresenham, one pixel wide */
		int dx = abs(p1.x - p0.x), dy = -abs(p1.y - p0.y);
		int sx = p0.x < p1.x ? 1 : -1, sy = p0.y < p1.y ? 1 : -1;
		int e = dx + dy, e2;
		struct pt p = p0;

		for (;;) {
			span(dst, p.y, p.x, p.x + 1, src, sp, p0, op);
			if (p.x == p1.x && p.y == p1.y)
				break;
			/* both tests take the old e: with the new one a line
			 * of (2,1) stepped past its end and never stopped */
			e2 = 2 * e;
			if (e2 >= dy) { e += dy; p.x += sx; }
			if (e2 <= dx) { e += dx; p.y += sy; }
		}
	} else {
		/* a quadrilateral around the segment, width 1 + 2 * radius */
		long dx = (long)p1.x - p0.x, dy = (long)p1.y - p0.y;
		long len = int_sqrt(dx * dx + dy * dy) ?: 1;
		int w2 = 2 * radius + 1;
		int ox = -dy * w2 / (2 * len), oy = dx * w2 / (2 * len);
		struct pt q[4] = {
			{ p0.x + ox, p0.y + oy }, { p1.x + ox, p1.y + oy },
			{ p1.x - ox, p1.y - oy }, { p0.x - ox, p0.y - oy },
		};

		if (!ox && !oy)
			q[1].x++, q[2].x++;
		fillpoly(dst, q, 4, true, src, sp, p0, op);
	}
}

/* Ellipse centred at c: filled (thick < 0) or a ring 1 + 2*thick wide. */
static void ellipse(struct dimg *dst, struct pt c, int a, int b, int thick,
		    struct dimg *src, struct pt sp, int op)
{
	long y, ymax, ao = a, bo = b, ai = 0, bi = 0;

	if (thick >= 0) {
		ao = (long)a + thick;
		bo = (long)b + thick;
		ai = (long)a - thick - 1;
		bi = (long)b - thick - 1;
	}
	/* only the rows that show: the radius is the program's, any number */
	y = max(-bo, (long)dst->clipr.min.y - c.y);
	ymax = min(bo, (long)dst->clipr.max.y - 1 - c.y);
	for (; y <= ymax; y++) {
		long wo = bo ? (long)ao * int_sqrt((long)bo * bo - (long)y * y) / bo : ao;
		long wi = -1;

		if (thick >= 0 && ai > 0 && bi > 0 && abs(y) < bi)
			wi = (long)ai * int_sqrt((long)bi * bi - (long)y * y) / bi;
		if (wi < 0) {
			span(dst, c.y + y, c.x - wo, c.x + wo + 1, src, sp, c, op);
		} else {
			span(dst, c.y + y, c.x - wo, c.x - wi, src, sp, c, op);
			span(dst, c.y + y, c.x + wi + 1, c.x + wo + 1, src, sp, c, op);
		}
	}
}

/*
 * Loading and unloading pixel data
 */
static inline int floordiv(int a, int b)
{
	return a >= 0 ? a / b : -((-a + b - 1) / b);
}

static size_t bytesperline(const struct rect *r, int depth)
{
	return floordiv(r->max.x * depth + 7, 8) - floordiv(r->min.x * depth, 8);
}

static size_t load(struct dimg *i, struct rect r, const u8 *data, size_t n)
{
	size_t bpl = bytesperline(&r, i->depth), need = bpl * rect_dy(&r);
	int x, y, d = i->depth;

	if (n < need)
		return 0;
	for (y = 0; y < rect_dy(&r); y++) {
		const u8 *row = data + y * bpl;
		int bit = r.min.x * d - floordiv(r.min.x * d, 8) * 8;

		for (x = 0; x < rect_dx(&r); x++, bit += d) {
			u32 v = 0;

			if (d >= 8) {
				int k;

				for (k = 0; k < d / 8; k++)
					v |= (u32)row[bit / 8 + k] << (8 * k);
			} else {
				v = (row[bit / 8] >> (8 - d - bit % 8)) & ((1 << d) - 1);
			}
			*pixel(i, r.min.x + x, r.min.y + y) = raw2argb(i->chan, v);
		}
	}
	return need;
}

/* The image compression of image(6): returns the bytes consumed. */
static size_t cload(struct dimg *i, struct rect r, const u8 *data, size_t n)
{
	size_t bpl = bytesperline(&r, i->depth), need = bpl * rect_dy(&r);
	const u8 *u = data, *eu = data + n;
	u8 *buf, *mem, *emem;

	buf = vmalloc(need ?: 1);
	if (!buf)
		return 0;
	mem = buf;
	emem = buf + need;
	while (mem < emem && u < eu) {
		int c = *u++;

		if (c >= 128) {
			int cnt = c - 128 + 1;

			if (u + cnt > eu || mem + cnt > emem)
				goto bad;
			memcpy(mem, u, cnt);
			mem += cnt;
			u += cnt;
		} else {
			int cnt, offs;

			if (u >= eu)
				goto bad;
			offs = ((c & 3) << 8 | *u++) + 1;
			cnt = (c >> 2) + 3;
			if (mem - offs < buf || mem + cnt > emem)
				goto bad;
			while (cnt--) {
				*mem = *(mem - offs);
				mem++;
			}
		}
	}
	if (mem != emem)
		goto bad;
	load(i, r, buf, need);
	vfree(buf);
	return u - data;
bad:
	vfree(buf);
	return 0;
}

static u8 *unload(struct dimg *i, struct rect r, size_t *len)
{
	size_t bpl = bytesperline(&r, i->depth);
	int x, y, d = i->depth;
	u8 *buf = vzalloc(bpl * rect_dy(&r) ?: 1);

	if (!buf)
		return NULL;
	for (y = 0; y < rect_dy(&r); y++) {
		u8 *row = buf + y * bpl;
		int bit = r.min.x * d - floordiv(r.min.x * d, 8) * 8;

		for (x = 0; x < rect_dx(&r); x++, bit += d) {
			u32 v = argb2raw(i->chan, fetch(i, r.min.x + x, r.min.y + y));

			if (d >= 8) {
				int k;

				for (k = 0; k < d / 8; k++)
					row[bit / 8 + k] = v >> (8 * k);
			} else {
				row[bit / 8] |= v << (8 - d - bit % 8);
			}
		}
	}
	*len = bpl * rect_dy(&r);
	return buf;
}

/*
 * The frame buffer
 */
static int read_sysfs(const char *path, char *buf, size_t n)
{
	struct file *f = filp_open(path, O_RDONLY, 0);
	loff_t pos = 0;
	ssize_t r;

	if (IS_ERR(f))
		return PTR_ERR(f);
	r = kernel_read(f, buf, n - 1, &pos);
	filp_close(f, NULL);
	if (r < 0)
		return r;
	buf[r] = 0;
	return 0;
}

/* at module load, outside any chroot of the clients */
void fb_probe(void)
{
	char buf[64];
	int w, h;

	if (!fbdev || !fbdev[0])
		return;
	if (read_sysfs("/sys/class/graphics/fb0/virtual_size", buf, sizeof(buf)) ||
	    sscanf(buf, "%d,%d", &w, &h) != 2)
		return;
	if (read_sysfs("/sys/class/graphics/fb0/stride", buf, sizeof(buf)) ||
	    kstrtoint(strim(buf), 10, &fb_stride))
		return;
	if (read_sysfs("/sys/class/graphics/fb0/bits_per_pixel", buf, sizeof(buf)) ||
	    kstrtoint(strim(buf), 10, &fb_bpp) || (fb_bpp != 32 && fb_bpp != 24 && fb_bpp != 16))
		return;
	fb_file = filp_open(fbdev, O_WRONLY, 0);
	if (IS_ERR(fb_file)) {
		fb_file = NULL;
		return;
	}
	width = w;
	height = h;
	pr_info("using %s, %dx%d, %d bpp\n", fbdev, w, h, fb_bpp);
}

/*
 * The pointer: a 16x16 two-colour Plan 9 cursor, drawn over the screen
 * as it is copied to the frame buffer, so it is in no image.  Plan 9's
 * arrow until a program writes its own to /dev/cursor.
 */
struct pcursor {
	struct pt	off;
	u8		clr[32], set[32];
};

static const struct pcursor arrow = {
	{ -1, -1 },
	{ 0xFF, 0xFF, 0x80, 0x01, 0x80, 0x02, 0x80, 0x0C,
	  0x80, 0x10, 0x80, 0x10, 0x80, 0x08, 0x80, 0x04,
	  0x80, 0x02, 0x80, 0x01, 0x80, 0x02, 0x8C, 0x04,
	  0x92, 0x08, 0x91, 0x10, 0xA0, 0xA0, 0xC0, 0x40 },
	{ 0x00, 0x00, 0x7F, 0xFE, 0x7F, 0xFC, 0x7F, 0xF0,
	  0x7F, 0xE0, 0x7F, 0xE0, 0x7F, 0xF0, 0x7F, 0xF8,
	  0x7F, 0xFC, 0x7F, 0xFE, 0x7F, 0xFC, 0x73, 0xF8,
	  0x61, 0xF0, 0x60, 0xE0, 0x40, 0x40, 0x00, 0x00 },
};

static struct pcursor cursor = arrow;
static struct pt curpos;
static bool cursor_on;		/* once the mouse is in use */

static struct rect cursor_rect(void)
{
	struct pt p = { curpos.x + cursor.off.x, curpos.y + cursor.off.y };

	return (struct rect){ p, { p.x + 16, p.y + 16 } };
}

/* the pixel at (x, y) of the frame buffer: the screen, or the pointer */
static inline u32 fb_pixel(u32 s, int x, int y, const struct rect *cr)
{
	int cx, cy, i;
	u8 m;

	if (!cursor_on || x < cr->min.x || x >= cr->max.x ||
	    y < cr->min.y || y >= cr->max.y)
		return s;
	cx = x - cr->min.x;
	cy = y - cr->min.y;
	i = cy * 2 + cx / 8;
	m = 0x80 >> (cx % 8);
	if (cursor.set[i] & m)
		return 0xff000000;
	if (cursor.clr[i] & m)
		return 0xffffffff;
	return s;
}

static void cursor_redraw(struct rect old)
{
	struct rect now = cursor_rect();

	draw_flush(&old);
	draw_flush(&now);
}

/* the pointer moved; called by readers of /dev/mouse, which have an mm */
void draw_cursor_move(int x, int y)
{
	struct rect old;

	mutex_lock(&draw_lock);
	if (!cursor_on || curpos.x != x || curpos.y != y) {
		old = cursor_rect();
		curpos = (struct pt){ x, y };
		cursor_on = true;
		cursor_redraw(old);
	}
	mutex_unlock(&draw_lock);
}

/* /dev/cursor: offset[2*4] clr[32] set[32], or nothing for the arrow */
void draw_cursor_set(const u8 *buf, size_t n)
{
	struct rect old;

	mutex_lock(&draw_lock);
	old = cursor_rect();
	if (n >= 72) {
		cursor.off = (struct pt){ (s32)get_unaligned_le32(buf),
					  (s32)get_unaligned_le32(buf + 4) };
		memcpy(cursor.clr, buf + 8, 32);
		memcpy(cursor.set, buf + 40, 32);
	} else {
		cursor = arrow;
	}
	if (cursor_on)
		cursor_redraw(old);
	mutex_unlock(&draw_lock);
}

/*
 * Copy the screen to the frame buffer.  fbdev cannot be written from
 * kernel buffers, so the rows go through a scratch page in the address
 * space of the client whose system call we are in.
 */
void draw_flush(const struct rect *rp)
{
	struct rect r, cr;
	size_t len, map;
	unsigned long ubuf;
	u8 *row;
	int y, x, bpp = fb_bpp / 8;

	/* no screen yet: /dev/mouse can be read before /dev/draw is opened */
	if (!screen_image || !fb_file || !current->mm)
		return;
	r = rp ? *rp : screen_image->r;
	if (!rect_clip(&r, &screen_image->r))
		return;
	len = rect_dx(&r) * bpp;
	map = PAGE_ALIGN(len);
	row = kmalloc(len, GFP_KERNEL);
	ubuf = vm_mmap(NULL, 0, map, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (!row || IS_ERR_VALUE(ubuf))
		goto out;
	cr = cursor_rect();
	for (y = r.min.y; y < r.max.y; y++) {
		u32 *s = pixel(screen_image, r.min.x, y);
		loff_t pos = (loff_t)y * fb_stride + r.min.x * bpp;

		for (x = 0; x < rect_dx(&r); x++) {
			u32 p = fb_pixel(s[x], r.min.x + x, y, &cr);

			switch (bpp) {
			case 4:
				((u32 *)row)[x] = p;
				break;
			case 3:
				row[3 * x] = B(p);
				row[3 * x + 1] = G(p);
				row[3 * x + 2] = R(p);
				break;
			default:
				((u16 *)row)[x] = (R(p) >> 3) << 11 |
						  (G(p) >> 2) << 5 | B(p) >> 3;
			}
		}
		if (copy_to_user((void __user *)ubuf, row, len) ||
		    fb_file->f_op->write(fb_file, (const char __user *)ubuf,
					 len, &pos) < 0)
			break;
	}
out:
	if (!IS_ERR_VALUE(ubuf))
		vm_munmap(ubuf, map);
	kfree(row);
}

/* copy what changed since the last flush to the frame buffer */
void draw_flush_dirty(void)
{
	if (!have_dirty || !current->mm)
		return;
	have_dirty = false;
	draw_flush(&dirty);
}

int draw_init(void)
{
	struct rect r;

	if (screen_image)
		return 0;
	r = (struct rect){ { 0, 0 }, { width, height } };
	screen_image = dimg_alloc(XRGB32, false, r, r, 0x777777ff);
	opaque = dimg_alloc(GREY1, true, (struct rect){ { 0, 0 }, { 1, 1 } },
			    (struct rect){ { -0x3FFFFFFF, -0x3FFFFFFF },
					   { 0x3FFFFFFF, 0x3FFFFFFF } },
			    0xffffffff);
	if (!screen_image || !opaque)
		return -ENOMEM;
	draw_flush(NULL);
	return 0;
}

void draw_exit(void)
{
	dimg_put(screen_image);
	dimg_put(opaque);
	if (fb_file)
		filp_close(fb_file, NULL);
}

/*
 * The message interpreter
 */
static LIST_HEAD(names);
struct dname {
	struct list_head list;
	struct dimg *img;
	char name[64];
};

static s32 L(const u8 *p) { return p[0] | p[1] << 8 | p[2] << 16 | (u32)p[3] << 24; }
static int S16(const u8 *p) { return p[0] | p[1] << 8; }
static struct pt P(const u8 *p) { return (struct pt){ L(p), L(p + 4) }; }
static struct rect Rc(const u8 *p) { return (struct rect){ P(p), P(p + 8) }; }

static struct dimg *img(struct dclient *c, const u8 *p)
{
	return xa_load(&c->images, (u32)L(p));
}

static struct dscreen *scr(struct dclient *c, const u8 *p)
{
	return xa_load(&c->screens, (u32)L(p));
}

static const u8 *coord(const u8 *p, const u8 *e, int old, int *v)
{
	int b, x;

	if (p >= e)
		return NULL;
	b = *p++;
	x = b & 0x7f;
	if (b & 0x80) {
		if (p + 1 >= e + 1 || p + 2 > e)
			return NULL;
		x |= *p++ << 7;
		x |= *p++ << 15;
		if (x & (1 << 22))
			x |= ~0U << 23;
	} else {
		if (b & 0x40)
			x |= ~0U << 7;
		x += old;
	}
	*v = x;
	return p;
}

static int install(struct dclient *c, u32 id, struct dimg *i)
{
	int err = xa_insert(&c->images, id, i, GFP_KERNEL);

	if (err)
		dimg_put(i);
	return err == -EBUSY ? -EEXIST : err;
}

static void drawstring(struct dimg *dst, struct pt p, struct dimg *src,
		       struct pt sp, struct dimg *font, struct rect clipr,
		       const u8 *idx, int n, struct dimg *bg, struct pt bp,
		       int op)
{
	struct rect oclip = dst->clipr;
	int k;

	if (!rect_clip(&dst->clipr, &clipr))
		goto out;
	for (k = 0; k < n; k++) {
		int ci = S16(idx + 2 * k);
		struct fchar *fc;
		struct rect r;

		if (ci < 0 || ci >= font->nchar)
			continue;
		fc = &font->fchar[ci];
		r.min.x = p.x + fc->left;
		r.min.y = p.y - (font->ascent - fc->miny);
		r.max.x = r.min.x + (fc->maxx - fc->minx);
		r.max.y = r.min.y + (fc->maxy - fc->miny);
		if (bg) {
			struct rect br = { { p.x, p.y - font->ascent },
					   { p.x + fc->width, r.max.y } };

			memdraw(dst, br, bg, (struct pt){ bp.x, bp.y - font->ascent },
				opaque, (struct pt){ 0, 0 }, op);
			bp.x += fc->width;
		}
		memdraw(dst, r, src, (struct pt){ sp.x + fc->left, sp.y + fc->miny },
			font, (struct pt){ fc->minx, fc->miny }, op);
		p.x += fc->width;
		sp.x += fc->width;
	}
out:
	dst->clipr = oclip;
}

/* Interpret one write to the data file. */
int draw_mesg(struct dclient *c, const u8 *a, size_t n)
{
	const u8 *e = a + n;
	int op, m;

#define NEED(k)	do { if (e - a < (k)) return -EINVAL; } while (0)
	while (a < e) {
		struct dimg *d, *s, *mk;

		op = c->op;
		c->op = SoverD;
		switch (*a) {
		case 'b': {	/* allocate: b id screen refresh chan repl R clipR color */
			struct rect r, cr;
			u32 id, chan;
			struct dscreen *sc;

			NEED(m = 51);
			id = L(a + 1);
			chan = L(a + 10);
			r = Rc(a + 15);
			cr = Rc(a + 31);
			if (L(a + 5)) {
				/* a window, on top of the others */
				u32 color = L(a + 47);
				struct rect vr = r;

				sc = scr(c, a + 5);
				if (!sc)
					return -ENOENT;
				d = dimg_alloc(sc->image->chan, a[14], r, cr,
					       color == DNofill ? 0 : color);
				if (!d)
					return -ENOMEM;
				rect_clip(&d->clipr, &r);
				if (color == DNofill && rect_clip(&vr, &sc->image->r))
					for (m = vr.min.y; m < vr.max.y; m++)
						memcpy(pixel(d, vr.min.x, m),
						       pixel(sc->image, vr.min.x, m),
						       rect_dx(&vr) * sizeof(u32));
				m = 51;
				d->screen = sc;
				sc->ref++;
				list_add_tail(&d->layer, &sc->windows);
				changed(d, d->r);
			} else {
				d = dimg_alloc(chan, a[14], r, cr, L(a + 47));
				if (!d)
					return -ENOMEM;
			}
			if (install(c, id, d))
				return -EEXIST;
			break;
		}
		case 'A': {	/* allocscreen: A id imageid fillid public */
			struct dscreen *sc;

			NEED(m = 14);
			d = img(c, a + 5);
			s = img(c, a + 9);
			if (!d || !s)
				return -ENOENT;
			sc = kzalloc(sizeof(*sc), GFP_KERNEL);
			if (!sc)
				return -ENOMEM;
			sc->id = L(a + 1);
			sc->ref = 1;
			INIT_LIST_HEAD(&sc->windows);
			sc->image = d;
			sc->fill = s;
			sc->public = a[13];
			d->ref++;
			s->ref++;
			if (xa_insert(&c->screens, sc->id, sc, GFP_KERNEL)) {
				dimg_put(d);
				dimg_put(s);
				kfree(sc);
				return -EEXIST;
			}
			break;
		}
		case 'F': {	/* free screen */
			struct dscreen *sc;

			NEED(m = 5);
			sc = xa_erase(&c->screens, (u32)L(a + 1));
			dscreen_put(sc);
			break;
		}
		case 'S':	/* use a public screen: nothing to do */
			NEED(m = 9);
			break;
		case 'c':	/* c id repl clipR */
			NEED(m = 22);
			d = img(c, a + 1);
			if (!d)
				return -ENOENT;
			d->repl = a[5];
			d->clipr = Rc(a + 6);
			break;
		case 'd':	/* d dst src mask R sp mp */
			NEED(m = 45);
			d = img(c, a + 1);
			s = img(c, a + 5);
			mk = img(c, a + 9);
			if (!d || !s || !mk)
				return -ENOENT;
			memdraw(d, Rc(a + 13), s, P(a + 29), mk, P(a + 37), op);
			break;
		case 'D':
			NEED(m = 2);
			break;
		case 'e':	/* e dst src c a b thick sp alpha phi */
		case 'E':
			NEED(m = 45);
			d = img(c, a + 1);
			s = img(c, a + 5);
			if (!d || !s)
				return -ENOENT;
			ellipse(d, P(a + 9), L(a + 17), L(a + 21),
				*a == 'E' ? -1 : L(a + 25), s, P(a + 29), op);
			break;
		case 'f':	/* free */
			NEED(m = 5);
			d = xa_erase(&c->images, (u32)L(a + 1));
			if (!d)
				return -ENOENT;
			if (c->infoid == L(a + 1))
				c->infoid = 0;
			dimg_put(d);
			break;
		case 'i':	/* i fontid nchars ascent */
			NEED(m = 10);
			d = img(c, a + 1);
			if (!d || L(a + 5) <= 0 || L(a + 5) > 65536)
				return -EINVAL;
			kfree(d->fchar);
			d->nchar = L(a + 5);
			d->ascent = a[9];
			d->fchar = kcalloc(d->nchar, sizeof(*d->fchar), GFP_KERNEL);
			if (!d->fchar)
				return -ENOMEM;
			break;
		case 'l': {	/* l fontid srcid index R P left width */
			struct rect r;
			int ci;

			NEED(m = 37);
			d = img(c, a + 1);
			s = img(c, a + 5);
			ci = S16(a + 9);
			if (!d || !s || !d->fchar || ci >= d->nchar)
				return -EINVAL;
			r = Rc(a + 11);
			memdraw(d, r, s, P(a + 27), opaque, (struct pt){ 0, 0 },
				SinD | SoutD);
			d->fchar[ci] = (struct fchar){ r.min.x, r.max.x, r.min.y,
				r.max.y, (s8)a[35], a[36] };
			break;
		}
		case 'L':	/* L dst p0 p1 end0 end1 radius src sp */
			NEED(m = 45);
			d = img(c, a + 1);
			s = img(c, a + 33);
			if (!d || !s)
				return -ENOENT;
			line(d, P(a + 5), P(a + 13), L(a + 29), s, P(a + 37), op);
			break;
		case 'n': {	/* n id j name: attach a named image */
			struct dname *dn;
			char name[64];
			int j;

			NEED(6);
			j = a[5];
			NEED(m = 6 + j);
			if (j >= sizeof(name))
				return -EINVAL;
			memcpy(name, a + 6, j);
			name[j] = 0;
			s = NULL;
			list_for_each_entry(dn, &names, list)
				if (!strcmp(dn->name, name))
					s = dn->img;
			if (!s)
				return -ENOENT;
			s->ref++;
			if (install(c, L(a + 1), s))
				return -EEXIST;
			c->infoid = L(a + 1);
			break;
		}
		case 'N': {	/* N id in j name: (un)publish a name */
			struct dname *dn, *t;
			int j;

			NEED(7);
			j = a[6];
			NEED(m = 7 + j);
			d = img(c, a + 1);
			if (!d || j >= 64)
				return -EINVAL;
			list_for_each_entry_safe(dn, t, &names, list)
				if (strlen(dn->name) == j && !memcmp(dn->name, a + 7, j)) {
					list_del(&dn->list);
					dimg_put(dn->img);
					kfree(dn);
				}
			if (a[5]) {
				dn = kzalloc(sizeof(*dn), GFP_KERNEL);
				if (!dn)
					return -ENOMEM;
				memcpy(dn->name, a + 7, j);
				dn->img = d;
				d->ref++;
				list_add(&dn->list, &names);
			}
			break;
		}
		case 'o': {	/* o id rmin screenrmin: change the logical origin */
			struct pt o, delta;

			NEED(m = 21);
			d = img(c, a + 1);
			if (!d)
				return -ENOENT;
			o = P(a + 5);
			delta = (struct pt){ o.x - d->r.min.x, o.y - d->r.min.y };
			if (d->screen) {
				/* also moves the window to screenrmin */
				struct rect old = screen_rect(d);
				struct pt so = P(a + 13);

				d->r = rect_add(d->r, delta);
				d->clipr = rect_add(d->clipr, delta);
				d->delta = (struct pt){ so.x - o.x, so.y - o.y };
				expose(d->screen, old);
				changed(d, d->r);
				break;
			}
			d->r = rect_add(d->r, delta);
			d->clipr = rect_add(d->clipr, delta);
			break;
		}
		case 'O':	/* O op: for the next drawing operation */
			NEED(m = 2);
			c->op = a[1];
			break;
		case 'p':	/* p dst n end0 end1 radius src sp dp... */
		case 'P': {
			struct pt *pts, o = { 0, 0 }, sp;
			const u8 *q;
			int np, k;

			NEED(31);
			d = img(c, a + 1);
			s = img(c, a + 19);
			np = S16(a + 5) + 1;
			if (!d || !s)
				return -ENOENT;
			sp = P(a + 23);
			pts = kmalloc_array(np, sizeof(*pts), GFP_KERNEL);
			if (!pts)
				return -ENOMEM;
			for (q = a + 31, k = 0; k < np && q; k++) {
				q = coord(q, e, o.x, &o.x);
				if (q)
					q = coord(q, e, o.y, &o.y);
				pts[k] = o;
			}
			if (!q) {
				kfree(pts);
				return -EINVAL;
			}
			m = q - a;
			if (*a == 'P')
				fillpoly(d, pts, np, L(a + 7) != 1, s, sp, pts[0], op);
			else
				for (k = 0; k + 1 < np; k++)
					line(d, pts[k], pts[k + 1], L(a + 15), s,
					     (struct pt){ sp.x + pts[k].x - pts[0].x,
							  sp.y + pts[k].y - pts[0].y }, op);
			kfree(pts);
			break;
		}
		case 'r': {	/* r id R: read pixels */
			struct rect r, ir;

			NEED(m = 21);
			d = img(c, a + 1);
			if (!d)
				return -ENOENT;
			r = Rc(a + 5);
			ir = r;
			if (!rect_clip(&ir, &d->r) || memcmp(&ir, &r, sizeof(r)))
				return -EINVAL;
			vfree(c->rbuf);
			c->rbuf = unload(d, r, &c->rlen);
			if (!c->rbuf)
				return -ENOMEM;
			break;
		}
		case 's':	/* s dst src font P clipR sp n index[n] */
		case 'x': {	/* ... + bg bp */
			int ni, base = *a == 'x' ? 59 : 47;

			NEED(base);
			d = img(c, a + 1);
			s = img(c, a + 5);
			mk = img(c, a + 9);
			ni = S16(a + 45);
			NEED(m = base + 2 * ni);
			if (!d || !s || !mk || !mk->fchar)
				return -ENOENT;
			drawstring(d, P(a + 13), s, P(a + 37), mk, Rc(a + 21),
				   a + base, ni, *a == 'x' ? img(c, a + 47) : NULL,
				   *a == 'x' ? P(a + 51) : (struct pt){ 0, 0 }, op);
			break;
		}
		case 't': {	/* t top nw ids...: raise or lower windows */
			struct dscreen *sc = NULL;
			int k, nw;

			NEED(4);
			nw = S16(a + 2);
			NEED(m = 4 + 4 * nw);
			for (k = 0; k < nw; k++) {
				d = img(c, a + 4 + 4 * k);
				if (!d || !d->screen || (sc && d->screen != sc))
					return -EINVAL;
				sc = d->screen;
			}
			/* the first one named ends up at the very top (bottom) */
			for (k = nw - 1; k >= 0; k--) {
				d = img(c, a + 4 + 4 * k);
				if (a[1])
					list_move_tail(&d->layer, &sc->windows);
				else
					list_move(&d->layer, &sc->windows);
			}
			for (k = 0; k < nw; k++)
				expose(sc, screen_rect(img(c, a + 4 + 4 * k)));
			break;
		}
		case 'v':	/* flush */
			m = 1;
			draw_flush_dirty();
			break;
		case 'y':	/* y id R data */
		case 'Y': {
			struct rect r, ir;
			size_t used;

			NEED(21);
			d = img(c, a + 1);
			if (!d)
				return -ENOENT;
			r = Rc(a + 5);
			ir = r;
			if (!rect_clip(&ir, &d->r) || memcmp(&ir, &r, sizeof(r)))
				return -EINVAL;
			used = *a == 'y' ? load(d, r, a + 21, e - a - 21) :
					   cload(d, r, a + 21, e - a - 21);
			if (!used)
				return -EINVAL;
			changed(d, r);
			m = 21 + used;
			break;
		}
		default:
			pr_info_ratelimited("unknown message '%c'\n", *a);
			return -EINVAL;
		}
		a += m;
	}
	return 0;
#undef NEED
}
