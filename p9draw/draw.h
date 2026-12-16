/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _P9DRAW_H
#define _P9DRAW_H

#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/xarray.h>
#include <linux/wait.h>
#include <linux/list.h>

struct pt { int x, y; };
struct rect { struct pt min, max; };

static inline int rect_empty(const struct rect *r)
{
	return r->min.x >= r->max.x || r->min.y >= r->max.y;
}
static inline int rect_dx(const struct rect *r) { return r->max.x - r->min.x; }
static inline int rect_dy(const struct rect *r) { return r->max.y - r->min.y; }

/* Clip @r to @c; returns false if nothing is left. */
static inline bool rect_clip(struct rect *r, const struct rect *c)
{
	if (r->min.x < c->min.x) r->min.x = c->min.x;
	if (r->min.y < c->min.y) r->min.y = c->min.y;
	if (r->max.x > c->max.x) r->max.x = c->max.x;
	if (r->max.y > c->max.y) r->max.y = c->max.y;
	return !rect_empty(r);
}

/* Plan 9 channel descriptors */
enum { CRed, CGreen, CBlue, CGrey, CAlpha, CMap, CIgnore };
#define XRGB32	0x68081828
#define ARGB32	0x48081828
#define GREY1	0x31
#define DNofill	0xFFFFFF00	/* 'b': leave a new window's pixels alone */

/*
 * An image.  Pixels are stored as premultiplied 0xAARRGGBB whatever the
 * channel format; the format only matters for loading and reading.
 *
 * A window (a layer, screen != NULL) has its own pixels: the backing
 * store of Plan 9's memlayer, always complete.  Its windows are kept in
 * stacking order on the screen, and whatever is drawn into a window is
 * copied to the visible parts of the screen's image (which may itself
 * be a window, of another screen).
 */
struct dimg {
	int		ref;
	u32		chan;
	int		depth;
	bool		alpha;		/* chan has an alpha channel */
	bool		repl;
	struct rect	r, clipr;
	u32		*px;		/* pixel at r.min */
	int		stride;		/* in pixels */
	bool		owned;		/* px allocated by us */
	/* windows */
	struct dscreen	*screen;
	struct list_head layer;		/* on screen->windows, bottom first */
	struct pt	delta;		/* screen position = logical + delta */
	/* font cache */
	struct fchar	*fchar;
	int		nchar, ascent;
	char		*name;		/* published name ('N') */
};

struct fchar {
	int minx, maxx, miny, maxy;
	int left, width;
};

struct dscreen {
	int		id;
	int		ref;
	struct dimg	*image, *fill;
	bool		public;
	struct list_head windows;	/* bottom to top */
};

struct dclient {
	int		id;
	int		ref;		/* open files */
	struct mutex	lock;
	struct xarray	images;		/* id -> struct dimg */
	struct xarray	screens;
	int		infoid;
	int		op;
	u8		*rbuf;		/* result of 'r' */
	size_t		rlen;
	bool		dead;
	wait_queue_head_t refresh_wq;
	struct dentry	*dir;
};

/* draw.c */
extern struct dimg *screen_image;
extern struct mutex draw_lock;		/* serialises all drawing */
int draw_init(void);
void fb_probe(void);
void draw_exit(void);
void draw_flush(const struct rect *r);
struct dimg *dimg_alloc(u32 chan, bool repl, struct rect r, struct rect clipr,
			u32 color);
void dimg_put(struct dimg *i);
void dscreen_put(struct dscreen *s);
void draw_flush_dirty(void);
void draw_cursor_move(int x, int y);
void draw_cursor_set(const u8 *buf, size_t n);
int draw_mesg(struct dclient *c, const u8 *a, size_t n);
int chan_to_str(u32 chan, char *buf, size_t n);
int chan_depth(u32 chan);

/* kbd.c */
int kbd_init(void);
void kbd_exit(void);

/* mouse.c */
int mouse_init(void);
void mouse_exit(void);
struct input_dev;
void mouse_input(struct input_dev *dev, unsigned int type, unsigned int code,
		 int value);

#endif
