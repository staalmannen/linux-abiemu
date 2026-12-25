/* SPDX-License-Identifier: GPL-2.0 */
/*
 * p9draw - talks the draw(3) protocol to /dev/draw like libdraw does,
 * and checks the result by reading pixels back.
 */
#include "p9lib.h"

static uchar msg[4096];
static int mlen;
static long datafd;

static void bl(long v) { msg[mlen++] = v; msg[mlen++] = v >> 8; msg[mlen++] = v >> 16; msg[mlen++] = v >> 24; }
static void bs(int v) { msg[mlen++] = v; msg[mlen++] = v >> 8; }
static void bc(int c) { msg[mlen++] = c; }
/* an absolute coordinate in the 3 byte form of draw(3) */
static void bcoord(int v) { bc((v & 0x7f) | 0x80); bc((v >> 7) & 0xff); bc((v >> 15) & 0xff); }
static void bstr(const char *s) { while (*s) msg[mlen++] = *s++; }
static void bpt(int x, int y) { bl(x); bl(y); }
static void brect(int a, int b, int c, int d) { bl(a); bl(b); bl(c); bl(d); }
static long flush(void)
{
	long n = write(datafd, msg, mlen);

	mlen = 0;
	return n;
}

#define XRGB32	0x68081828
#define ARGB32	0x48081828
#define GREY1	0x31
#define GREY8	0x38
#define BIG	0x3FFFFFFF

static long allocimage(int id, unsigned long chan, int repl, int x0, int y0,
		       int x1, int y1, unsigned long color)
{
	bc('b'); bl(id); bl(0); bc(0); bl(chan); bc(repl);
	brect(x0, y0, x1, y1);
	if (repl)
		brect(-BIG, -BIG, BIG, BIG);
	else
		brect(x0, y0, x1, y1);
	bl(color);
	return flush();
}

static void draw(int dst, int src, int mask, int x0, int y0, int x1, int y1,
		 int sx, int sy)
{
	bc('d'); bl(dst); bl(src); bl(mask); brect(x0, y0, x1, y1);
	bpt(sx, sy); bpt(0, 0);
}

/* read one pixel of an image as raw bytes */
static long readpix(int id, int x, int y, uchar *out, int n)
{
	bc('r'); bl(id); brect(x, y, x + n, y + 1);
	if (flush() < 0)
		return -1;
	return read(datafd, out, 4 * n);
}

static int isrgb(const uchar *p, int r, int g, int b)
{
	int dr = p[2] - r, dg = p[1] - g, db = p[0] - b;

	return dr * dr + dg * dg + db * db < 3 * 4 * 4;
}

int main(int argc, char **argv)
{
	char info[160], path[64], *q;
	uchar px[64];
	long ctl, n;
	int client, i;

	puts_("# p9draw\n");
	ctl = open("/dev/draw/new", ORDWR);
	check(ctl >= 0, "open /dev/draw/new");
	n = read(ctl, info, 144);
	info[n > 0 ? n : 0] = 0;
	check(n == 144 && contains(info, n, "x8r8g8b8"), "screen info: 12 fields, x8r8g8b8");
	for (client = 0, q = info; *q == ' '; q++)
		;
	while (*q >= '0' && *q <= '9')
		client = client * 10 + *q++ - '0';
	path[0] = 0;
	q = scat(path, "/dev/draw/");
	{
		char num[12]; int k = 11, c = client;

		num[k] = 0;
		do { num[--k] = '0' + c % 10; c /= 10; } while (c);
		q = scat(q, num + k);
	}
	scat(q, "/data");
	datafd = open(path, ORDWR);
	check(datafd >= 0, "open the client's data file");

	check(allocimage(1, XRGB32, 1, 0, 0, 1, 1, 0xFF0000FF) > 0, "allocate red");
	allocimage(2, XRGB32, 1, 0, 0, 1, 1, 0x00FF00FF);
	allocimage(3, GREY1, 1, 0, 0, 1, 1, 0xFFFFFFFF);	/* opaque */
	allocimage(4, ARGB32, 1, 0, 0, 1, 1, 0x00008080);	/* half blue */

	draw(0, 1, 3, 10, 10, 110, 60, 0, 0);
	check(flush() > 0 && readpix(0, 20, 20, px, 1) == 4 && isrgb(px, 255, 0, 0),
	      "draw a red rectangle on the screen");
	readpix(0, 9, 9, px, 1);
	check(!isrgb(px, 255, 0, 0), "nothing outside the rectangle");

	draw(0, 4, 3, 10, 10, 50, 50, 0, 0);
	flush();
	readpix(0, 20, 20, px, 1);
	check(isrgb(px, 127, 0, 128), "alpha compositing: half blue over red");

	/* a font cache is one row of characters, however large they are */
	check(allocimage(5, GREY8, 0, 0, 0, 40000, 200, 0x000000FF) > 0, "an image wider than 16384");
	draw(5, 3, 3, 39990, 190, 40000, 200, 0, 0);
	flush();
	check(readpix(5, 39995, 195, px, 1) == 1 && px[0] == 255, "... and its far corner");
	check(allocimage(6, GREY8, 0, 0, 0, 1 << 20, 1 << 20, 0x000000FF) < 0, "one of 2^40 pixels is refused");
	check(allocimage(6, GREY8, 0, -0x7fffffff, 0, 0x7fffffff, 1, 0x000000FF) < 0, "and one wider than an int");
	bc('f'); bl(5);
	flush();

	/* line, ellipse, polygon */
	bc('L'); bl(0); bpt(200, 100); bpt(300, 100); bl(0); bl(0); bl(2);
	bl(2); bpt(0, 0);
	flush();
	readpix(0, 250, 101, px, 1);
	check(isrgb(px, 0, 255, 0), "thick line");
	bc('E'); bl(0); bl(1); bpt(400, 300); bl(50); bl(30); bl(0); bpt(0, 0);
	bl(0); bl(0);
	flush();
	readpix(0, 400, 300, px, 2);
	i = isrgb(px, 255, 0, 0);
	readpix(0, 455, 300, px, 1);
	check(i && !isrgb(px, 255, 0, 0), "filled ellipse");
	bc('P'); bl(0); bs(2); bl(0); bl(0); bl(0); bl(2); bpt(0, 0);
	bcoord(600); bcoord(400); bcoord(700); bcoord(400);
	bcoord(650); bcoord(300);
	flush();
	readpix(0, 650, 395, px, 1);
	check(isrgb(px, 0, 255, 0), "filled polygon");
	/* a thin line of (2,1) never ended, in the kernel */
	{
		int x, y, bad = 0;

		for (x = -5; x <= 5; x++)
			for (y = -5; y <= 5; y++) {
				allocimage(5, XRGB32, 0, 0, 0, 100, 100, 0x000000FF);
				bc('L'); bl(5); bpt(50, 50); bpt(50 + x, 50 + y);
				bl(0); bl(0); bl(0); bl(2); bpt(0, 0);
				flush();
				readpix(5, 50 + x, 50 + y, px, 1);
				bad += !isrgb(px, 0, 255, 0);
				readpix(5, 50, 50, px, 1);
				bad += !isrgb(px, 0, 255, 0);
				bc('f'); bl(5);
			}
		check(!bad, "short lines in every direction reach their end");
	}
	/* coordinates far outside cost no more than the part that shows */
	allocimage(5, XRGB32, 0, 0, 0, 100, 100, 0x000000FF);
	bc('L'); bl(5); bpt(0, 0); bpt(1000000000, 500000000);
	bl(0); bl(0); bl(0); bl(2); bpt(0, 0);
	bc('L'); bl(5); bpt(-1000000000, 70); bpt(1000000000, 70);
	bl(0); bl(0); bl(0); bl(2); bpt(0, 0);
	flush();
	readpix(5, 80, 40, px, 1);
	i = isrgb(px, 0, 255, 0);
	readpix(5, 99, 70, px, 1);
	check(i && isrgb(px, 0, 255, 0), "lines that end far outside the image");
	bc('E'); bl(5); bl(1); bpt(50, 50); bl(1000000000); bl(1000000000);
	bl(-1); bpt(0, 0); bl(0); bl(0);
	flush();
	readpix(5, 99, 99, px, 1);
	check(isrgb(px, 255, 0, 0), "an ellipse far larger than the image");
	bc('f'); bl(5);
	flush();

	/* loading pixel data, plain and compressed */
	allocimage(5, GREY8, 0, 0, 0, 9, 1, 0);
	bc('y'); bl(5); brect(0, 0, 4, 1); bc(0); bc(85); bc(170); bc(255);
	flush();
	bc('r'); bl(5); brect(0, 0, 4, 1); flush();
	n = read(datafd, px, 4);
	check(n == 4 && px[0] == 0 && px[1] == 85 && px[2] == 170 && px[3] == 255,
	      "load and read back GREY8 pixels");
	bc('Y'); bl(5); brect(0, 0, 9, 1);
	bc(128 + 2); bc(10); bc(20); bc(30);	/* literal 10 20 30 */
	bc((6 - 3) << 2); bc(2);		/* copy 6 from 3 back */
	flush();
	bc('r'); bl(5); brect(0, 0, 9, 1); flush();
	n = read(datafd, px, 9);
	check(n == 9 && px[0] == 10 && px[3] == 10 && px[8] == 30,
	      "compressed load");

	/* a font with one solid 4x8 glyph, drawn twice */
	allocimage(6, GREY8, 0, 0, 0, 8, 8, 0);
	allocimage(7, GREY8, 1, 0, 0, 1, 1, 0xFFFFFFFF);
	bc('i'); bl(6); bl(2); bc(8);
	bc('l'); bl(6); bl(7); bs(0); brect(0, 0, 4, 8); bpt(0, 0); bc(0); bc(5);
	bc('s'); bl(0); bl(1); bl(6); bpt(500, 500); brect(0, 0, BIG, BIG);
	bpt(0, 0); bs(2); bs(0); bs(0);
	check(flush() > 0, "font cache and string");
	readpix(0, 501, 495, px, 1);
	i = isrgb(px, 255, 0, 0);
	readpix(0, 504, 495, px, 1);
	check(i && !isrgb(px, 255, 0, 0), "glyphs land where draw(3) says");

	/* names */
	bc('N'); bl(1); bc(1); bc(5); bstr("myred");
	bc('n'); bl(10); bc(5); bstr("myred");
	draw(0, 10, 3, 120, 10, 130, 20, 0, 0);
	flush();
	readpix(0, 125, 15, px, 1);
	check(isrgb(px, 255, 0, 0), "publish and look up a named image");

	bc('f'); bl(10);
	bc('v');
	check(flush() > 0, "free and flush");

	{
		long m = open("/dev/mouse", ORDWR);
		char mb[64];

		write(m, "m 100 200", 9);
		n = read(m, mb, sizeof(mb));
		check(n == 49 && mb[0] == 'm' && contains(mb, n, " 100 ") &&
		      contains(mb, n, " 200 "), "/dev/mouse");
	}
	return done();
}
