/* SPDX-License-Identifier: GPL-2.0 */
/*
 * uiput - type and click through a virtual uinput keyboard/mouse,
 * to drive interactive programs in the test VM.
 *
 *	uiput type 'text'	type text (US layout, newline is Enter)
 *	uiput key NAME		press a named key: esc, bs, up, down, ...
 *	uiput click N		click mouse button N (1 left, 2 middle, 3 right)
 *	uiput press N		hold mouse button N down (for drags and menus)
 *	uiput release N		let it go
 *	uiput move DX DY	relative mouse motion
 *	uiput sleep MS		pause
 *
 * Several commands may follow each other on one command line.
 */
#include <fcntl.h>
#include <linux/uinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int fd;

static void emit(int type, int code, int value)
{
	struct input_event ev = { .type = type, .code = code, .value = value };

	if (write(fd, &ev, sizeof(ev)) != sizeof(ev))
		perror("uiput: write");
}

static void syn(void)
{
	emit(EV_SYN, SYN_REPORT, 0);
	usleep(4000);
}

static void tap(int code, int shift)
{
	if (shift) {
		emit(EV_KEY, KEY_LEFTSHIFT, 1);
		syn();
	}
	emit(EV_KEY, code, 1);
	syn();
	emit(EV_KEY, code, 0);
	syn();
	if (shift) {
		emit(EV_KEY, KEY_LEFTSHIFT, 0);
		syn();
	}
}

static const struct { char c; int code, shift; } chars[] = {
	{'1',KEY_1,0},{'2',KEY_2,0},{'3',KEY_3,0},{'4',KEY_4,0},{'5',KEY_5,0},
	{'6',KEY_6,0},{'7',KEY_7,0},{'8',KEY_8,0},{'9',KEY_9,0},{'0',KEY_0,0},
	{'!',KEY_1,1},{'@',KEY_2,1},{'#',KEY_3,1},{'$',KEY_4,1},{'%',KEY_5,1},
	{'^',KEY_6,1},{'&',KEY_7,1},{'*',KEY_8,1},{'(',KEY_9,1},{')',KEY_0,1},
	{'-',KEY_MINUS,0},{'_',KEY_MINUS,1},{'=',KEY_EQUAL,0},{'+',KEY_EQUAL,1},
	{'[',KEY_LEFTBRACE,0},{'{',KEY_LEFTBRACE,1},{']',KEY_RIGHTBRACE,0},
	{'}',KEY_RIGHTBRACE,1},{';',KEY_SEMICOLON,0},{':',KEY_SEMICOLON,1},
	{'\'',KEY_APOSTROPHE,0},{'"',KEY_APOSTROPHE,1},{'`',KEY_GRAVE,0},
	{'~',KEY_GRAVE,1},{'\\',KEY_BACKSLASH,0},{'|',KEY_BACKSLASH,1},
	{',',KEY_COMMA,0},{'<',KEY_COMMA,1},{'.',KEY_DOT,0},{'>',KEY_DOT,1},
	{'/',KEY_SLASH,0},{'?',KEY_SLASH,1},{' ',KEY_SPACE,0},{'\n',KEY_ENTER,0},
	{'\t',KEY_TAB,0},
};

static const int letters[26] = {
	KEY_A,KEY_B,KEY_C,KEY_D,KEY_E,KEY_F,KEY_G,KEY_H,KEY_I,KEY_J,KEY_K,
	KEY_L,KEY_M,KEY_N,KEY_O,KEY_P,KEY_Q,KEY_R,KEY_S,KEY_T,KEY_U,KEY_V,
	KEY_W,KEY_X,KEY_Y,KEY_Z,
};

static void type(const char *s)
{
	unsigned i;

	for (; *s; s++) {
		if (*s >= 'a' && *s <= 'z') {
			tap(letters[*s - 'a'], 0);
			continue;
		}
		if (*s >= 'A' && *s <= 'Z') {
			tap(letters[*s - 'A'], 1);
			continue;
		}
		for (i = 0; i < sizeof(chars) / sizeof(chars[0]); i++)
			if (chars[i].c == *s) {
				tap(chars[i].code, chars[i].shift);
				break;
			}
	}
}

static const struct { const char *name; int code; } keys[] = {
	{"esc",KEY_ESC},{"bs",KEY_BACKSPACE},{"del",KEY_DELETE},
	{"up",KEY_UP},{"down",KEY_DOWN},{"left",KEY_LEFT},{"right",KEY_RIGHT},
	{"home",KEY_HOME},{"end",KEY_END},{"enter",KEY_ENTER},{"f1",KEY_F1},
};

int main(int argc, char **argv)
{
	struct uinput_setup us = { .id = { BUS_USB, 0x1234, 0x5678, 1 } };
	int i;

	fd = open("/dev/uinput", O_WRONLY);
	if (fd < 0) {
		perror("uiput: /dev/uinput");
		return 1;
	}
	ioctl(fd, UI_SET_EVBIT, EV_KEY);
	for (i = 1; i < 0x100; i++)
		ioctl(fd, UI_SET_KEYBIT, i);
	ioctl(fd, UI_SET_KEYBIT, BTN_LEFT);
	ioctl(fd, UI_SET_KEYBIT, BTN_MIDDLE);
	ioctl(fd, UI_SET_KEYBIT, BTN_RIGHT);
	ioctl(fd, UI_SET_EVBIT, EV_REL);
	ioctl(fd, UI_SET_RELBIT, REL_X);
	ioctl(fd, UI_SET_RELBIT, REL_Y);
	strcpy(us.name, "uiput");
	ioctl(fd, UI_DEV_SETUP, &us);
	ioctl(fd, UI_DEV_CREATE);
	usleep(300000);		/* let the input handlers connect */

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "type") && i + 1 < argc) {
			type(argv[++i]);
		} else if (!strcmp(argv[i], "key") && i + 1 < argc) {
			unsigned k;

			i++;
			for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++)
				if (!strcmp(keys[k].name, argv[i]))
					tap(keys[k].code, 0);
		} else if (!strcmp(argv[i], "click") && i + 1 < argc) {
			int b = atoi(argv[++i]);
			int code = b == 2 ? BTN_MIDDLE : b == 3 ? BTN_RIGHT : BTN_LEFT;

			emit(EV_KEY, code, 1);
			syn();
			usleep(50000);
			emit(EV_KEY, code, 0);
			syn();
		} else if ((!strcmp(argv[i], "press") ||
			    !strcmp(argv[i], "release")) && i + 1 < argc) {
			int down = argv[i][0] == 'p';
			int b = atoi(argv[++i]);

			emit(EV_KEY, b == 2 ? BTN_MIDDLE : b == 3 ? BTN_RIGHT :
				     BTN_LEFT, down);
			syn();
		} else if (!strcmp(argv[i], "move") && i + 2 < argc) {
			emit(EV_REL, REL_X, atoi(argv[i + 1]));
			emit(EV_REL, REL_Y, atoi(argv[i + 2]));
			syn();
			i += 2;
		} else if (!strcmp(argv[i], "sleep") && i + 1 < argc) {
			usleep(atoi(argv[++i]) * 1000);
		}
	}
	usleep(200000);
	ioctl(fd, UI_DEV_DESTROY);
	close(fd);
	return 0;
}
