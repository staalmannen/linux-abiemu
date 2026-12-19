# SPDX-License-Identifier: GPL-2.0
# Linux helpers for the test VM
all: uiput peek ptyrun

%: %.c
	gcc -O2 -static -o $@ $<
