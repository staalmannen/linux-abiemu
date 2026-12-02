# SPDX-License-Identifier: GPL-2.0
#
# Programs linked against a BSD's own shared libraries (from the trees
# in ../roots), so that the real libc and thread library run.
CC ?= gcc
CFLAGS = -O1 -fno-stack-protector -fno-pie -fcf-protection=none -fno-builtin
ROOTS ?= ../roots
FB = $(ROOTS)/freebsd
NB = $(ROOTS)/netbsd

PROGS = $(if $(wildcard $(FB)/lib/libthr.so.3),pthreads-freebsd) \
	$(if $(wildcard $(NB)/usr/lib/libpthread.so.1),pthreads-netbsd)

all: $(PROGS)

pthreads-freebsd: pthreads.c start-freebsd.S
	$(CC) $(CFLAGS) -DOS_FREEBSD -c pthreads.c -o $@.o
	$(CC) -c start-freebsd.S -o start-freebsd.o
	ld -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   start-freebsd.o $@.o $(FB)/lib/libthr.so.3 $(FB)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

pthreads-netbsd: pthreads.c start-netbsd.S
	$(CC) $(CFLAGS) -DOS_NETBSD -c pthreads.c -o $@.o
	$(CC) -c start-netbsd.S -o start-netbsd.o
	ld -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv start-netbsd.o $@.o \
	   $(NB)/usr/lib/libpthread.so.1 $(NB)/usr/lib/libc.so.12

clean:
	rm -f pthreads-freebsd pthreads-netbsd pthreads-freebsd.o \
	      pthreads-netbsd.o start-freebsd.o start-netbsd.o
.PHONY: all clean
