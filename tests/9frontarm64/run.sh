#!/bin/sh
# Plan 9 arm64 programs built by 9front's own compilers, in two guests:
#  1. x86 (the host's kernel): the amd64 compilers in roots/9front386
#     cross-build arm64 libraries, commands, 7c/7l and a test program
#     (build.rc); guest-build.sh prints them packed between markers
#  2. arm64 (ARCH=arm64 and its KERNEL, KMODDIR, BUSYBOX, MODTOP): they
#     run there (guest.sh, run.rc), the compiler included.
# Run from tests/ by "make run-arm64".
cd "$(dirname "$0")/.." || exit 1
D=9frontarm64
env -u ARCH -u KERNEL -u KMODDIR -u MODTOP -u BUSYBOX ./run-qemu.sh -t 1800 \
	-r 9front386=roots/9front386 $D/guest-build.sh $D/build.rc $D/tarm64.c \
	../scripts/abiemu-chroot > $D/build.log 2>&1
grep -a '^RESULT' $D/build.log
awk '/^=== arm64 end/ { p = 0 } p { print } /^=== arm64 begin/ { p = 1 }' $D/build.log |
	tr -d '\r' | base64 -d > $D/arm64.tgz 2>/dev/null
ARCH=arm64 ./run-qemu.sh -t 900 -r 9front386=roots/9front386 $D/guest.sh \
	$D/arm64.tgz $D/run.rc ../scripts/abiemu-chroot | grep -a -E '^(RESULT|not ok)'
