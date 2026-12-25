#!/bin/sh
# run.sh arm64|arm: Plan 9 programs for arm64 or arm built by 9front's
# own compilers, in two guests:
#  1. x86 (the host's kernel): the amd64 compilers in roots/9front386
#     cross-build libraries, commands, the compiler and a test program
#     (build.rc); guest-build.sh prints them packed between markers
#  2. arm64 (ARCH=arm64 and its KERNEL, KMODDIR, BUSYBOX, MODTOP): they
#     run there (guest.sh, run.rc), the compiler included; arm programs
#     as 32-bit (AArch32) tasks.
# Run from tests/ by "make run-arm64".
cd "$(dirname "$0")/.." || exit 1
D=9frontcross
case $1 in
arm64)	O=7 ;;
arm)	O=5 ;;
*)	echo "usage: run.sh arm64|arm" >&2; exit 1 ;;
esac
printf 'objtype=%s\nO=%s\n' "$1" "$O" > $D/env.rc
env -u ARCH -u KERNEL -u KMODDIR -u MODTOP -u BUSYBOX ./run-qemu.sh -t 1800 \
	-r 9front386=roots/9front386 $D/guest-build.sh $D/build.rc $D/tcross.c \
	$D/env.rc ../scripts/abiemu-chroot > $D/build-$1.log 2>&1
grep -a '^RESULT' $D/build-$1.log
tr -d '\r' < $D/build-$1.log |
	awk -v t="$1" '$0 == "=== " t " end" { p = 0 } p { print } $0 == "=== " t " begin" { p = 1 }' |
	base64 -d > $D/$1.tgz 2>/dev/null
ARCH=arm64 ./run-qemu.sh -t 900 -r 9front386=roots/9front386 $D/guest.sh \
	$D/$1.tgz $D/run.rc $D/env.rc ../scripts/abiemu-chroot | grep -a -E '^(RESULT|not ok)'
