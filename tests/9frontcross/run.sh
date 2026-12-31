#!/bin/sh
# run.sh arm64|arm|spim|mips|power64|power|68020: Plan 9 programs for arm64,
# arm, 32-bit mips (little- or big-endian), power64, power or 68020 built by
# 9front's own
# compilers, in two
# guests:
#  1. x86 (the host's kernel): the amd64 compilers in roots/9front386
#     cross-build libraries, commands, the compiler and a test program
#     (build.rc); guest-build.sh prints them packed between markers
#  2. arm64 (ARCH=arm64 and its KERNEL, KMODDIR, BUSYBOX, MODTOP), or
#     mips64el for spim, mips64 (big-endian) for mips, ppc64 for
#     power64 and power, m68k (a 68040) for 68020: they run there
#     (guest.sh, run.rc), the compiler included; arm programs as 32-bit
#     (AArch32) tasks, spim and mips ones as o32 tasks.
# Run from tests/ by "make run-arm64", "make run-mips64el" and
# "make run-mips64".
cd "$(dirname "$0")/.." || exit 1
D=9frontcross
case $1 in
arm64)	O=7 ;;
arm)	O=5 ;;
spim)	O=0 ; GUEST=mips64el ;;
mips)	O=v ; GUEST=mips64 ;;
power64) O=9 ; GUEST=ppc64 ;;
power)	O=q ; GUEST=ppc64 ;;
68020)	O=2 ; GUEST=m68k ;;
*)	echo "usage: run.sh arm64|arm|spim|mips|power64|power|68020" >&2; exit 1 ;;
esac
# the compiler's own name: spim's 0c and 0l are vc -l and vl -L
C=$O; [ $1 = spim ] && C=v
printf 'objtype=%s\nO=%s\nC=%s\n' "$1" "$O" "$C" > $D/env.rc
# (the x86 guest boots the host's kernel, or X86_KVER's)
env -u ARCH -u KERNEL -u KMODDIR -u KMODS -u MODTOP -u BUSYBOX KVER=${X86_KVER:-$(uname -r)} \
	./run-qemu.sh -t 1800 \
	-r 9front386=roots/9front386 $D/guest-build.sh $D/build.rc $D/tcross.c \
	$D/env.rc ../scripts/abiemu-chroot > $D/build-$1.log 2>&1
grep -a '^RESULT' $D/build-$1.log
tr -d '\r' < $D/build-$1.log |
	awk -v t="$1" '$0 == "=== " t " end" { p = 0 } p { print } $0 == "=== " t " begin" { p = 1 }' |
	base64 -d > $D/$1.tgz 2>/dev/null
ARCH=${GUEST:-arm64} ./run-qemu.sh -t 900 -r 9front386=roots/9front386 $D/guest.sh \
	$D/$1.tgz $D/run.rc $D/env.rc ../scripts/abiemu-chroot | grep -a -E '^(RESULT|not ok)'
