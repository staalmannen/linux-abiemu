#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Build the modules for another architecture in a separate directory, so
# that the source tree keeps its native build:
#
#   scripts/cross-build.sh OUTDIR KDIR [ARCH [CROSS_COMPILE]]
#
#   OUTDIR         where the sources are copied and built (the .ko files
#                  end up in OUTDIR/*/; tests/run-qemu.sh takes it as MODTOP)
#   KDIR           the kernel build tree of the target, e.g. the
#                  linux-headers package of an arm64 kernel.  Its helper
#                  programs (scripts/basic/fixdep, scripts/mod/modpost, ...)
#                  must run on this machine: a distribution's arm64
#                  headers package has arm64 ones, which can be replaced
#                  by those of the same kernel version for this machine.
#   ARCH           default arm64
#   CROSS_COMPILE  default aarch64-linux-gnu-
set -e
[ $# -ge 2 ] || { sed -n '4,17p' "$0"; exit 1; }
OUT=$1 KDIR=$2 ARCH=${3:-arm64} CROSS=${4:-aarch64-linux-gnu-}
TOP=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
cd "$TOP"
if [ -d .git ] && command -v git >/dev/null; then
	git ls-files -co --exclude-standard
else
	find . -type f ! -path './.git/*'
fi | grep -v -e '^tests/roots' -e '\.ko$' -e '\.o$' -e '\.mod' -e '\.cmd$' |
	tar -cf - -T - | tar -xf - -C "$OUT"
make -C "$KDIR" ARCH="$ARCH" CROSS_COMPILE="$CROSS" M="$OUT" modules
ls "$OUT"/*/*.ko
