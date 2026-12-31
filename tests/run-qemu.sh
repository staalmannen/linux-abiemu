#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Boot a kernel in QEMU with the abiemu modules and run a script.
#
#   run-qemu.sh [-r name=dir]... [-t seconds] <guest-script> [files...]
#
# The guest is a busybox initramfs.  The modules are in /mod, extra
# files in /t, and each "-r name=dir" tree is copied to /roots/name
# (e.g. an unpacked FreeBSD base system to chroot into).
#
# Environment:
#   KVER    kernel version to boot, needs /boot/vmlinuz-$KVER
#   KERNEL  kernel image (default /boot/vmlinuz-$KVER)
#   BUSYBOX static busybox binary (default: from $PATH)
#   QEMU_OPTS  extra QEMU options, e.g. "-enable-kvm"
#   KMODS      kernel modules of $KVER to add, loaded in order before the
#              script runs (e.g. "netfs 9pnet 9pnet_fd 9p")
#   APPEND     extra kernel command line, e.g. "vga=0x318" for a frame buffer
#   ARCH       x86_64 (default), arm64, mips64el, mips64 (big-endian),
#              sparc64, ppc64 (big-endian), ppc64le, riscv64 or m68k: the guest's
#              architecture
#   MODTOP     where the abiemu modules were built (default: the source
#              tree; for arm64, the cross build's tree)
#   KMODDIR    the modules of $KVER (default /lib/modules/$KVER)
set -e

KVER=${KVER:-$(uname -r)}
ARCH=${ARCH:-x86_64}
KERNEL=${KERNEL:-/boot/vmlinuz-$KVER}
KMODDIR=${KMODDIR:-/lib/modules/$KVER}
BUSYBOX=${BUSYBOX:-$(command -v busybox)}
TOP=$(cd "$(dirname "$0")/.." && pwd)
TIMEOUT=300
ROOTS=

while [ $# -gt 0 ]; do
	case "$1" in
	-r) ROOTS="$ROOTS $2"; shift 2 ;;
	-t) TIMEOUT=$2; shift 2 ;;
	*) break ;;
	esac
done
SCRIPT=$1; shift

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
R=$WORK/root
mkdir -p $R/bin $R/mod $R/t $R/proc $R/sys $R/dev $R/tmp $R/roots

cp "$BUSYBOX" $R/bin/busybox
for m in "${MODTOP:-$TOP}"/*/*.ko; do cp "$m" $R/mod/; done
mkdir -p $R/kmod
for k in $KMODS; do
	f=$(find "$KMODDIR" -name "$k.ko*" | head -1)
	[ -n "$f" ] || { echo "no module $k" >&2; exit 1; }
	case $f in
	*.zst) zstd -dq "$f" -o $R/kmod/$k.ko ;;
	*.xz) xz -dc "$f" > $R/kmod/$k.ko ;;
	*.gz) gzip -dc "$f" > $R/kmod/$k.ko ;;
	*) cp "$f" $R/kmod/$k.ko ;;
	esac
done
echo "$KMODS" > $R/kmod/order
cp "$SCRIPT" $R/t/run.sh
for f in "$@"; do cp -a "$f" $R/t/; done
for r in $ROOTS; do
	mkdir -p "$R/roots/${r%%=*}"
	cp -a "${r#*=}/." "$R/roots/${r%%=*}/"
done

echo "P9_SCREENSHOT=$P9_SCREENSHOT" > $R/t/env
echo "HOSTTIME=$(date +%s)" >> $R/t/env
cat > $R/init <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
echo "=== guest $(uname -r) ==="
for k in $(cat /kmod/order); do insmod /kmod/$k.ko; done
. /t/env; export P9_SCREENSHOT
# a guest without a real-time clock (arm64 virt: the PL031 is a module)
[ "$(date +%Y)" = 1970 ] && date -s "@$HOSTTIME" >/dev/null
sh /t/run.sh
echo "=== guest exit status $? ==="
poweroff -f
INIT
chmod +x $R/init

(cd $R && find . | cpio -o -H newc --quiet | gzip -1) > $WORK/initrd.gz

case $ARCH in
arm64|aarch64)
	QEMU="qemu-system-aarch64 -M virt -cpu max"
	CONSOLE=ttyAMA0 ;;
mips64el|mips64)
	# Malta (KERNEL a vmlinux), one CPU; at most 2 GB below its I/O hole
	QEMU="qemu-system-$ARCH -M malta -cpu MIPS64R2-generic"
	SMP=1
	CONSOLE=ttyS0 ;;
sparc64)
	# sun4u (KERNEL a vmlinux, which OpenBIOS loads), one CPU
	QEMU="qemu-system-sparc64 -M sun4u"
	SMP=1
	CONSOLE=ttyS0 ;;
m68k)
	# virt (KERNEL a vmlinux), a 68040, one CPU (Linux has no m68k SMP)
	QEMU="qemu-system-m68k -M virt -cpu m68040"
	SMP=1
	CONSOLE=ttyGF0 ;;
riscv64)
	# virt (KERNEL an Image), with QEMU's own OpenSBI
	QEMU="qemu-system-riscv64 -M virt -cpu rv64"
	CONSOLE=ttyS0 ;;
ppc64|ppc64le)
	# pseries (KERNEL a vmlinux, of either byte order), POWER9
	QEMU="qemu-system-ppc64 -M pseries,cap-cfpc=broken,cap-sbbc=broken,cap-ibs=broken,cap-ccf-assist=off -cpu POWER9"
	CONSOLE=hvc0 ;;
*)
	QEMU="qemu-system-x86_64 -cpu max"
	CONSOLE=ttyS0 ;;
esac
timeout "$TIMEOUT" $QEMU -m 1024 -smp ${SMP:-2} \
	-kernel "$KERNEL" -initrd $WORK/initrd.gz \
	-append "console=$CONSOLE panic=-1 loglevel=6 quiet rdinit=/init $APPEND" \
	-nographic -no-reboot $QEMU_OPTS < /dev/null
