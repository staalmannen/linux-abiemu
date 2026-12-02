#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Build an initramfs that boots a Linux kernel straight into a foreign
# system ("NetBSD/kLinux"):
#
#   mkinitramfs-foreign.sh <os> <out.cpio.gz> [busybox]
#
# Boot with e.g.  root=/dev/vda1 rootfstype=ext4 abiemu.init=/bin/sh
#
# The initramfs (static busybox + the abiemu modules) mounts the root
# file system given by root=, which holds the foreign tree, loads the
# personality, and runs abiemu.init (default /sbin/init) inside it
# through scripts/abiemu-chroot.  Most foreign init systems expect to
# mount their own disks and configure hardware, which they cannot do
# on Linux; a shell or a small rc script is the realistic start.
set -e
[ $# -ge 2 ] || { echo "usage: $0 <os> <out.cpio.gz> [busybox]" >&2; exit 1; }
OS=$1 OUT=$(realpath -m "$2") BUSYBOX=${3:-$(command -v busybox)}
TOP=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

mkdir -p $W/bin $W/mod $W/dev $W/proc $W/sys $W/root
cp "$BUSYBOX" $W/bin/busybox
find "$TOP" -name '*.ko' -exec cp {} $W/mod/ \;
cp "$TOP/scripts/abiemu-chroot" $W/bin/
cat > $W/init <<INIT
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
root= fstype=auto init=/sbin/init
for a in \$(cat /proc/cmdline); do
	case \$a in
	root=*) root=\${a#root=} ;;
	rootfstype=*) fstype=\${a#rootfstype=} ;;
	abiemu.init=*) init=\${a#abiemu.init=} ;;
	esac
done
while [ -n "\$root" ] && [ ! -e "\$root" ]; do sleep 1; done
[ -n "\$root" ] && mount -t \$fstype "\$root" /root
MODDIR=/mod exec /bin/abiemu-chroot $OS /root \$init
INIT
chmod +x $W/init
(cd $W && find . | cpio -o -H newc --quiet | gzip -9) > "$OUT"
echo "wrote $OUT"
