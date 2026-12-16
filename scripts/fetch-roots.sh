#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Fetch foreign root trees for the test suite (or to play with).
#
#   scripts/fetch-roots.sh [destdir [os...]]   (default: tests/roots, all)
#
# Each system is fetched on its own: a failure (Docker Hub rate limits
# are common) does not stop the others; run the script again later.
#
# FreeBSD: the official freebsd/freebsd-runtime OCI image.
# NetBSD:  the root tree inside the madworx/netbsd image (a NetBSD
#          system packaged for QEMU); a slim subset is kept.
# 9front:  the amd64 root archive of https://github.com/staalmannen/nativix;
#          /bin is made of symlinks (Linux has no union directories).
#          FULL9=1 keeps the whole tree instead of the test subset.
set -e
TOP=$(cd "$(dirname "$0")/.." && pwd)
DEST=${1:-$TOP/tests/roots}
FETCH=$TOP/scripts/fetch-oci-rootfs.py
mkdir -p "$DEST"
DEST=$(cd "$DEST" && pwd)

# without a list: fetch every system in its own process
if [ $# -le 1 ]; then
	failed=
	for os in freebsd netbsd 9front; do
		sh "$0" "$DEST" $os || failed="$failed $os"
	done
	[ -z "$failed" ] || { echo "fetch-roots: failed:$failed" >&2; exit 1; }
	exit 0
fi
shift
want() { case " $WANT " in *" $1 "*) return 0 ;; esac; return 1; }
WANT=" $* "

if want freebsd && [ ! -d "$DEST/freebsd/bin" ]; then
	echo "== FreeBSD 14.3"
	python3 "$FETCH" freebsd/freebsd-runtime 14.3 amd64 "$DEST/freebsd"
fi

if want netbsd && [ ! -d "$DEST/netbsd/bin" ]; then
	echo "== NetBSD 10.1"
	TMP=$(mktemp -d)
	python3 "$FETCH" --layer-min 50000000 madworx/netbsd 10.1 amd64 "$TMP"
	N=$TMP/bsd
	T=$DEST/netbsd
	mkdir -p $T/usr/bin $T/usr/lib $T/dev $T/tmp
	cp -a $N/bin $N/sbin $N/lib $N/libexec $N/etc $N/root $T/
	cp -a $N/usr/libexec $T/usr/
	cp -a $N/usr/lib/*.so* $T/usr/lib/
	for b in id head wc tr uname env sort uniq sed awk grep find xargs \
		 less more vi tail touch true false basename dirname nc ftp telnet getent; do
		[ -e $N/usr/bin/$b ] && cp -a $N/usr/bin/$b $T/usr/bin/
	done
	chmod 1777 $T/tmp
	rm -rf "$TMP"
fi

if want 9front && [ ! -e "$DEST/9front/bin/rc" ]; then
	echo "== 9front (nativix root archive)"
	TMP=$(mktemp -d)
	git clone -q --depth 1 https://github.com/staalmannen/nativix "$TMP/nativix"
	mkdir -p "$TMP/x"
	tar -xJf "$TMP"/nativix/root_archive/9front_root-amd64-*.tar.xz -C "$TMP/x"
	N=$TMP/x/9front_root
	T=$DEST/9front
	if [ -n "$FULL9" ]; then
		mv "$N" "$T"
	else
		mkdir -p $T/amd64/bin $T/lib/ndb $T/lib/font/bit $T/adm
		cp -a $N/rc $N/adm/timezone $T/ 2>/dev/null || true
		mv $T/timezone $T/adm/ 2>/dev/null || true
		cp -a $N/lib/ndb/local $N/lib/fortunes $T/lib/ndb/ 2>/dev/null || true
		cp -a $N/lib/font/bit/lucm $N/lib/font/bit/vga $T/lib/font/bit/
		for b in rc ls cat echo date mkdir rm mv cp wc sed awk grep sort \
			 test du bind mount unmount ramfs sleep seq xd cmp tail \
			 basename cleanname pwd touch chmod tr uniq mtime ns hoc dc \
			 read sum md5sum sha1sum tee xargs fmt strings file diff ed \
			 walk tar gzip gunzip mk split look factor primes cal dd \
			 clock colors acme stats ps rio; do
			[ -e $N/amd64/bin/$b ] && cp $N/amd64/bin/$b $T/amd64/bin/
		done
	fi
	mkdir -p $T/bin $T/env $T/tmp $T/dev $T/net $T/mnt $T/srv $T/proc \
		 $T/fd $T/usr/glenda
	# the mount points the Plan 9 kernel's root device would provide
	for m in temp wsys term acme plumb exportfs keys factotum web; do
		mkdir -p $T/mnt/$m
	done
	chmod -R a+x $T/amd64/bin $T/rc/bin
	for f in $T/amd64/bin/* $T/rc/bin/*; do
		[ -f "$f" ] || continue
		n=$(basename $f)
		[ -e $T/bin/$n ] || ln -s ..${f#$T} $T/bin/$n
	done
	rm -rf "$TMP"
fi
