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
# 9front386: from the same archive, a root to build and run 386, arm64,
#          arm, mips, spim (little-endian mips), power64, power and 68020
#          programs: the compilers (8c, 7c, 5c, vc, 9c, qc, 2c and their linkers
#          and assemblers, mk, yacc) and the sources of libc, libbio, rc,
#          the compilers and a few commands; tests/9front386 and
#          tests/9frontcross build them there.  About 30 MB.
# illumos: the 64-bit libraries of the illumos sysroot release (ld.so.1,
#          libc, libsocket, ...); enough to run programs linked against
#          them, no commands.  The test programs are cross-linked.
# omnios:  the 32- and 64-bit commands and libraries of a few OmniOS
#          packages (ksh93, the core commands, the process tools, truss,
#          mdb), from pkg.omnios.org with scripts/fetch-omnios.py;
#          about 100 MB.
# bsd386:  i386 roots of FreeBSD, NetBSD and OpenBSD (bsd386/freebsd,
#          bsd386/netbsd, bsd386/openbsd) from the official base sets,
#          cut to the libraries and a few commands; about 200 MB, from
#          500 MB of downloads.  Not fetched unless asked for by name.
# bsdarm64: the same for arm64 (bsdarm64/freebsd, ...), for an arm64
#          kernel (tests/run-qemu.sh with ARCH=arm64).  By name only.
# bsdarmv7: the same for 32-bit arm (bsdarmv7/freebsd, bsdarmv7/netbsd,
#          bsdarmv7/openbsd), whose programs run on an arm64 kernel as
#          AArch32 tasks; FreeBSD's from its pkgbase packages (it has
#          no armv7 base set).  By name only.
# bsdmips64el: little-endian 64-bit mips roots of NetBSD (evbmips) and
#          OpenBSD (loongson), for a mips64el kernel.  By name only.
# bsdmips64: the big-endian ones (NetBSD evbmips-mips64eb, OpenBSD
#          octeon), for a big-endian mips64 kernel.  By name only.
# bsdsparc64: NetBSD and OpenBSD sparc64, for a sparc64 kernel.  By
#          name only.
# bsdppc64: FreeBSD powerpc64 and OpenBSD powerpc64 (both big-endian,
#          ELFv2), for a big-endian ppc64 kernel (NetBSD has no 64-bit
#          powerpc release).  By name only.
# bsdppc64le: FreeBSD powerpc64le, for a little-endian ppc64 kernel.
#          By name only.
# bsdppc:  32-bit powerpc NetBSD (evbppc) and OpenBSD (macppc), for a
#          big-endian ppc64 kernel, as 32-bit tasks.  By name only.
# bsdriscv64: FreeBSD, NetBSD (11.1, its first riscv64 release) and
#          OpenBSD riscv64, for a riscv64 kernel.  By name only.
# illumossparc: an illumos SPARC root (core commands, mostly 32-bit,
#          some 64-bit; the core libraries; ksh93; ps, the p-tools,
#          truss and mdb) from Tribblix's package repositories
#          (pkgs.tribblix.org) with scripts/fetch-tribblix.py; about
#          110 MB.  By name only.
set -e
TOP=$(cd "$(dirname "$0")/.." && pwd)
DEST=${1:-$TOP/tests/roots}
FETCH=$TOP/scripts/fetch-oci-rootfs.py
mkdir -p "$DEST"
DEST=$(cd "$DEST" && pwd)

# without a list: fetch every system in its own process
if [ $# -le 1 ]; then
	failed=
	for os in freebsd netbsd 9front 9front386 illumos omnios; do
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
	python3 "$FETCH" --layer-min 50000000 --link-root bsd madworx/netbsd 10.1 amd64 "$TMP"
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
		# newns() (auth_chuid: tlssrv -a, rcpu's server) reads it
		cp -a $N/lib/namespace $T/lib/ 2>/dev/null || true
		cp -a $N/lib/font/bit/lucm $N/lib/font/bit/vga $T/lib/font/bit/
		for b in rc ls cat echo date mkdir rm mv cp wc sed awk grep sort \
			 test du bind mount unmount ramfs sleep seq xd cmp tail \
			 basename cleanname pwd touch chmod tr uniq mtime ns hoc dc \
			 read sum md5sum sha1sum tee xargs fmt strings file diff ed \
			 walk tar gzip gunzip mk split look factor primes cal dd \
			 clock colors acme stats ps rio plumber plumb wloc \
			 exportfs srvfs srv hjfs tlsclient tlssrv aan; do
			[ -e $N/amd64/bin/$b ] && cp $N/amd64/bin/$b $T/amd64/bin/
		done
		mkdir -p $T/amd64/bin/aux
		cp $N/amd64/bin/aux/listen1 $T/amd64/bin/aux/ 2>/dev/null || true
		mkdir -p $T/amd64/bin/ndb
		cp $N/amd64/bin/ndb/csquery $N/amd64/bin/ndb/query \
		   $T/amd64/bin/ndb/ 2>/dev/null || true
		# factotum and a few clients of it
		mkdir -p $T/amd64/bin/auth
		# and the auth server: keyfs, authsrv and their setup tools
		for b in factotum userpasswd debug none keyfs authsrv \
			 changeuser wrkey printnetkey status enable disable \
			 rsagen rsa2x509 pemencode; do
			[ -e $N/amd64/bin/auth/$b ] && cp $N/amd64/bin/auth/$b $T/amd64/bin/auth/
		done
		mkdir -p $T/sys/lib
		cp -a $N/sys/lib/plumb $T/sys/lib/
		# acid, the debugger, and its port and amd64 libraries
		cp $N/amd64/bin/acid $T/amd64/bin/ 2>/dev/null || true
		mkdir -p $T/sys/lib/acid
		cp $N/sys/lib/acid/port $N/sys/lib/acid/amd64 $T/sys/lib/acid/ \
		   2>/dev/null || true
	fi
	mkdir -p $T/bin $T/env $T/tmp $T/dev $T/net $T/mnt $T/srv $T/proc \
		 $T/fd $T/n $T/usr/glenda
	# the mount points the Plan 9 kernel's root device would provide
	for m in temp wsys term acme plumb exportfs keys factotum web cpunote aan; do
		mkdir -p $T/mnt/$m
	done
	# the plumber's rules: 9front's own, with acme as the editor
	if [ ! -e $T/usr/glenda/lib/plumbing ]; then
		mkdir -p $T/usr/glenda/lib
		printf 'editor = acme\nbrowser = mothra\n\ninclude basic\n' \
			> $T/usr/glenda/lib/plumbing
	fi
	chmod -R a+x $T/amd64/bin $T/rc/bin
	# /bin stays empty, as on Plan 9: abiemu-chroot starts sessions
	# with auth/newns, which binds /amd64/bin and /rc/bin there as
	# /lib/namespace says.  Without newns, links stand in for the binds.
	if [ ! -x $T/amd64/bin/auth/newns ] || [ ! -f $T/lib/namespace ]; then
		for f in $T/amd64/bin/* $T/rc/bin/*; do
			[ -f "$f" ] || continue
			n=$(basename $f)
			[ -e $T/bin/$n ] || ln -s ..${f#$T} $T/bin/$n
		done
		for d in auth aux ndb; do
			[ -d $T/amd64/bin/$d ] && { [ -e $T/bin/$d ] || ln -s ../amd64/bin/$d $T/bin/$d; }
		done
	fi
	rm -rf "$TMP"
fi
if want 9front386 && [ ! -e "$DEST/9front386/amd64/bin/2c" ]; then
	echo "== 9front386 (nativix root archive: compilers and sources)"
	TMP=$(mktemp -d)
	git clone -q --depth 1 https://github.com/staalmannen/nativix "$TMP/nativix"
	mkdir -p "$TMP/x"
	tar -xJf "$TMP"/nativix/root_archive/9front_root-amd64-*.tar.xz -C "$TMP/x"
	N=$TMP/x/9front_root
	T=$DEST/9front386
	mkdir -p $T/amd64/bin $T/sys/src/cmd $T/sys/lib $T/lib $T/adm \
		 $T/bin $T/env $T/tmp $T/dev $T/net $T/mnt $T/srv $T/proc \
		 $T/fd $T/n $T/usr/glenda
	cp -a $N/rc $N/386 $T/
	for a in arm64 arm spim mips power64 power 68020; do
		mkdir -p $T/$a/bin $T/$a/lib
		cp -a $N/$a/include $N/$a/mkfile $T/$a/
	done
	cp -a $N/adm/timezone $T/adm/ 2>/dev/null || true
	mkdir -p $T/386/lib $T/386/bin
	for b in rc ls cat echo date mkdir rm mv cp wc sed awk grep sort \
		 test tr uniq basename cmp touch tail xd mk ar yacc \
		 8c 8l 8a 7c 7l 7a 5c 5l 5a vc vl va 9c 9l 9a qc ql qa 2c 2l 2a; do
		cp $N/amd64/bin/$b $T/amd64/bin/
	done
	cp -a $N/sys/include $T/sys/
	cp -a $N/sys/lib/yaccpar $N/sys/lib/yaccpars $T/sys/lib/
	cp -a $N/lib/ucd $T/lib/
	cp -a $N/sys/src/mkfile.proto $N/sys/src/libc $N/sys/src/libbio \
	      $T/sys/src/
	for f in mksyslib mkone mkmany mklib rc cc 8c 8l 7c 7l 5c 5l vc vl 9c 9l qc ql 2c 2l \
		 cat.c echo.c ls.c wc.c; do
		cp -a $N/sys/src/cmd/$f $T/sys/src/cmd/
	done
	chmod -R a+x $T/amd64/bin $T/rc/bin
	for f in $T/amd64/bin/* $T/rc/bin/*; do
		[ -f "$f" ] || continue
		ln -sf ..${f#$T} $T/bin/$(basename $f)
	done
	chmod 1777 $T/tmp
	rm -rf "$TMP"
fi
if want illumos && [ ! -e "$DEST/illumos/lib/amd64/ld.so.1" ]; then
	echo "== illumos (sysroot libraries)"
	TMP=$(mktemp -d)
	V=20181213-de6af22ae73b-v1
	curl -sSfL -o "$TMP/s.tgz" \
	  "https://github.com/illumos/sysroot/releases/download/$V/illumos-sysroot-i386-$V.tar.gz"
	mkdir -p "$TMP/x"
	tar -xzf "$TMP/s.tgz" -C "$TMP/x"
	S=$(dirname "$(find "$TMP/x" -path '*/lib/amd64/ld.so.1' | head -1)")/../..
	T=$DEST/illumos
	mkdir -p $T/lib $T/usr/lib $T/tmp $T/dev $T/etc
	cp -a $S/lib/amd64 $T/lib/
	cp -a $S/usr/lib/amd64 $T/usr/lib/
	ln -sfn amd64 $T/lib/64
	ln -sfn amd64 $T/usr/lib/64
	ln -sfn ../../../lib/amd64/ld.so.1 $T/usr/lib/amd64/ld.so.1
	find $T -name '*.so*' -type f -exec chmod 755 {} +
	rm -rf "$TMP"
fi
# bsdset <set> <name> <url>: the parts of a base set that run its commands
# A FreeBSD pkgbase repository's packages as a base set, in $2:
# pkgbase REPO-URL FILE PACKAGE...
pkgbase() {
	repo=$1 out=$2
	shift 2
	PT=$(mktemp -d)
	curl -sSfL -o "$PT/site.pkg" "$repo/packagesite.pkg"
	mkdir "$PT/site" "$PT/root"
	tar -xf "$PT/site.pkg" -C "$PT/site"
	python3 -I -c '
import json, sys
want = set(sys.argv[2:])
for line in open(sys.argv[1]):
    d = json.loads(line)
    if d["name"] in want:
        print(d["repopath"])
' "$PT/site/packagesite.yaml" "$@" | while read -r p; do
		curl -sSfL -o "$PT/p.pkg" "$repo/$p"
		tar -xf "$PT/p.pkg" -C "$PT/root" --no-same-owner
	done
	rm -f "$PT"/root/+*
	tar -cf "$out" -C "$PT/root" .
	rm -rf "$PT"
}

bsdset() {
	T=$DEST/$1/$2
	[ -x "$T/bin/sh" ] && return 0
	shift
	echo "== $1 ($2)"
	TMP=$(mktemp -d)
	case $2 in
	*pkg.freebsd.org*)
		pkgbase "$2" "$TMP/base" FreeBSD-runtime FreeBSD-clibs \
		    FreeBSD-utilities FreeBSD-libcasper FreeBSD-libexecinfo \
		    FreeBSD-libbsm FreeBSD-zoneinfo ;;
	*)
		curl -sSfL -o "$TMP/base" "$2" ;;
	esac
	mkdir -p "$T"
	tar -xf "$TMP/base" -C "$T" --no-same-owner \
	    --wildcards './bin' './lib' './libexec' './etc' './usr/libexec' \
	    './usr/lib/*.so*' './usr/bin' 2>/dev/null || :
	rm -rf "$TMP"
	# a few commands, and none of the toolchain's big libraries
	mkdir -p "$TMP" && mv "$T/usr/bin" "$TMP/bin"
	mkdir -p "$T/usr/bin"
	for b in wc sort tr awk find yes head env uname id sed grep tail nproc uuidgen \
		 uniq xargs basename dirname touch true false; do
		[ -e "$TMP/bin/$b" ] && mv "$TMP/bin/$b" "$T/usr/bin/"
	done
	rm -rf "$TMP" "$T/usr/libexec/cc1"* "$T/usr/libexec/lto"*
	find "$T/usr/lib" "$T/usr/libexec" -type f -size +3M \
	    ! -name 'libc.so*' ! -name 'libcrypto.so*' ! -name 'ld.so' \
	    -exec rm -f {} +
	# NetBSD's programs name /usr/libexec/ld.elf_so, a link to
	# /libexec/ld.elf_so; made relative in case tar would not make
	# a link that leaves the tree
	if [ -f "$T/libexec/ld.elf_so" ]; then
		rm -f "$T/usr/libexec/ld.elf_so"
		ln -s ../../libexec/ld.elf_so "$T/usr/libexec/ld.elf_so"
	fi
	mkdir -p "$T/dev" "$T/tmp" "$T/root"
	chmod 1777 "$T/tmp"
	[ -f "$T/etc/group" ] || printf 'wheel:*:0:root\n' > "$T/etc/group"
	[ -f "$T/etc/passwd" ] || printf 'root:*:0:0::/root:/bin/sh\n' > "$T/etc/passwd"
}
if want bsd386; then
	bsdset bsd386 freebsd https://download.freebsd.org/releases/i386/14.5-RELEASE/base.txz
	bsdset bsd386 netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/i386/binary/sets/base.tgz
	bsdset bsd386 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/i386/base79.tgz
	# no exec bit in the set; abiemu-chroot also does this
	chmod a+x "$DEST/bsd386/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdarm64; then
	bsdset bsdarm64 freebsd https://download.freebsd.org/releases/arm64/aarch64/14.5-RELEASE/base.txz
	bsdset bsdarm64 netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/evbarm-aarch64/binary/sets/base.tar.xz
	bsdset bsdarm64 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/arm64/base79.tgz
	chmod a+x "$DEST/bsdarm64/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi

if want bsdarmv7; then
	bsdset bsdarmv7 freebsd https://pkg.freebsd.org/FreeBSD:14:armv7/base_release_5
	bsdset bsdarmv7 netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/evbarm-earmv7hf/binary/sets/base.tgz
	bsdset bsdarmv7 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/armv7/base79.tgz
	chmod a+x "$DEST/bsdarmv7/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdmips64el; then
	bsdset bsdmips64el netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/evbmips-mips64el/binary/sets/base.tgz
	bsdset bsdmips64el openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/loongson/base79.tgz
	chmod a+x "$DEST/bsdmips64el/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdmips64; then
	bsdset bsdmips64 netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/evbmips-mips64eb/binary/sets/base.tgz
	bsdset bsdmips64 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/octeon/base79.tgz
	chmod a+x "$DEST/bsdmips64/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdsparc64; then
	bsdset bsdsparc64 netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/sparc64/binary/sets/base.tar.xz
	bsdset bsdsparc64 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/sparc64/base79.tgz
	chmod a+x "$DEST/bsdsparc64/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdppc; then
	bsdset bsdppc netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/evbppc/binary/sets/base.tgz
	bsdset bsdppc openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/macppc/base79.tgz
	chmod a+x "$DEST/bsdppc/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdppc64; then
	bsdset bsdppc64 freebsd https://download.freebsd.org/releases/powerpc/powerpc64/14.5-RELEASE/base.txz
	bsdset bsdppc64 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/powerpc64/base79.tgz
	chmod a+x "$DEST/bsdppc64/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want bsdppc64le; then
	bsdset bsdppc64le freebsd https://download.freebsd.org/releases/powerpc/powerpc64le/14.5-RELEASE/base.txz
fi
if want bsdriscv64; then
	bsdset bsdriscv64 freebsd https://download.freebsd.org/releases/riscv/riscv64/14.5-RELEASE/base.txz
	bsdset bsdriscv64 netbsd https://cdn.netbsd.org/pub/NetBSD/NetBSD-11.1/riscv-riscv64/binary/sets/base.tgz
	bsdset bsdriscv64 openbsd https://cdn.openbsd.org/pub/OpenBSD/7.9/riscv64/base79.tgz
	chmod a+x "$DEST/bsdriscv64/openbsd/usr/libexec/ld.so" 2>/dev/null || true
fi
if want illumossparc && [ ! -e "$DEST/illumossparc/lib/sparcv9/libc.so.1" ]; then
	echo "== illumos SPARC (Tribblix packages)"
	python3 "$TOP/scripts/fetch-tribblix.py" "$DEST/illumossparc"
fi
if want omnios && [ ! -x "$DEST/omnios/usr/bin/ksh93" ]; then
	echo "== omnios (IPS packages)"
	python3 "$TOP/scripts/fetch-omnios.py" "$DEST/omnios"
	mkdir -p "$DEST/omnios/tmp" "$DEST/omnios/dev" "$DEST/omnios/root"
fi
