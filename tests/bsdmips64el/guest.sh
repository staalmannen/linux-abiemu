# Runs inside a mips64el QEMU guest (run-qemu.sh with ARCH=mips64el): the
# shared BSD workload on the little-endian 64-bit mips roots of NetBSD
# and OpenBSD (fetch-roots.sh bsdmips64el), started through abiemu-chroot.
# NetBSD's userland there is N32, which needs 32-bit tasks: skipped.
export MODDIR=/mod
for os in netbsd openbsd; do
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-mips64el: SKIP (no roots/bsdmips64el/$os)"
		continue
	fi
	if [ $os = netbsd ]; then
		echo "RESULT $os-mips64el: SKIP (N32 programs: no 32-bit tasks on mips yet)"
		continue
	fi
	cp /t/workload.sh $R/root/	# abiemu-chroot mounts a tmpfs on /tmp
	sh /t/abiemu-chroot $os $R /bin/sh /root/workload.sh > /tmp/out.txt 2>&1
	cat /tmp/out.txt
	fail=0
	while IFS= read -r line; do
		grep -qxF -- "$line" /tmp/out.txt || { echo "MISSING: $line"; fail=1; }
	done < /t/expected.txt
	m=$(chroot $R /usr/bin/uname -m)
	[ "$m" = loongson ] || [ "$m" = evbmips ] || { echo "MISSING: uname -m loongson (got $m)"; fail=1; }
	[ $fail = 0 ] && echo "RESULT $os-mips64el: PASS" || echo "RESULT $os-mips64el: FAIL"
done
dmesg | grep -E "abiemu: (net|open)bsd|traps:|BUG|Oops|WARNING|bad signal frame|unhandled|Unhandled" | grep -v cap_enter
