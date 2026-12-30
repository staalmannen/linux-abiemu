# Runs inside a big-endian ppc64 QEMU guest (run-qemu.sh with ARCH=ppc64):
# the shared BSD workload on the 32-bit powerpc roots of NetBSD (evbppc)
# and OpenBSD (macppc), fetch-roots.sh bsdppc, run as 32-bit tasks,
# started through abiemu-chroot.
export MODDIR=/mod
for os in netbsd openbsd; do
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-ppc: SKIP (no roots/bsdppc/$os)"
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
	[ "$m" = evbppc ] || [ "$m" = macppc ] ||
		{ echo "MISSING: uname -m evbppc/macppc (got $m)"; fail=1; }
	[ $fail = 0 ] && echo "RESULT $os-ppc: PASS" || echo "RESULT $os-ppc: FAIL"
done
dmesg | grep -E "abiemu: (net|open)bsd|BUG|Oops|WARNING|bad signal frame|unhandled|Unhandled|segfault|fatal signal|uprobe" | grep -v cap_enter
