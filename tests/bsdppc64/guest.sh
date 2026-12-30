# Runs inside a big-endian ppc64 QEMU guest (run-qemu.sh with ARCH=ppc64):
# the shared BSD workload on the FreeBSD powerpc64 root (fetch-roots.sh
# bsdppc64), started through abiemu-chroot.
export MODDIR=/mod
for os in freebsd; do
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-ppc64: SKIP (no roots/bsdppc64/$os)"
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
	[ "$m" = powerpc ] || { echo "MISSING: uname -m (got $m)"; fail=1; }
	[ $fail = 0 ] && echo "RESULT $os-ppc64: PASS" || echo "RESULT $os-ppc64: FAIL"
done
dmesg | grep -E "abiemu: freebsd|BUG|Oops|WARNING|bad signal frame|unhandled|Unhandled|segfault|fatal signal" | grep -v cap_enter
