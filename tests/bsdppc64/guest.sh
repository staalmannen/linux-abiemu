# Runs inside a ppc64 QEMU guest (run-qemu.sh with ARCH=ppc64 or ppc64le):
# the shared BSD workload on the FreeBSD and OpenBSD powerpc64 roots
# (fetch-roots.sh bsdppc64; on a little-endian kernel FreeBSD's
# powerpc64le root, bsdppc64le), started through abiemu-chroot.
export MODDIR=/mod
A=$(uname -m)		# ppc64 or ppc64le
for os in freebsd openbsd; do
	[ $A = ppc64le ] && [ $os = openbsd ] && continue	# (no such port)
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-$A: SKIP (no root for $os)"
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
	case $os in openbsd) want=powerpc64 ;; *) want=powerpc ;; esac
	[ "$m" = $want ] || { echo "MISSING: uname -m (got $m)"; fail=1; }
	[ $fail = 0 ] && echo "RESULT $os-$A: PASS" || echo "RESULT $os-$A: FAIL"
done
dmesg | grep -E "abiemu: (freebsd|openbsd)|BUG|Oops|WARNING|bad signal frame|unhandled|Unhandled|segfault|fatal signal" | grep -v cap_enter
