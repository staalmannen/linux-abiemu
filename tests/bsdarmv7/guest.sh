# Runs inside an arm64 QEMU guest (run-qemu.sh with ARCH=arm64): the
# shared BSD workload on the 32-bit arm roots of NetBSD and OpenBSD
# (fetch-roots.sh bsdarmv7), run as AArch32 tasks, started through
# abiemu-chroot.
export MODDIR=/mod
for os in freebsd netbsd openbsd; do
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-armv7: SKIP (no roots/bsdarmv7/$os)"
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
	[ "$m" = armv7 ] || [ "$m" = evbarm ] || [ "$m" = arm ] ||
		{ echo "MISSING: uname -m armv7 (got $m)"; fail=1; }
	[ $fail = 0 ] && echo "RESULT $os-armv7: PASS" || echo "RESULT $os-armv7: FAIL"
done
dmesg | grep -E "abiemu: (free|net|open)bsd|traps:|BUG|Oops|WARNING|bad signal frame|unhandled|pc :" | grep -v cap_enter
