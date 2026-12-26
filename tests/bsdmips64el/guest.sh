# Runs inside a mips64el or mips64 QEMU guest (run-qemu.sh with
# ARCH=mips64el or mips64): the shared BSD workload on the 64-bit mips
# roots of NetBSD and OpenBSD (fetch-roots.sh bsdmips64el or bsdmips64),
# started through abiemu-chroot.  NetBSD's userland there is N32:
# 32-bit tasks.
export MODDIR=/mod
# (the results are named after the guest's byte order)
A=mips64el
[ "$(printf '\001\000' | od -An -tx2 | tr -d ' ')" = 0100 ] && A=mips64
for os in netbsd openbsd; do
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-$A: SKIP (no roots/bsd$A/$os)"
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
	case $m in loongson|octeon|evbmips) ;; *) echo "MISSING: uname -m (got $m)"; fail=1 ;; esac
	[ $fail = 0 ] && echo "RESULT $os-$A: PASS" || echo "RESULT $os-$A: FAIL"
done
dmesg | grep -E "abiemu: (net|open)bsd|traps:|BUG|Oops|WARNING|bad signal frame|unhandled|Unhandled" | grep -v cap_enter
