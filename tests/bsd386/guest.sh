# Runs inside the QEMU guest (see run-qemu.sh): the shared BSD workload
# on the i386 roots of FreeBSD, NetBSD and OpenBSD (fetch-roots.sh
# bsd386), started through abiemu-chroot as a user would.
export MODDIR=/mod
for os in freebsd netbsd openbsd; do
	R=/roots/$os
	if [ ! -x $R/bin/sh ]; then
		echo "RESULT $os-i386: SKIP (no roots/bsd386/$os)"
		continue
	fi
	cp /t/workload.sh $R/root/	# abiemu-chroot mounts a tmpfs on /tmp
	sh /t/abiemu-chroot $os $R /bin/sh /root/workload.sh > /tmp/out.txt 2>&1
	cat /tmp/out.txt
	fail=0
	while IFS= read -r line; do
		grep -qxF -- "$line" /tmp/out.txt || { echo "MISSING: $line"; fail=1; }
	done < /t/expected.txt
	# a 32-bit program, and a machine name to match
	m=$(chroot $R /usr/bin/uname -m)
	[ "$m" = i386 ] || { echo "MISSING: uname -m i386 (got $m)"; fail=1; }
	[ $fail = 0 ] && echo "RESULT $os-i386: PASS" || echo "RESULT $os-i386: FAIL"
	# the calls that carry times, through the system's own i386 libc
	# (xlink/time.c)
	# and System V IPC, whose structures hold them too (xlink/sysvipc.c)
	for t in time sysvipc nosigpipe; do
		[ -e /t/$t-$os ] || continue
		cp /t/$t-$os $R/root/$t; chmod +x $R/root/$t
		timeout 60 chroot $R /root/$t > /tmp/out 2>&1
		cat /tmp/out
		grep -q "RESULT $t: PASS" /tmp/out &&
			echo "RESULT $t-$os-i386: PASS" ||
			echo "RESULT $t-$os-i386: FAIL"
	done
done
dmesg | grep -E "abiemu: (free|net|open)bsd|traps:|BUG|Oops|WARNING|bad signal frame" | grep -v cap_enter
