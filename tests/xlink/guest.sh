# Runs inside the QEMU guest: the cross-linked programs in their roots
cd /mod; insmod abiemu.ko trace=1; insmod abi_bsd.ko
insmod abi_freebsd.ko; insmod abi_netbsd.ko; insmod abi_illumos.ko
for os in freebsd netbsd illumos; do
	R=/roots/$os
	[ -e /t/pthreads-$os ] || continue
	mount -t devtmpfs dev $R/dev; mkdir -p $R/tmp
	cp /t/pthreads-$os $R/tmp/pthreads; chmod +x $R/tmp/pthreads
	timeout 60 chroot $R /tmp/pthreads > /tmp/out 2>&1
	cat /tmp/out
	grep -q "RESULT pthreads: PASS" /tmp/out &&
		echo "RESULT pthreads-$os: PASS" || echo "RESULT pthreads-$os: FAIL"
done
dmesg | grep -E "traps:|BUG|Oops|WARNING|segfault|unimplemented|bad signal"
