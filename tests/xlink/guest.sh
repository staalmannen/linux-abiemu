# Runs inside the QEMU guest: the cross-linked programs in their roots
cd /mod; insmod abiemu.ko trace=1; insmod abi_bsd.ko
insmod abi_freebsd.ko 2>/dev/null	# (not on mips)
insmod abi_netbsd.ko; insmod abi_openbsd.ko
# (on sparc64 machine=sun4: libc's sun4u routines need a %gsr that
# QEMU loses, see the illumos module)
[ "$(uname -m)" = sparc64 ] && ilopt=machine=sun4
insmod abi_illumos.ko $ilopt 2>/dev/null	# (not on arm64, mips)
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null
for os in freebsd netbsd openbsd illumos omnios; do
	R=/roots/$os
	mounted=
	for prog in pthreads pthreads32 sockets sockets32 kqueue pshared pshared32 ports ports32 sigstop sigstop32 timers timers32 filelock filelock32 robust doors doors32 procfs procctl time sysvipc nosigpipe; do
		[ -e /t/$prog-$os ] || continue
		if [ -z "$mounted" ]; then
			mount -t devtmpfs dev $R/dev; mkdir -p $R/tmp; mounted=1
			if [ $os = illumos ] || [ $os = omnios ]; then
				mkdir -p $R/proc; mount -t ilproc none $R/proc
			fi
		fi
		cp /t/$prog-$os $R/tmp/$prog; chmod +x $R/tmp/$prog
		args=; [ $prog = procfs ] && args=arg1
		# (/bin/chroot: busybox's timeout fails to search PATH on sparc64)
		timeout 60 /bin/chroot $R /tmp/$prog $args > /tmp/out 2>&1
		cat /tmp/out
		grep -q "RESULT ${prog%32}: PASS" /tmp/out &&
			echo "RESULT $prog-$os: PASS" || echo "RESULT $prog-$os: FAIL"
	done
done
dmesg | grep -E "traps:|BUG|Oops|WARNING|segfault|unimplemented|bad signal|ignored" || true
