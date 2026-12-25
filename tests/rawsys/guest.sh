# Runs inside the QEMU guest: every rawsys-<os> binary under its personality
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up
cd /mod || exit 1
insmod abiemu.ko trace=1 && insmod abi_bsd.ko || exit 1
for m in abi_*.ko; do [ $m = abi_bsd.ko ] || insmod $m; done
# rawsys-<os> for x86-64, rawsys32-<os> for the BSDs' i386 ABI
for t in /t/rawsys-* /t/rawsys32-*; do
	[ -e $t ] || continue
	name=${t##*/}
	timeout 30 $t > /tmp/$name.out 2>&1
	rc=$?
	cat /tmp/$name.out
	if [ $rc = 0 ] && grep -q "# all passed" /tmp/$name.out; then
		echo "RESULT $name: PASS"
	else
		echo "RESULT $name: FAIL (exit $rc)"
	fi
done
dmesg | grep -E "abiemu: (freebsd|netbsd|openbsd|illumos|plan9)|BUG|Oops|WARNING"
