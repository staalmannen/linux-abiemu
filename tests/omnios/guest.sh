# Runs inside the QEMU guest: OmniOS's own tools in a chroot
R=/roots/omnios
cp /t/workload.ksh $R/root/workload.ksh
MODDIR=/mod timeout -s KILL 300 sh /t/abiemu-chroot illumos $R \
	/usr/bin/ksh93 /root/workload.ksh > /tmp/out.txt 2>&1
cat /tmp/out.txt
fail=0
grep -q "^omnios fails: 0$" /tmp/out.txt || fail=1
dmesg | grep -E "BUG|Oops|WARNING|bad signal frame|unimplemented"
[ $fail = 0 ] && echo "RESULT omnios: PASS" || echo "RESULT omnios: FAIL"
