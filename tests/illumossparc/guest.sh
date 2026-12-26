# Runs inside the sparc64 QEMU guest: Tribblix's 64-bit (sparcv9)
# commands in a chroot.  The shell and most commands are 32-bit (V8+),
# which the module does not run yet, so busybox drives them.
cd /mod; insmod abiemu.ko; insmod abi_bsd.ko; insmod abi_illumos.ko
R=/roots/illumossparc
mount -t devtmpfs dev $R/dev; mkdir -p $R/tmp
printf 'b\na\na\n' > $R/tmp/u
fails=0
check() {	# check name pattern command...
	name=$1 pat=$2; shift 2
	out=$(timeout 60 /bin/chroot $R "$@" 2>&1)
	case "$out" in
	$pat) echo "ok $name" ;;
	*) echo "not ok $name"; echo "$out" | head -5 | sed 's/^/# /'
	   fails=$((fails + 1)) ;;
	esac
}
check "ls -l" "*root*/etc/passwd*" /usr/bin/ls -l /etc/passwd
check "ls -la /" "*etc*usr*" /usr/bin/ls -la /
check "cut" "root*daemon*" /usr/bin/cut -d: -f1 /etc/passwd
check "uniq -c" "*1 b*2 a*" /usr/bin/uniq -c /tmp/u
check "wc" "*3*3*6*" /usr/bin/wc /tmp/u
check "cksum" "[0-9]* [0-9]* /etc/passwd" /usr/bin/cksum /etc/passwd
check "cmp" "*differ: char*" /usr/bin/cmp /etc/passwd /etc/group
check "paste" "b	b*a	a*" /usr/bin/paste /tmp/u /tmp/u
check "rev" "b*a*a" /usr/bin/rev /tmp/u
check "uptime" "*load average*" /usr/bin/uptime
check "kill -l" "HUP*INT*" /usr/bin/kill -l
check "test" "" /usr/bin/test -f /etc/passwd
dmesg | grep -E "BUG|Oops|WARNING|bad signal frame|unimplemented"
echo "illumossparc fails: $fails"
[ $fails = 0 ] && echo "RESULT illumossparc: PASS" || echo "RESULT illumossparc: FAIL"
