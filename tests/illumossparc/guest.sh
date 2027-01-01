# Runs inside the sparc64 QEMU guest: Tribblix's commands in a chroot,
# the 64-bit (sparcv9) ones and the 32-bit (V8+) ones, the shell
# (ksh93) among them.
# (machine=sun4: libc's sun4u routines need a %gsr that QEMU loses)
# A fixed mid-year clock: QEMU 8.2's sparc64 sdiv (32-bit code's signed
# division) is wrong for every negative dividend (an unsigned division in
# its helper; fixed in later QEMU), and libc's gmtime() then never ends on
# 31 December.  Real hardware is not affected.
date -u -s 2026.06.15-12:00 >/dev/null
cd /mod; insmod abiemu.ko; insmod abi_bsd.ko; insmod abi_illumos.ko machine=sun4
R=/roots/illumossparc
mount -t devtmpfs dev $R/dev; mkdir -p $R/tmp $R/proc
mount -t ilproc none $R/proc
printf 'b\na\na\n' > $R/tmp/u
printf '::bp main\n::run 1\n$c\n::step\n::delete all\n:c\n::quit\n' > $R/tmp/mdb.in
# watchpoint targets (xlink/watch.c), and mdb scripts for them
for p in watch-illumos watch32-illumos; do
	[ -e /t/$p ] && cp /t/$p $R/tmp/$p && chmod +x $R/tmp/$p
done
wpin() {	# wpin file 'addr::wp -flag'
	printf 'main::bp\n::run\n%s\n:c\n::status\n::delete all\n:c\n::quit\n' "$2" > $R/tmp/$1
}
wpin wpw.in 'counter::wp -w'
wpin wpr.in 'table+0x10::wp -r'
wpin wpr32.in 'table+8::wp -r'
wpin wpx.in 'tick::wp -x'
wpin wpk.in 'buf::wp -w'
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
# 32-bit
check "uname" "SunOS*5.11*sun4*sparc*" /usr/bin/uname -a
check "isainfo" "sparcv9 sparc" /usr/bin/isainfo
check "sleep" "" /usr/bin/sleep 1
check "expr" "42" /usr/bin/expr 6 \* 7
check "grep -c" "1" /usr/bin/grep -c '^root:' /etc/passwd
check "sed" "root:*" /usr/bin/sed -n 1p /etc/passwd
check "find" "*/etc/passwd*" /usr/bin/find /etc -name passwd
check "dd" "*records out*" /usr/bin/dd if=/etc/passwd of=/dev/null
check "date" "20[0-9][0-9]" /usr/bin/date -u +%Y
check "sh: loop" "sum=6" /usr/bin/sh -c 'x=0; for i in 1 2 3; do x=$((x+i)); done; echo sum=$x'
check "sh: pipeline" "a" /usr/bin/sh -c '/usr/bin/echo b a | /usr/bin/tr " " "\n" | /usr/bin/grep a'
check "sh: files" "data*f2" /usr/bin/sh -c 'cd /tmp && /usr/bin/echo data > f1 && /usr/bin/cp f1 f2 && /usr/bin/cat f2 && /usr/bin/ls f2 && /usr/bin/rm f1 f2'
check "sh: trap" "trapped*after" /usr/bin/sh -c 'trap "echo trapped" USR1; kill -USR1 $$; echo after'
check "sh: wait" "waited 0" /usr/bin/sh -c '/usr/bin/sleep 1 & wait; echo waited $?'
check "sh: status" "3" /usr/bin/sh -c '/usr/bin/sh -c "exit 3"; echo $?'
# /proc: the p-tools, truss and mdb, on 32- and 64-bit targets
check "ps -ef" "*PID*sh*ps*" /usr/bin/sh -c "/usr/bin/ps -ef"
check "pfiles" "*rlimit*S_IFCHR*" /usr/bin/sh -c '/usr/bin/pfiles $$'
check "pstack" "*nanosleep*" /usr/bin/sh -c '/usr/bin/sleep 3 & /usr/bin/sleep 1; /usr/bin/pstack $!'
check "pmap 64" "*libc.so.1*total*" /usr/bin/sh -c '/usr/bin/sparcv9/ksh93 -c "/usr/bin/sparcv9/pmap \$\$"'
check "pmap -x 64" "*RSS*Anon*libc.so.1*total Kb*" /usr/bin/sh -c '/usr/bin/sparcv9/ksh93 -c "/usr/bin/sparcv9/pmap -x \$\$"'
check "pmap -x 32" "*RSS*Anon*libc.so.1*total Kb*" /usr/bin/sh -c '/usr/bin/sleep 3 & /usr/bin/sleep 1; /usr/bin/pmap -x $!'
check "ptime" "*real*[0-9].[0-9]*user*sys*" /usr/bin/ptime /usr/bin/sleep 1
check "ptime 32" "*real*[0-9].[0-9]*user*sys*" /usr/bin/sh -c '/usr/bin/ptime -p $$'
check "pldd 64" "*libc.so.1*" /usr/bin/sh -c '/usr/bin/sparcv9/ksh93 -c "/usr/bin/pldd \$\$"'
check "truss" "*execve*nanosleep*_exit*" /usr/bin/truss /usr/bin/sleep 1
check "truss -f" "*vfork*execve*_exit*" /usr/bin/truss -f /usr/bin/sh -c '/usr/bin/true; /usr/bin/true'
check "truss: an ignored SIGCLD" "*Received signal #18, SIGCLD*default*" /usr/bin/truss -t!all /usr/bin/sh -c '/usr/bin/true; /usr/bin/true; :'
check "truss -p" "*nanosleep*_exit*" /usr/bin/sh -c '/usr/bin/sleep 3 & /usr/bin/sleep 1; /usr/bin/truss -p $!'
check "mdb 32" "*stop at main*main+4*" /usr/bin/sh -c '/usr/bin/mdb /usr/bin/sleep < /tmp/mdb.in'
check "mdb 64" "*stop at main*main+4*" /usr/bin/sh -c '/usr/bin/sparcv9/mdb /usr/bin/sparcv9/ksh93 < /tmp/mdb.in'
check "mdb -p" "*stop at exit*libc.so.1\`exit*" /usr/bin/sh -c '/usr/bin/sleep 4 & /usr/bin/sleep 1; printf "::bp exit\n:c\n::quit\n" | /usr/bin/sparcv9/mdb -p $!'
# watchpoints (by page protection): written, read, executed, and the
# kernel writing (a read() into the area), 64- and 32-bit
if [ -e $R/tmp/watch-illumos ]; then
	for b in "64:/usr/bin/sparcv9/mdb /tmp/watch-illumos:" "32:/usr/bin/mdb /tmp/watch32-illumos:32"; do
		w=${b%%:*}; r=${b#*:}; m=${r%:*}; s=${r##*:}
		check "mdb $w ::wp -w" "*stop on write of*counter*write access to*" /usr/bin/sh -c "$m < /tmp/wpw.in"
		check "mdb $w ::wp -r" "*stop on read of*table+*read access to*counter 3 sum 6 buf abcdefgh*" /usr/bin/sh -c "$m < /tmp/wpr$s.in"
		check "mdb $w ::wp -x" "*stop on exec of*tick*execute access to*" /usr/bin/sh -c "$m < /tmp/wpx.in"
		check "mdb $w ::wp -w, kernel" "*stopped after a watchpoint (write access to*counter 3 sum 6 buf abcdefgh*" /usr/bin/sh -c "$m < /tmp/wpk.in"
	done
fi
dmesg | grep -E "BUG|Oops|WARNING|bad signal frame|unimplemented"
echo "illumossparc fails: $fails"
[ $fails = 0 ] && echo "RESULT illumossparc: PASS" || echo "RESULT illumossparc: FAIL"
