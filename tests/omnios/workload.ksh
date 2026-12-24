# Runs in the OmniOS chroot under ksh93: the real illumos process tools
# (ptools, truss, mdb) against a live process.  Prints "ok"/"not ok".
fails=0
check() {	# check name output pattern
	if [[ $2 == $3 ]]; then
		print "ok $1"
	else
		print "not ok $1"
		print -r -- "$2" | head -c 600
		print
		fails=$((fails + 1))
	fi
}

/usr/bin/ksh93 -c 'sleep 60' &
P=$!
sleep 0.5

check "ps -ef" "$(/usr/bin/ps -ef 2>&1)" "*UID*PID*PPID*sleep 60*"
check "ps -o" "$(/usr/bin/ps -o pid,comm -p $P 2>&1)" "*$P*ksh93*"
check "ptree" "$(/usr/bin/ptree $P 2>&1)" "*$P*sleep 60*"
# this shell: ksh93 -c rewrites its own argv[2], which pargs reads live
check "pargs" "$(/usr/bin/pargs $$ 2>&1)" "*argv\[0\]: /usr/bin/ksh93*argv\[1\]: /root/workload.ksh*"
check "pargs -e" "$(/usr/bin/pargs -e $$ 2>&1)" "*envp\[*\]: *=*"
check "pcred" "$(/usr/bin/pcred $P 2>&1)" "*$P:*e/r/suid=0*"
check "pflags" "$(/usr/bin/pflags $P 2>&1)" "*data model = _LP64*"
check "pwdx" "$(/usr/bin/pwdx $P 2>&1)" "$P:+([[:space:]])/"
check "psig" "$(/usr/bin/psig $P 2>&1)" "*HUP*default*"
check "pmap" "$(/usr/bin/pmap $P 2>&1)" "*libc.so.1*total*K*"
check "pstack" "$(/usr/bin/pstack $P 2>&1)" "*__nanosleep*main*"

# pfiles: works through the agent LWP and /proc/N/fdinfo
/usr/bin/ksh93 -c 'exec 3</etc/passwd; sleep 60' &
Q=$!
sleep 0.5
check "pfiles" "$(/usr/bin/pfiles $Q 2>&1)" "$Q:*Current rlimit: +([0-9]) file descriptors*3: S_IFREG*O_RDONLY*/etc/passwd*offset:0*"
check "pfiles two pids" "$(/usr/bin/pfiles $P $Q 2>&1)" "$P:*$Q:*/etc/passwd*"
check "pfiles bad pid" "$(/usr/bin/pfiles 99999 2>&1; print "exit $?")" "*cannot examine 99999*exit 1"
check "pfiles target runs on" "$(/usr/bin/ps -o s= -p $Q 2>&1)" "*S*"
check "pfiles no agent left" "$(/usr/bin/pflags $Q 2>&1)" "!(*AGENT*)"
kill $Q

out=$(/usr/bin/truss /usr/bin/ksh93 -c 'print traced' 2>&1)
check "truss" "$out" "*execvex(\"/usr/bin/ksh93\"*write(1, \" t r a c e d\\\\n\", 7)*= 7*_exit(0)*"
check "truss -c" "$(/usr/bin/truss -c /usr/bin/ksh93 -c 'print x' 2>&1)" "*sys totals:*"
check "truss -f" "$(/usr/bin/truss -f /usr/bin/ksh93 -c 'print x' 2>&1)" "+([0-9]):*_exit(0)*"
# attach and detach: the target must be left running, not stopped
/usr/bin/truss -p $P > /dev/null 2>&1 &
T=$!
sleep 1
kill $T
wait $T
check "truss -p detach" "$(/usr/bin/ps -o s= -p $P 2>&1)" "*S*"

out=$(print '$c\n::status\n$r\n::quit' | /usr/bin/amd64/mdb -p $P 2>&1)
check "mdb stack" "$out" "*libc.so.1\`__nanosleep*main+*"
check "mdb status" "$out" "*debugging PID $P (64-bit)*"
check "mdb regs" "$out" "*%rip = 0x*libc.so.1\`__nanosleep*"

# breakpoints: PCREAD/PCWRITE set them, PR_BPTADJ, PRSTEP steps over
out=$(print 'main::bp\n::run -c "print hello from target"\n::step\n::step\n$c\n:c\n::quit' |
    /usr/bin/amd64/mdb /usr/bin/ksh93 2>&1)
check "mdb ::bp main, ::run" "$out" "*stop at main*main:*pushq*"
check "mdb ::step" "$out" "*main+1:*main+4:*"
check "mdb :c to the end" "$out" "*hello from target*"
/usr/bin/ksh93 -c 'while true; do sleep 0.1; done' &
L=$!
sleep 0.5
out=$(print 'libc.so.1`nanosleep::bp\n:c\n$c\n:c\n::delete all\n::quit' |
    /usr/bin/amd64/mdb -p $L 2>&1)
check "mdb -p breakpoint" "$out" "*stop at libc.so.1\`nanosleep*b_sleep*stop at libc.so.1\`nanosleep*"
sleep 0.5
check "mdb -p breakpoint removed" "$(/usr/bin/ps -o s= -p $L 2>&1)" "*S*"
# watchpoints (debug registers): execute here, data ones in xlink/procctl
out=$(print 'libc.so.1`nanosleep::wp -x\n:c\n::status\n:c\n::status\n::delete all\n::quit' |
    /usr/bin/amd64/mdb -p $L 2>&1)
check "mdb ::wp -x" "$out" "*on a watchpoint (execute access to*on a watchpoint (execute access to*"
sleep 0.5
check "mdb ::wp removed, runs on" "$(/usr/bin/ps -o s= -p $L 2>&1)" "*S*"
kill $L
check "truss -u" "$(/usr/bin/truss -t!all -u a.out /usr/bin/ksh93 -c 'print traced' 2>&1)" "*-> main(*traced*<- *"

kill $P
check "target still killable" "$(wait $P; print $?)" "+([0-9])"
print "omnios fails: $fails"
