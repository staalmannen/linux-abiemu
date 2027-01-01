# Runs in the OmniOS chroot under ksh93: the real illumos process tools
# (ptools, truss, mdb) against a live process.  Prints "ok"/"not ok".
fails=0
check() {	# check name output pattern
	if [[ $2 == $3 ]]; then
		print "ok $1"
	else
		print "not ok $1"
		# the output, kept by the suite's filter: "# " lines
		print -r -- "$2" | head -c 1500 | sed 's/^/# /'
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
# xmap: resident and anonymous pages per mapping; usage: CPU and real time
check "pmap -x" "$(/usr/bin/pmap -x $P 2>&1)" "*Address*Kbytes*RSS*Anon*libc.so.1*total Kb+([[:space:]])+([0-9])+([[:space:]])[1-9]+([0-9])+([[:space:]])[1-9]*"
check "ptime" "$(/usr/bin/ptime /usr/bin/ksh93 -c 'i=0; while ((i < 20000)); do ((i++)); done' 2>&1)" "*real+([[:space:]])+([0-9]).+([0-9])*user+([[:space:]])+([0-9]).*sys*"
check "ptime -p" "$(/usr/bin/ptime -p $P 2>&1)" "*$P:*real+([[:space:]])+([0-9]).+([0-9])*user*sys*"
check "prstat -mL" "$(/usr/bin/prstat -mL -c -p $P 1 1 2>&1)" "*USR*SYS*VCX*ICX*$P root*ksh93/1*"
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
# the backslash as [\\], not \\\\: ksh93 (93u+m on Linux too) can miss
# a match of a pattern with an escaped backslash after another *
check "truss" "$out" "*execvex(\"/usr/bin/ksh93\"*write(1, \" t r a c e d[\\\\]n\", 7)*= 7*_exit(0)*"
# the arguments at the exec's exit stop are the ones it was called with
check "truss: execvex arguments" "$out" "execvex(\"/usr/bin/ksh93\", 0x[1-9A-F]*, 0x[1-9A-F]*"
check "truss -c" "$(/usr/bin/truss -c /usr/bin/ksh93 -c 'print x' 2>&1)" "*sys totals:*"
check "truss -f" "$(/usr/bin/truss -f /usr/bin/ksh93 -c 'print x' 2>&1)" "+([0-9]):*_exit(0)*"
# PR_FORK: the children are followed, through fork and (traced) vfork
out=$(/usr/bin/truss -f -t execve,forksys,exit /usr/bin/ksh93 -c '/usr/bin/echo f1; /usr/bin/true' 2>&1)
check "truss -f follows a vfork child" "$out" "*vforkx(0)*= +([0-9])*returning as child*execvex(\"/usr/bin/true\"*"
out=$(print a | /usr/bin/truss -f -t execve,forksys,exit /usr/bin/xargs /usr/bin/echo 2>&1)
check "32-bit truss -f follows a fork child" "$out" "*forkx(FORK_NOSIGCHLD)*returning as child*execvex(\"/usr/bin/echo\"*"
out=$(/usr/bin/truss -f -t execve,forksys,exit /usr/bin/sh -c '/usr/bin/echo f2; /usr/bin/true' 2>&1)
check "32-bit truss -f: vforkx decoded" "$out" "*vforkx(0)*returning as child*"
# attach and detach: the target must be left running, not stopped
# an ignored signal is reported too, as on illumos
check "truss: an ignored SIGCLD" "$(/usr/bin/truss -t!all /usr/bin/sh -c '/usr/bin/true; /usr/bin/true; :' 2>&1)" "*Received signal #18, SIGCLD*\[default\]*"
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
# (it is sleeping most of the time; a stopped one would stay T)
for i in 1 2 3 4 5; do
	st=$(/usr/bin/ps -o s= -p $L 2>&1)
	[ "$st" != "${st#*S}" ] && break
	sleep 0.2
done
check "mdb -p breakpoint removed" "$st" "*S*"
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

# 32-bit (i386) programs: libc's int $0x91 stubs rewritten, %gs TLS,
# the 32-bit structures (compat32.c, sys.c, the 32-bit /proc layouts)
cd /tmp
check "32-bit echo" "$(/usr/bin/echo hello 32 2>&1)" "hello 32"
check "32-bit uname -p" "$(/usr/bin/uname -p 2>&1)" "i386"
check "32-bit file" "$(/usr/bin/file /usr/bin/cat 2>&1)" "*ELF 32-bit LSB executable 80386*"
check "32-bit date" "$(/usr/bin/date +%Y 2>&1)" "+([0-9])"
check "32-bit expr" "$(/usr/bin/expr 6 + 7 2>&1)" "13"
/usr/bin/mkdir /tmp/d32
check "32-bit cp, ls -l" "$(/usr/bin/cp /etc/passwd /tmp/d32/p && /usr/bin/ls -l /tmp/d32 2>&1)" "total *-rw-r--r--*1 root*root*p"
check "32-bit getfacl (trivial ACL)" "$(/usr/bin/getfacl /tmp/d32/p 2>&1)" "*user::rw-*mask:r--*other:r--*"
/usr/bin/chmod 640 /tmp/d32/p
check "32-bit chmod, ls -lV" "$(/usr/bin/ls -lV /tmp/d32/p 2>&1)" "-rw-r-----*user::rw-*other:---*"
/usr/bin/touch -t 202001020304 /tmp/d32/p
check "32-bit touch -t" "$(/usr/bin/ls -l /tmp/d32/p 2>&1)" "*Jan  2  2020*"
check "32-bit wc" "$(/usr/bin/wc -l < /tmp/d32/p 2>&1)" "*([[:space:]])+([0-9])"
check "32-bit sort, diff" "$(print 'b\na' | /usr/bin/sort > /tmp/d32/s; print 'a\nc' | /usr/bin/diff /tmp/d32/s - 2>&1)" "*< b*> c*"
check "32-bit tar" "$(cd /tmp/d32 && /usr/bin/tar cf t.tar p && /usr/bin/tar tf t.tar 2>&1)" "p"
check "32-bit xargs (fork, exec, wait)" "$(print a b | /usr/bin/xargs /usr/bin/echo X 2>&1)" "X a b"
/usr/bin/rm -r /tmp/d32
check "32-bit mdb on a 32-bit file" "$(/usr/bin/mdb -e 'main::dis -n 1' /usr/bin/cat < /dev/null 2>&1)" "main:*%esp*"
# signal handlers: the 32-bit frame, libc's sigacthandler, setcontext()
print 'echo csh ok\nonintr caught\nkill -INT $$\necho notreached\ncaught:\necho caught SIGINT' > /tmp/t.csh
check "32-bit csh: handler, setcontext" "$(/usr/bin/csh -f /tmp/t.csh 2>&1)" "csh ok*caught SIGINT"
check "32-bit csh pipe" "$(/usr/bin/csh -fc 'echo hello | /usr/bin/tr a-z A-Z' 2>&1)" "HELLO"
/usr/bin/rm /tmp/t.csh
/usr/bin/dd if=/dev/zero of=/dev/null bs=1 count=50000000 2> /tmp/dd.err &
D=$!
sleep 0.5
kill -INFO $D
sleep 0.3
kill -USR1 $D
sleep 0.3
check "32-bit dd: SIGINFO, SIGUSR1 handlers return" "$(/usr/bin/ps -o s= -p $D 2>&1)" "*[RSO]*"
kill $D
wait $D
check "32-bit dd: both reports" "$(cat /tmp/dd.err)" "*records in*records out*records in*records out*"
/usr/bin/rm /tmp/dd.err
/usr/bin/sleep 60 &
P=$!
sleep 0.5
check "32-bit pgrep (psinfo32)" "$(/usr/bin/pgrep -l -x sleep 2>&1)" "*$P sleep*"
check "ps of a 32-bit process" "$(/usr/bin/ps -o pid,args -p $P 2>&1)" "*$P /usr/bin/sleep 60*"
check "pflags: _ILP32" "$(/usr/bin/pflags $P 2>&1)" "*data model = _ILP32*"
check "pargs of a 32-bit process" "$(/usr/bin/pargs $P 2>&1)" "*argv\[0\]: /usr/bin/sleep*argv\[1\]: 60*"
# the 32-bit /proc files (pstatus32_t, ...) and 32-bit ctl messages
out=$(print '$c\n::status\n::quit' | /usr/bin/mdb -p $P 2>&1)
check "32-bit mdb -p: stack" "$out" "*libc.so.1\`__nanosleep*main+*"
check "32-bit mdb -p: status" "$out" "*debugging PID $P (32-bit)*"
# the agent LWP in a 32-bit process (libproc's Psyscall finds int $0x91)
check "pfiles of a 32-bit process" "$(/usr/bin/pfiles $P 2>&1)" "*0: S_IFCHR*/dev/null*"
out=$(print '$x\n__nanosleep::dis\n::quit' | /usr/bin/mdb -p $P 2>&1)
check "32-bit mdb \$x (fpregset32_t)" "$out" "*%xmm7*cw     0x037f*"
check "32-bit text shows int \$0x91" "$out" "*__nanosleep+5:*int    \$0x91*"
kill $P
out=$(print 'main::bp\n::run /etc/passwd\n::regs\n::step\n:c\n::quit' | /usr/bin/mdb /usr/bin/cat 2>&1)
check "32-bit mdb ::bp, ::run" "$out" "*stop at main*main:*"
check "32-bit mdb ::regs" "$out" "*%gs = 0x0063*%eip = 0x*main*"
check "32-bit mdb ::step, :c" "$out" "*main+4:*root:*"
out=$(print 'main::bp\n::run /etc/passwd\nenviron::wp -r\n:c\n::status\n::delete all\n:c\n::quit' | /usr/bin/mdb /usr/bin/cat 2>&1)
check "32-bit mdb ::wp -r" "$out" "*stop on read of \[cat\`environ*read access to*"
check "truss of a 32-bit program" "$(/usr/bin/truss /usr/bin/cat /etc/passwd 2>&1)" "*llseek(3, 0, SEEK_CUR)*_exit(0)*"
check "64-bit mdb \$x (fpregset_t)" "$(print '$x\n::quit' | /usr/bin/amd64/mdb -p $$ 2>&1)" "*%xmm15*cw     0x*"
# xregs (prxregset_t): mdb shows XCR0 and the XSAVE header, no warning
out=$(print '$y\n::quit' | /usr/bin/amd64/mdb -p $$ 2>&1)
check "64-bit mdb \$y (xregs)" "$out" "*xcr0*xstate_bv*%xmm15*"
case $out in *"failed to get xregs"*) w=warned ;; *) w=none ;; esac
check "no xregs warning" "$w" "none"
# df is 32-bit only: statvfs64 and the mnttab ioctls (getextmntent)
out=$(/usr/bin/df -k / /tmp 2>&1)
check "32-bit df" "$out" "*Filesystem*1024-blocks*/*tmpfs*/tmp*"
check "32-bit df -n" "$(/usr/bin/df -n /proc 2>&1)" "/proc*: proc*"
check "df with no arguments (zone_list)" "$(/usr/bin/df -k 2>&1)" "*Mounted on*/proc*"
check "mount -p" "$(/usr/sbin/mount -p 2>&1)" "* - / zfs - no rw*none - /proc proc - no rw*"
print "omnios fails: $fails"
