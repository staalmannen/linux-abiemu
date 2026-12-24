# Runs inside the QEMU guest: 9front's rc and tools in a chroot
R=/roots/9front
G=$R/usr/glenda
cp /t/workload.rc $R/usr/glenda/workload.rc
MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/workload.rc > /tmp/out.txt 2>&1
cat /tmp/out.txt
fail=0
while IFS= read -r line; do
	grep -qxF -- "$line" /tmp/out.txt || { echo "MISSING: $line"; fail=1; }
done < /t/expected.txt
# a session binds $home/tmp on /tmp if there is one
T=$R/tmp; [ -d $G/tmp ] && T=$G/tmp
# a graphical program: clock must change the screen
(MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/clock &) ; sleep 5
px=$(dd if=/dev/fb0 bs=1 skip=$((5 * $(cat /sys/class/graphics/fb0/stride) + 300)) count=3 2>/dev/null | od -An -tx1 | tr -d ' ')
echo "# clock background pixel: $px"
[ "$px" = ffffea ] || [ "$px" = eaffff ] || { echo "MISSING: clock on /dev/draw"; fail=1; }
killall clock 2>/dev/null
# acme with keyboard and mouse: typed text must appear on the screen
if [ -e /t/uiput ]; then
	cp /t/uiput /bin/uiput; chmod +x /bin/uiput
	(MODDIR=/mod sh /t/abiemu-chroot -g plan9 $R /bin/acme &) ; sleep 6
	band() {	# rows 100..500
		s=$(cat /sys/class/graphics/fb0/stride)
		dd if=/dev/fb0 bs=$s skip=100 count=400 2>/dev/null | md5sum
	}
	before=$(band)
	echo "m 800 300" > /dev/p9mouse; sleep 0.3
	uiput click 1 sleep 300 type 'typed into acme'
	sleep 2
	if [ "$(band)" != "$before" ]; then
		echo "# acme shows the typed text"
	else
		echo "MISSING: typing into acme"; fail=1
	fi
fi
# rio: two overlapping windows, and commands typed into the rc one
if [ -e /t/uiput ] && [ -x $R/amd64/bin/rio ]; then
	killall acme 2>/dev/null; sleep 1
	(MODDIR=/mod sh /t/abiemu-chroot -g plan9 $R /bin/rio \
		-i 'window -r 40 40 400 300 clock; window -r 300 200 900 600 rc' >/tmp/rio.log 2>&1 &)
	sleep 8
	s=$(cat /sys/class/graphics/fb0/stride)
	pixel() { dd if=/dev/fb0 bs=1 skip=$(($2 * s + $1 * 3)) count=3 2>/dev/null | od -An -tx1 | tr -d ' '; }
	echo "# rio: clock $(pixel 100 100), overlap $(pixel 350 250)"
	case $(pixel 100 100) in ffffea|eaffff) ;; *) echo "MISSING: rio clock window"; fail=1 ;; esac
	[ "$(pixel 350 250)" = ffffff ] || { echo "MISSING: rio window on top"; fail=1; }
	echo "m 600 400" > /dev/p9mouse; sleep 0.3
	uiput click 1 sleep 300 type 'echo typed into rio >/tmp/rio.txt' key enter
	sleep 3
	if grep -q "typed into rio" $T/rio.txt 2>/dev/null; then
		echo "# rio ran a command typed into its rc window"
	else
		echo "MISSING: rio rc window"; fail=1
	fi
	# a new window from the button 3 menu, swept out with button 3
	echo "m 600 100" > /dev/p9mouse; sleep 0.3
	uiput press 3 sleep 300 release 3 sleep 300
	echo "m 450 50" > /dev/p9mouse; sleep 0.3
	uiput press 3 sleep 200 move 300 120 sleep 300 release 3 sleep 2500 \
		type 'echo swept >/tmp/new.txt; echo bad >/dev/wctl >[2]/tmp/wctl.txt; read -c 59 /dev/wctl >>/tmp/wctl.txt' key enter
	sleep 2
	if grep -q swept $T/new.txt 2>/dev/null; then
		echo "# rio made a new window from its menu"
	else
		echo "MISSING: rio menu New"; fail=1
	fi
	# rio's own error string, and a read shorter than its reply
	sleep 1
	if grep -q "unrecognized wctl command" $T/wctl.txt 2>/dev/null &&
	   grep -q " current" $T/wctl.txt; then
		echo "# rio wctl errors and short reads as on Plan 9"
	else
		echo "MISSING: rio wctl"; cat $T/wctl.txt; fail=1
	fi
	[ $fail = 0 ] || { echo "--- rio log"; cat /tmp/rio.log; ps -o pid,comm | grep -E "acme|rio|rc|clock"; }
	killall rio 2>/dev/null
fi
# the plumber: started before rio, files plumbed to acme from outside
# and by button 3 inside acme
if [ -e /t/uiput ] && [ -x $R/amd64/bin/plumber ] && [ -x $R/amd64/bin/rio ]; then
	sleep 1
	G=$R/usr/glenda
	echo /usr/glenda/lib/plumbing > $G/notes
	rm -f $G/edit.msg
	# acme lists its directory: an empty one keeps the layout fixed
	rm -rf $G/acmedir; mkdir -p $G/acmedir
	printf '%s\n' plumber \
		"rio -i 'window -r 20 20 1000 700 -cd /usr/glenda/acmedir acme'" \
		> $G/start.rc
	printf '%s\n' 'mount /srv/plumb.glenda.* /mnt/plumb' \
		'cat /mnt/plumb/edit > /usr/glenda/edit.msg' > $G/listen.rc
	printf '%s\n' 'mount /srv/plumb.glenda.* /mnt/plumb' \
		'plumb /usr/glenda/notes' > $G/send.rc
	(MODDIR=/mod sh /t/abiemu-chroot -g plan9 $R /bin/rc /usr/glenda/start.rc \
		>/tmp/plumb.log 2>&1 &)
	sleep 8
	(MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/listen.rc \
		>>/tmp/plumb.log 2>&1 &)
	sleep 1
	MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/send.rc \
		>>/tmp/plumb.log 2>&1
	sleep 2
	# acme opened notes: its body line /usr/glenda/lib/plumbing is
	# at 720,102; button 3 there plumbs it from acme
	echo "m 720 102" > /dev/p9mouse; sleep 0.3
	uiput click 3
	sleep 3
	# messages end without a newline: the first's data runs into the
	# second's first line, its source
	if grep -q "^/usr/glenda/notes" $G/edit.msg 2>/dev/null; then
		echo "# plumb sent a file to the edit port"
	else
		echo "MISSING: plumb to edit port"; fail=1
	fi
	if grep -q "^/usr/glenda/notesacme$" $G/edit.msg 2>/dev/null &&
	   grep -q "^/usr/glenda/lib/plumbing" $G/edit.msg; then
		echo "# acme plumbed a file name clicked with button 3"
	else
		echo "MISSING: acme button 3 plumbing"; fail=1
	fi
	s=$(cat /sys/class/graphics/fb0/stride)
	# the new window's tag: "/usr/glenda/lib/plumbing Del Snarf | Look"
	tag=$(dd if=/dev/fb0 bs=$s skip=113 count=14 2>/dev/null | md5sum)
	body=$(dd if=/dev/fb0 bs=$s skip=600 count=14 2>/dev/null | md5sum)
	[ "$tag" != "$body" ] || { echo "MISSING: acme window for the plumbed file"; fail=1; }
	[ $fail = 0 ] || { echo "--- plumb log"; cat /tmp/plumb.log; cat $G/edit.msg; echo; }
	killall rio plumber cat 2>/dev/null
fi

# factotum: keys, a client of it, /srv, and the "private" and "noswap"
# it asks of /proc.  A second factotum with -p (no protection) is the
# control.  peek -x keeps CAP_SYS_PTRACE away from them, so that only
# dumpability decides whether peek may open their memory.
if [ -x $R/amd64/bin/auth/factotum ] && [ -e /t/peek ]; then
	G=$R/usr/glenda
	printf '%s\n' 'auth/factotum -n -s factotum' \
		'auth/factotum -n -p -s factotum.open -m /mnt/keys' \
		"echo 'key proto=pass service=test user=glenda !password=secret' > /mnt/factotum/ctl" \
		'cat /mnt/factotum/ctl' > $G/fa1.rc
	printf '%s\n' 'mount -b /srv/factotum /mnt' \
		"auth/userpasswd 'proto=pass service=test'" \
		"echo 'delkey service=test' > /mnt/factotum/ctl" \
		"auth/userpasswd 'proto=pass service=test' </dev/null >[2]/dev/null || echo gone" \
		> $G/fa2.rc
	echo 0 > /proc/sys/kernel/yama/ptrace_scope 2>/dev/null
	MODDIR=/mod /t/peek -x sh /t/abiemu-chroot plan9 $R /bin/rc \
		/usr/glenda/fa1.rc > /tmp/fa.log 2>&1
	MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/fa2.rc \
		>> /tmp/fa.log 2>&1
	for p in /proc/[0-9]*; do
		[ "$(cat $p/comm 2>/dev/null)" = factotum ] || continue
		echo "$(tr '\0' ' ' < $p/cmdline): peek=$(/t/peek ${p#/proc/})" \
			"$(grep VmLck $p/status | tr -s ' \t' ' ')" >> /tmp/fa.log
	done
	ls -l $R/srv/factotum >> /tmp/fa.log 2>&1
	ok=1
	for want in '^key proto=pass service=test user=glenda !password?$' \
		    '^secret$' '^gone$' \
		    '^auth/factotum -n -s factotum : peek=private VmLck: [1-9]' \
		    '^auth/factotum -n -p .*: peek=readable VmLck: 0 kB' \
		    '^-rw-rw-rw- .*/srv/factotum'; do
		grep -q -- "$want" /tmp/fa.log || { echo "MISSING: factotum $want"; ok=0; }
	done
	if [ $ok = 1 ]; then
		echo "# factotum: keys, userpasswd, /srv, private and noswap"
	else
		fail=1; echo "--- factotum log"; cat /tmp/fa.log
	fi
	killall factotum 2>/dev/null
fi

# exportfs: through a pipe (srvfs) and over TCP (listen1 runs it for
# each call; srv dials and posts the connection; mount).  No auth server.
if [ -x $R/amd64/bin/exportfs ] && [ -x $R/amd64/bin/aux/listen1 ]; then
	G=$R/usr/glenda
	ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up
	rm -rf $G/share; mkdir -p $G/share
	echo hello from exportfs > $G/share/greeting
	cat > $G/ex.rc <<'EOF'
srvfs share /usr/glenda/share
mount /srv/share /n
cat /n/greeting
echo written through srvfs > /n/new
unmount /n
aux/listen1 -q -t 'tcp!*!17007' /bin/exportfs -r /usr/glenda/share &
sleep 1
srv -q 'tcp!127.0.0.1!17007' netshare
mount /srv/netshare /n
ls /n
cat /n/new
echo written over tcp > /n/tcp
rm /n/new
unmount /n
EOF
	timeout 60 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/rc \
		/usr/glenda/ex.rc > /tmp/ex.log 2>&1
	ok=1
	for want in '^hello from exportfs$' '^written through srvfs$' \
		    '^/n/greeting$' '^/n/new$'; do
		grep -q -- "$want" /tmp/ex.log || { echo "MISSING: exportfs $want"; ok=0; }
	done
	[ "$(cat $G/share/tcp 2>/dev/null)" = "written over tcp" ] ||
		{ echo "MISSING: exportfs write over tcp"; ok=0; }
	[ ! -e $G/share/new ] || { echo "MISSING: exportfs remove over tcp"; ok=0; }
	if [ $ok = 1 ]; then
		echo "# exportfs: srvfs, and listen1 + srv + mount over TCP"
	else
		fail=1; echo "--- exportfs log"; cat /tmp/ex.log
	fi
	killall listen1 exportfs 2>/dev/null
fi
# The auth server: wrkey writes the key into an nvram file, keyfs
# serves /mnt/keys with it, changeuser adds glenda, and authsrv answers
# on tcp!*!567, which clients find through /lib/ndb/local (authdom= and
# $auth through our /net/cs).  hjfs, a file server that demands
# authentication, is then mounted over TCP: fauth and a dp9ik ticket
# from authsrv must let the right password in and keep a wrong one out.
# ptyrun answers the programs' questions on a terminal.
if [ -x $R/amd64/bin/auth/authsrv ] && [ -x $R/amd64/bin/hjfs ] && [ -e /t/ptyrun ]; then
	cp /t/ptyrun /bin/ptyrun; chmod +x /bin/ptyrun
	mkdir -p /dev/pts
	grep -q ' /dev/pts ' /proc/mounts ||
		mount -t devpts -o ptmxmode=666 devpts /dev/pts
	[ -e /dev/ptmx ] || ln -s pts/ptmx /dev/ptmx
	ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up
	G=$R/usr/glenda
	rm -f $R/adm/keys
	dd if=/dev/zero of=$R/adm/nvram bs=1024 count=1 2>/dev/null
	dd if=/dev/zero of=$G/hj.img bs=1M count=16 2>/dev/null
	grep -q '^authdom=' $R/lib/ndb/local ||
		printf '\nauthdom=nativix auth=127.0.0.1\n' >> $R/lib/ndb/local
	cat > $G/au.rc <<'EOF'
nvram=/adm/nvram
auth/wrkey
auth/keyfs
auth/changeuser glenda
ls /mnt/keys/glenda
aux/listen1 -q -t 'tcp!*!567' /bin/auth/authsrv &
echo 'tcp!$auth!ticket' | ndb/csquery
echo '!authdom=nativix auth=*' | ndb/csquery
auth/factotum -n
echo 'key proto=dp9ik dom=nativix user=glenda !password=s3cretpw' >/mnt/factotum/ctl
hjfs -A -r -f /usr/glenda/hj.img -n hj -a 'tcp!*!564' >[2]/dev/null &
sleep 2
echo newuser glenda >>/srv/hj.cmd
echo newuser adm +glenda >>/srv/hj.cmd
sleep 1
srv 'tcp!127.0.0.1!564' hjauth /n
echo stored on hjfs >/n/f
cat /n/f
unmount /n
echo 'delkey proto=dp9ik' >/mnt/factotum/ctl
echo 'key proto=dp9ik dom=nativix user=glenda !password=wrongpw' >/mnt/factotum/ctl
srv 'tcp!127.0.0.1!564' hjbad /n >[2]/dev/null || echo wrong password refused
EOF
	timeout 90 env MODDIR=/mod ptyrun \
		-e 'onfirm password: ' s3cretpw -e 'assword: ' s3cretpw \
		-e 'secstore key' '' -e authid glenda -e authdom nativix \
		-e p9sk1 no -e 'Inferno/POP' n -e Expiration never -- \
		sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/au.rc \
		> /tmp/au.log 2>&1
	ok=1
	for want in 'user glenda installed for Plan 9' '/mnt/keys/glenda/aeskey' \
		    'clone 127.0.0.1!567' 'authdom=nativix auth=127.0.0.1' \
		    '^stored on hjfs' '^wrong password refused'; do
		grep -aq -- "$want" /tmp/au.log || { echo "MISSING: auth server $want"; ok=0; }
	done
	if [ $ok = 1 ]; then
		echo "# auth server: keyfs, authsrv, and an hjfs mount authenticated with dp9ik"
	else
		fail=1; echo "--- auth server log"; cat /tmp/au.log
	fi
	# TLS (/net/tls): tlssrv and tlsclient with a dp9ik key from the
	# auth server, first with the default cipher, then AES-CBC only;
	# then rcpu, whose server switches to the user through /dev/capuse
	# and mounts the client's name space over the TLS connection.
	if [ -x $R/amd64/bin/tlssrv ] && [ -e $R/rc/bin/rcpu ]; then
		dd if=/dev/urandom of=$G/big bs=1k count=200 2>/dev/null
		cat > $G/tl.rc <<'TLEOF'
auth/factotum -n
echo 'key proto=dp9ik dom=nativix user=glenda !password=s3cretpw' >/mnt/factotum/ctl
echo encalgs `{cat /net/tls/encalgs}
aux/listen1 -q -t 'tcp!*!17020' /bin/tlssrv -A /bin/rc -c 'echo secure hello; line=`{read}; echo got $line; grep Enc /net/tls/*/status' &
aux/listen1 -q -t 'tcp!*!17022' /bin/tlssrv -A /bin/cat /usr/glenda/big &
aux/listen1 -q -t 'tcp!*!17019' /rc/bin/service/tcp17019 &
sleep 1
tlsclient -a 'tcp!127.0.0.1!17020' /bin/rc -c 'echo ping; cat >[1=3]' >[3=1]
tlsclient -a 'tcp!127.0.0.1!17022' /bin/rc -c 'cat >[1=3]' >[3]/usr/glenda/down
echo down `{md5sum </usr/glenda/down}
echo local `{md5sum </usr/glenda/big}
# through a pipe: exportfs writes the client's fd 1 at the offsets the
# server's 9P client gives, which would overwrite a log file
rcpu -h 'tcp!127.0.0.1!17019' -c 'echo hello from rcpu; cat /dev/user; echo; ls /mnt/term/usr/glenda/tl.rc' | cat
# rimport: the server's exportfs, mounted here; rexport: ours, mounted
# there for the remote command (whose output goes to /dev/null)
mkdir -p /usr/glenda/rtree /n/imp /n/exp
echo tree text > /usr/glenda/rtree/f
rm -f /usr/glenda/rexp.out
rimport 'tcp!127.0.0.1!17019' /usr/glenda/rtree /n/imp
echo rimport `{cat /n/imp/f}
echo written here > /n/imp/g
echo rimport back `{cat /usr/glenda/rtree/g}
unmount /n/imp
rexport -m /n/exp /usr/glenda/rtree 'tcp!127.0.0.1!17019' rc -c 'cat /n/exp/f /n/exp/g > /usr/glenda/rexp.out'
echo rexport `{cat /usr/glenda/rexp.out}
# rcpu -p goes through aan, which reconnects when the connection is cut:
# hang up the TCP connection to aan's port while the command sleeps
rcpu -p -h 'tcp!127.0.0.1!17019' -c 'echo before drop; sleep 5; echo after drop' >/usr/glenda/drop.out &
apid=$apid
# wait (up to 10 s) for aan's own port to be listening
known=(17019 17020 17022 567 564)
aanport=()
for(i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20){
	if(~ $#aanport 0){
		sleep 0.5
		for(c in /net/tcp/[0-9]*){
			st=`{cat $c/status >[2]/dev/null}
			lp=`{cat $c/local >[2]/dev/null | sed 's/.*!//'}
			if(~ $st Listen && ! ~ $lp $known) aanport=$lp
		}
	}
}
if(~ $#aanport 0) aanport=none
sleep 1
for(c in /net/tcp/[0-9]*){
	if(~ `{cat $c/status >[2]/dev/null} Established && ~ `{cat $c/remote >[2]/dev/null} *!$aanport){
		echo aan cut
		echo hangup >$c/ctl
	}
}
wait $apid
sed 's/^/aan: /' /usr/glenda/drop.out
TLEOF
		cat > $G/tl2.rc <<'TLEOF'
auth/factotum -n
echo 'key proto=dp9ik dom=nativix user=glenda !password=s3cretpw' >/mnt/factotum/ctl
tlsclient -a 'tcp!127.0.0.1!17020' /bin/rc -c 'echo ping; cat >[1=3]' >[3=1]
TLEOF
		timeout -s KILL 90 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
			/bin/rc /usr/glenda/tl.rc > /tmp/tl.log 2>&1
		echo aes_128_cbc > /sys/module/abi_p9net/parameters/tlsciphers
		timeout -s KILL 60 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
			/bin/rc /usr/glenda/tl2.rc > /tmp/tl2.log 2>&1
		echo > /sys/module/abi_p9net/parameters/tlsciphers
		ok=1
		for want in '^encalgs .*aes_128_gcm_aead' '^secure hello' '^got ping' \
			    'EncIn: ' '^hello from rcpu' '^glenda$' \
			    '^/mnt/term/usr/glenda/tl.rc' '^rimport tree text' \
			    '^rimport back written here' \
			    '^rexport tree text written here' '^aan cut' \
			    '^aan: before drop' '^aan: after drop'; do
			grep -aq -- "$want" /tmp/tl.log || { echo "MISSING: tls $want"; ok=0; }
		done
		down=$(grep -a '^down ' /tmp/tl.log | cut -d' ' -f2)
		local=$(grep -a '^local ' /tmp/tl.log | cut -d' ' -f2)
		[ -n "$down" ] && [ "$down" = "$local" ] ||
			{ echo "MISSING: tls download checksum"; ok=0; }
		grep -aq 'EncIn: aes_128_cbc' /tmp/tl2.log ||
			{ echo "MISSING: tls aes_128_cbc"; ok=0; }
		if [ $ok = 1 ]; then
			echo "# tls: tlssrv/tlsclient (default and AES-CBC), 200 KB intact; rcpu, rimport, rexport, rcpu -p reconnecting"
		else
			fail=1; echo "--- tls log"; cat /tmp/tl.log /tmp/tl2.log
		fi
	fi
	killall listen1 authsrv hjfs keyfs factotum tlssrv exportfs 2>/dev/null
fi
# acid: a new process stopped at main, a breakpoint, registers, a step;
# then attaching to a running process (/proc mem, regs, text, ctl)
if [ -x $R/amd64/bin/acid ] && [ -e $R/sys/lib/acid/port ]; then
	cat > $G/ac.rc <<'ACEOF'
echo 'new()
stk()
bpset(print)
cont()
stk()
gpr()
print("MXCSR ", *MXCSR\X, " FCW ", *FCW\x, "\n")
*MXCSR = 0x1fa0
print("MXCSR now ", *MXCSR\X, "\n")
step()
print("after step ", *PC\a, "\n")
bpdel(print)
cont()' | acid /bin/date
sleep 100 &
spid=$apid
sleep 1
echo 'stk()' | acid $spid
echo kill >/proc/$spid/ctl
ACEOF
	timeout -s KILL 60 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
		/bin/rc /usr/glenda/ac.rc > /tmp/ac.log 2>&1
	ok=1
	for want in ': system call	_main' ': breakpoint	main\+' \
		    ': breakpoint	print	' 'print\(fmt=.*print\.c:5' \
		    'main\(argc=.*date\.c:64' 'AX  *0x[0-9a-f]{16}' 'after step print\+' \
		    'MXCSR 0x00001f80 FCW 0x037f' 'MXCSR now 0x00001fa0' \
		    'sleep\(a0=0x186a0\)' 'main\(argv=.*sleep\.c:41'; do
		grep -aqE -- "$want" /tmp/ac.log || { echo "MISSING: acid $want"; ok=0; }
	done
	grep -aq 'does not match' /tmp/ac.log && { echo "MISSING: acid text qid"; ok=0; }
	if [ $ok = 1 ]; then
		echo "# acid: new, breakpoints, registers (FP too), step, attach"
	else
		fail=1; echo "--- acid log"; cat /tmp/ac.log
	fi
fi
# #X device paths: rewritten to where each device is in the root;
# the binds of /lib/namespace; #d lists N and Nctl
cat > $G/dv.rc <<'DEOF'
echo cpid `{cat '#c/pid'}
echo hello > '#e/devtest'
echo env `{cat /env/devtest}
echo ip `{ls '#I' | grep -c tcp}
echo tls `{ls '#a' | grep -c tls}
ls -d '#p/'$pid '#s' >/dev/null && echo procsrv ok
bind '#c' /dev && bind -a '#¤' /dev && bind -c '#e' /env &&
	bind -a '#I' /net && echo binds ok
echo dup `{ls '#d' | grep -c 0ctl}
cat '#d/0ctl' </usr/glenda/dv.rc
DEOF
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/dv.rc > /tmp/dv.log 2>&1
if grep -q '^cpid [0-9][0-9]*$' /tmp/dv.log && grep -q '^env hello$' /tmp/dv.log &&
   grep -q '^ip 1$' /tmp/dv.log && grep -q '^tls 1$' /tmp/dv.log &&
   grep -q '^procsrv ok$' /tmp/dv.log && grep -q '^binds ok$' /tmp/dv.log &&
   grep -q '^dup 1$' /tmp/dv.log && grep -q ' 0 r .*/usr/glenda/dv.rc$' /tmp/dv.log; then
	echo "# #X paths: #c #e #I #a #p #s #d #¤, namespace binds, /fd/Nctl"
else
	fail=1; echo "MISSING: #X device paths"; cat /tmp/dv.log
fi
# /lib/namespace: sessions start under 9front's auth/newns, which binds
# /amd64/bin and /rc/bin on /bin and changes to $home; ns shows that
cat > $G/ns.rc <<'NEOF'
echo pwd `{pwd} home $home
ns | grep ' /bin *$'
ns | grep ' /shr *$'
NEOF
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/ns.rc > /tmp/ns.log 2>&1
if grep -q '^pwd /usr/glenda home /usr/glenda$' /tmp/ns.log &&
   grep -qE '^bind +/amd64/bin /bin *$' /tmp/ns.log &&
   grep -qE '^bind +-a /rc/bin /bin *$' /tmp/ns.log &&
   grep -qE "^bind +'#σ' /shr *$" /tmp/ns.log; then
	echo "# /lib/namespace: newns bound /bin and #σ, went to \$home; ns shows them"
else
	fail=1; echo "MISSING: /lib/namespace"; cat /tmp/ns.log
fi
# #c/drivers and chdev: a sandbox as 9front makes one, with chdev in a
# name space file; a later chdev from rc's echo (a process of its own)
# reaches the shell and its children; a new session is unaffected
printf 'bind -a #I /net\nchdev cdep|\n' > $G/sb.ns
cat > $G/sb.rc <<'SEOF'
echo drivers `{cat '#c/drivers' | awk '{print $1}'}
ls '#s' >[2=1]
ls -d '#e' && echo env ok
bind '#|' /mnt/temp && echo pipe ok
mount -n /mnt/temp/data /n >[2=1]
echo chdev '&~' e > '#c/drivers'
ls -d '#e' >[2=1]
rc -c 'ls -d ''#e'' >[2=1]' | sed 's/^/child /'
unmount '#e' /env && echo unmount ok
SEOF
cat > $G/so.rc <<'SEOF'
echo outside `{cat '#c/drivers' | wc -l}
SEOF
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/amd64/bin/auth/newns -n /usr/glenda/sb.ns /bin/rc /usr/glenda/sb.rc > /tmp/sb.log 2>&1
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/so.rc >> /tmp/sb.log 2>&1
ok=1
for want in '^drivers #c #d #e #p #\|$' '^ls: #s: mount/attach disallowed$' '^env ok$' \
	    '^pipe ok$' '/n: mount/attach disallowed$' '^ls: #e: mount/attach disallowed$' \
	    '^child ls: #e: mount/attach disallowed$' '^unmount ok$' '^outside 14$'; do
	grep -qE -- "$want" /tmp/sb.log || { echo "MISSING: chdev $want"; ok=0; }
done
if [ $ok = 1 ]; then
	echo "# #c/drivers: chdev from a name space file and from echo; #s, #e and mount refused"
else
	fail=1; cat /tmp/sb.log
fi
# #σ: global mount points.  One session makes a share and mounts two
# ramfs services in it (a union, newest first, creating in the first
# one); a second session sees both; removing the service files unmounts
# them, then the share goes.  And bind -c: creating in a union
cat > $G/shr1.rc <<'SEOF'
mkdir '#σc/test' && echo share made
ramfs -S shr1
echo 3 > '#σc/test/s1' <>[3]/srv/shr1
echo hello > /shr/test/f
echo list `{ls '#σ'}
echo read `{cat '#σ/test/f'}
ramfs -S shr2
echo 3 > '#σc/test/s2' <>[3]/srv/shr2
echo two > /shr/test/g
mkdir /shr/test/d && echo mkdir ok
echo union `{ls /shr/test}
mount -n /srv/shr1 /n
echo first `{ls /n}
SEOF
cat > $G/shr2.rc <<'SEOF'
echo other `{cat /shr/test/f /shr/test/g}
echo ctl `{ls '#σc/test'}
rm '#σc/test/s1'
echo after `{ls /shr/test}
@{echo x > /shr/test/h}
rm '#σc/test/s2'
ls /shr/test >[2=1] | sed 's/^/gone /'
rm '#σc/test' && echo share removed
echo left `{ls /shr | wc -l}
mkdir -p /tmp/ua /tmp/ub /tmp/uc
bind -ac /tmp/ub /tmp/ua
bind -a /tmp/uc /tmp/ua
echo made > /tmp/ua/new && echo created `{ls /tmp/ub}
rm /tmp/ua/new && echo removed `{ls /tmp/ub | wc -l}
bind -b /tmp/uc /tmp/uc
mkdir -p /tmp/va /tmp/vb
bind -a /tmp/vb /tmp/va
@{echo x > /tmp/va/new}
SEOF
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/shr1.rc > /tmp/shr.log 2>&1
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/shr2.rc >> /tmp/shr.log 2>&1
ok=1
for want in '^share made$' "^list '#σ/test'$" '^read hello$' '^mkdir ok$' \
	    '^union /shr/test/d /shr/test/f /shr/test/g$' '^first /n/d /n/f /n/g$' \
	    '^other hello two$' "^ctl '#σc/test/s1' '#σc/test/s2'$" \
	    '^after$' 'create: /shr/test/h: mounted directory forbids creation$' '^gone ' '^share removed$' '^left 0$' \
	    '^created /tmp/ub/new$' '^removed 0$' 'create: /tmp/va/new: mounted directory forbids creation$'; do
	grep -qE -- "$want" /tmp/shr.log || { echo "MISSING: shr $want"; ok=0; }
done
if [ $ok = 1 ]; then
	echo "# #σ: a share of two ramfs services seen from another session, unmounted; bind -c creates"
else
	fail=1; cat /tmp/shr.log
fi
# renaming in unions (mv, through wstat): in the member that has the
# file, in a bind union and in a share of one and of two services
cat > $G/mv.rc <<'SEOF'
mkdir -p /tmp/ma /tmp/mb /tmp/mc
echo b > /tmp/mb/fb; echo c > /tmp/mc/fc
bind -ac /tmp/mb /tmp/ma
bind -a /tmp/mc /tmp/ma
mv /tmp/ma/fb /tmp/ma/fb2
mv /tmp/ma/fc /tmp/ma/fc2
mkdir /tmp/ma/d && mv /tmp/ma/d /tmp/ma/d2
echo mb `{ls /tmp/mb} mc `{ls /tmp/mc} read `{cat /tmp/ma/fb2 /tmp/ma/fc2}
mkdir '#σc/mv'
ramfs -S mv1; ramfs -S mv2
echo 3 > '#σc/mv/s1' <>[3]/srv/mv1
echo x > /shr/mv/one && mv /shr/mv/one /shr/mv/one2
echo 3 > '#σc/mv/s2' <>[3]/srv/mv2
echo y > /shr/mv/two && mv /shr/mv/two /shr/mv/two2
echo shr `{ls /shr/mv}
rm '#σc/mv/s1' '#σc/mv/s2' '#σc/mv'
SEOF
timeout -s KILL 30 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/mv.rc > /tmp/mv.log 2>&1
if grep -q '^mb /tmp/mb/d2 /tmp/mb/fb2 mc /tmp/mc/fc2 read b c$' /tmp/mv.log &&
   grep -q '^shr /shr/mv/one2 /shr/mv/two2$' /tmp/mv.log; then
	echo "# rename in unions: bind -a members and #σ shares"
else
	fail=1; echo "MISSING: rename in unions"; cat /tmp/mv.log
fi
# /proc/N/wait: listen1 -p 2 waits for its children through it once two
# are running; its length counts children not yet waited for
cat > $G/w.rc <<'WEOF'
aux/listen1 -q -p 2 'tcp!*!17031' /bin/rc -c 'echo served; sleep 1' &
lpid=$apid
sleep 1
echo wlen `{ls -l /proc/$lpid/wait | awk '{print $6}'}
sleep 12
echo wlen `{ls -l /proc/$lpid/wait | awk '{print $6}'}
echo kill >/proc/$lpid/ctl
WEOF
(timeout -s KILL 40 env MODDIR=/mod sh /t/abiemu-chroot plan9 $R \
	/bin/rc /usr/glenda/w.rc > /tmp/w.log 2>&1 &)
sleep 3
served=0
for i in 1 2 3 4; do
	timeout 5 nc 127.0.0.1 17031 </dev/null | grep -q served && served=$((served+1))
done
sleep 15
if [ $served = 4 ] && grep -q '^wlen 0$' /tmp/w.log && grep -q '^wlen 1$' /tmp/w.log; then
	echo "# /proc/N/wait: listen1 -p 2 served 4 connections; length counts exited children"
else
	fail=1; echo "MISSING: /proc wait (served $served)"; cat /tmp/w.log
fi
dmesg | grep -E "abiemu: plan9|traps:|BUG|Oops|WARNING"
[ $fail = 0 ] && echo "RESULT 9front: PASS" || echo "RESULT 9front: FAIL"
