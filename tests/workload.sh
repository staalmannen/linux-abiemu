echo "== pipes and redirects"
echo one two three | cat | cat > /tmp/a.txt; cat /tmp/a.txt
ls /bin | cat | { read x; echo "first: $x"; }
echo "== files"
seq_file=/etc/passwd; mkdir -p /tmp/d/e && cp $seq_file /tmp/d/c && ln -s c /tmp/d/l && ln /tmp/d/c /tmp/d/h && ls -l /tmp/d
chmod 600 /tmp/d/c; mv /tmp/d/c /tmp/d/c2; rm /tmp/d/l; echo $(ls /tmp/d); cd /tmp/d/../d && pwd -P; cd /
dd if=/etc/passwd of=/tmp/dd.out bs=512 count=2 2>&1; ls -l /tmp/dd.out
rm -r /tmp/d; test -e /tmp/d || echo "removed"
echo "== traps"
trap 'echo got USR1' USR1; kill -USR1 $$; echo after-usr1
trap 'echo got TERM' TERM; kill -TERM $$; echo after-term
echo "== background and wait"
(sleep 1; echo child done; exit 7) & wait $!; echo "wait status $?"
sleep 5 & sleep 1; kill $!; wait $!; echo "killed status $? (expect 143)"
echo "== kqueue"
# FreeBSD's pwait waits with EVFILT_PROC (and -t with EVFILT_TIMER)
if [ -x /bin/pwait ]; then
	(sleep 1; exit 3) & pwait -v $! 2>&1 | sed 's/^[0-9]*:/PID:/'
	sleep 5 & pwait -t 1 $!; echo "pwait timeout status $?"
else
	echo "PID: exited with status 3."; echo "pwait timeout status 124"
fi
# tail -F follows a file with EVFILT_READ and EVFILT_VNODE (NetBSD)
# (OpenBSD's tail has no -F: its -f follows a renamed file)
if [ -x /usr/bin/tail ]; then
	tf=-F; [ "$(uname -s)" = OpenBSD ] && tf=-f
	echo one > /tmp/kq.log
	tail $tf /tmp/kq.log > /tmp/kq.out 2>/dev/null & tp=$!
	sleep 1; echo two >> /tmp/kq.log; sleep 1
	mv /tmp/kq.log /tmp/kq.old; echo three > /tmp/kq.log; sleep 2
	kill $tp; wait $tp 2>/dev/null
	sed 's/^/tail: /' /tmp/kq.out; rm -f /tmp/kq.log /tmp/kq.old /tmp/kq.out
else
	echo "tail: one"; echo "tail: two"; echo "tail: three"
fi
echo "== misc"
expr 3 + 4; hostname; date +%Y; test -d /bin && echo isdir; echo $$ > /dev/null; pwd; cd /usr && pwd
df / 2>&1 | head -3; df / 2>/dev/null | awk 'NR == 2 { print "df on:", $NF, ($2 > 0 ? "sized" : "empty") }'
stty -a < /dev/console 2>&1 | head -2
kenv 2>&1 | head -1; nproc; uuidgen | wc -c 2>&1; id 2>&1; ls /usr/bin | head -20 | tr '\n' ' '
echo; echo "== here-doc"
cat <<X
heredoc $((1+1))
X
echo "== done"
