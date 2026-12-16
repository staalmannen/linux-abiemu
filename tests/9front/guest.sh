# Runs inside the QEMU guest: 9front's rc and tools in a chroot
R=/roots/9front
cp /t/workload.rc $R/usr/glenda/workload.rc
MODDIR=/mod sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/workload.rc > /tmp/out.txt 2>&1
cat /tmp/out.txt
fail=0
while IFS= read -r line; do
	grep -qxF -- "$line" /tmp/out.txt || { echo "MISSING: $line"; fail=1; }
done < /t/expected.txt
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
	band() {	# rows 100..200 of the right column
		s=$(cat /sys/class/graphics/fb0/stride)
		dd if=/dev/fb0 bs=$s skip=100 count=100 2>/dev/null | md5sum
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
if [ -e /t/uiput ] && [ -x $R/bin/rio ]; then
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
	if grep -q "typed into rio" $R/tmp/rio.txt 2>/dev/null; then
		echo "# rio ran a command typed into its rc window"
	else
		echo "MISSING: rio rc window"; fail=1
	fi
	# a new window from the button 3 menu, swept out with button 3
	echo "m 600 100" > /dev/p9mouse; sleep 0.3
	uiput press 3 sleep 300 release 3 sleep 300
	echo "m 450 50" > /dev/p9mouse; sleep 0.3
	uiput press 3 sleep 200 move 300 120 sleep 300 release 3 sleep 2500 \
		type 'echo swept >/tmp/new.txt' key enter
	sleep 2
	if grep -q swept $R/tmp/new.txt 2>/dev/null; then
		echo "# rio made a new window from its menu"
	else
		echo "MISSING: rio menu New"; fail=1
	fi
	[ $fail = 0 ] || { echo "--- rio log"; cat /tmp/rio.log; ps -o pid,comm | grep -E "acme|rio|rc|clock"; }
	killall rio 2>/dev/null
fi
dmesg | grep -E "abiemu: plan9|traps:|BUG|Oops|WARNING"
[ $fail = 0 ] && echo "RESULT 9front: PASS" || echo "RESULT 9front: FAIL"
