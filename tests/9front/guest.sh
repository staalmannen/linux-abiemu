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
px=$(dd if=/dev/fb0 bs=1 skip=$((5 * $(cat /sys/class/graphics/fb0/stride))) count=3 2>/dev/null | od -An -tx1 | tr -d ' ')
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
dmesg | grep -E "abiemu: plan9|traps:|BUG|Oops|WARNING"
[ $fail = 0 ] && echo "RESULT 9front: PASS" || echo "RESULT 9front: FAIL"
