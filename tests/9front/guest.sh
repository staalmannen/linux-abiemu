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
dmesg | grep -E "abiemu: plan9|traps:|BUG|Oops|WARNING"
[ $fail = 0 ] && echo "RESULT 9front: PASS" || echo "RESULT 9front: FAIL"
