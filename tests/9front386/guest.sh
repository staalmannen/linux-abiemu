# Runs inside the QEMU guest: 386 programs built by 9front's compilers
R=/roots/9front386
cp /t/t386.c /t/build.rc $R/usr/glenda/
# Plan 9 386 text starts at 0x1000, under Linux's default mmap_min_addr
echo 4096 > /proc/sys/vm/mmap_min_addr
MODDIR=/mod timeout -s KILL 1500 sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/build.rc > /tmp/out.txt 2>&1
cat /tmp/out.txt
dmesg | grep -E "BUG|Oops|WARNING" | head -5
nok=$(grep -c '^ok ' /tmp/out.txt)
if grep -q '^not ok' /tmp/out.txt || [ "$nok" -lt 35 ] || dmesg | grep -q "BUG\|Oops"; then
	echo "RESULT 9front386: FAIL ($nok ok)"
else
	echo "RESULT 9front386: PASS ($nok ok)"
fi
