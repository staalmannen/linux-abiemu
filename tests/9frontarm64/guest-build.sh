# Runs inside the x86 QEMU guest: cross-build the arm64 programs
# (build.rc) and print them, packed, between markers for the host
R=/roots/9front386
cp /t/tarm64.c /t/build.rc $R/usr/glenda/
MODDIR=/mod timeout -s KILL 1500 sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/build.rc > /tmp/out.txt 2>&1
cat /tmp/out.txt
if grep -q '^not ok' /tmp/out.txt || [ ! -x $R/usr/glenda/ref/tarm64 ]; then
	echo "RESULT 9frontarm64-build: FAIL"
else
	echo "RESULT 9frontarm64-build: PASS"
	echo "=== arm64 begin"
	tar -C $R -cz arm64/bin arm64/lib usr/glenda/ref usr/glenda/tarm64.c | base64
	echo "=== arm64 end"
fi
