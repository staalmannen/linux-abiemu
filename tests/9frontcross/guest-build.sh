# Runs inside the x86 QEMU guest: cross-build the programs for the
# target in /t/env.rc (build.rc) and print them, packed, between markers
R=/roots/9front386
. /t/env.rc
cp /t/tcross.c /t/build.rc /t/env.rc $R/usr/glenda/
MODDIR=/mod timeout -s KILL 1500 sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/build.rc > /tmp/out.txt 2>&1
cat /tmp/out.txt
if grep -q '^not ok' /tmp/out.txt || [ ! -x $R/usr/glenda/ref/tcross ]; then
	echo "RESULT 9front$objtype-build: FAIL"
else
	echo "RESULT 9front$objtype-build: PASS"
	echo "=== $objtype begin"
	tar -C $R -cz $objtype/bin $objtype/lib usr/glenda/ref usr/glenda/tcross.c | base64
	echo "=== $objtype end"
fi
