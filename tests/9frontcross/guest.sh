# Runs inside the arm64 (or mips64el) QEMU guest: the Plan 9 programs for the target
# in /t/env.rc that guest-build.sh made, in the 9front386 root with /bin
# made of them
R=/roots/9front386
. /t/env.rc
tar -xzf /t/$objtype.tgz -C $R || { echo "RESULT 9front$objtype: FAIL (no programs)"; exit 1; }
for b in $R/$objtype/bin/*; do
	[ -f "$b" ] && ln -sf ../$objtype/bin/${b##*/} $R/bin/${b##*/}
done
cp /t/run.rc /t/env.rc $R/usr/glenda/
mkdir -p $R/usr/glenda/o
# arm text starts at 0x1000 (spim's at 0x4000), under Linux's default
# mmap_min_addr
echo 4096 > /proc/sys/vm/mmap_min_addr
P9CPU=$objtype MODDIR=/mod timeout -s KILL 600 sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/run.rc > /tmp/out.txt 2>&1
cat /tmp/out.txt
dmesg | grep -E "BUG|Oops|WARNING" | head -5
G=$R/usr/glenda
has() { if grep -qE "$2" /tmp/out.txt; then echo "ok $1"; else echo "not ok $1"; fi; }
{
	has 'rc lists' '^3 words: a b c$'
	has 'rc functions' '^in f 1 2$'
	has 'rc loop' '^123$'
	has 'cat in a pipe' '^piped$'
	has 'wc counts words' '^ *2$'
	has 'wc counts a file' '^ *[0-9]+ +[0-9]+ +[0-9]+ run.rc$'
	has 'ls' '^/usr/glenda$'
	has 'rc pattern match' '^match$'
	if cmp -s $G/ref/tcross.$O $G/o/tcross.$O; then echo "ok compiler: same object"
	else echo "not ok compiler: same object"; fi
	if cmp -s $G/ref/tcross $G/o/tcross; then echo "ok compiler: same binary"
	else echo "not ok compiler: same binary"; fi
} > /tmp/checks.txt
cat /tmp/checks.txt
cat /tmp/out.txt >> /tmp/checks.txt
nok=$(grep -c '^ok ' /tmp/checks.txt)
if grep -q '^not ok' /tmp/checks.txt || [ "$nok" -lt 28 ] || dmesg | grep -q "BUG\|Oops"; then
	echo "RESULT 9front$objtype: FAIL ($nok ok)"
else
	echo "RESULT 9front$objtype: PASS ($nok ok)"
fi
