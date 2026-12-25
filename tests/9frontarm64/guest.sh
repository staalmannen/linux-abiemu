# Runs inside the arm64 QEMU guest: the 9front arm64 programs that
# guest-build.sh made, in the 9front386 root with /bin made of them
R=/roots/9front386
tar -xzf /t/arm64.tgz -C $R || { echo "RESULT 9frontarm64: FAIL (no programs)"; exit 1; }
for b in $R/arm64/bin/*; do
	[ -f "$b" ] && ln -sf ../arm64/bin/${b##*/} $R/bin/${b##*/}
done
cp /t/run.rc $R/usr/glenda/
mkdir -p $R/usr/glenda/o
MODDIR=/mod timeout -s KILL 600 sh /t/abiemu-chroot plan9 $R /bin/rc /usr/glenda/run.rc > /tmp/out.txt 2>&1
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
	if cmp -s $G/ref/tarm64.7 $G/o/tarm64.7; then echo "ok arm64 compiler: same object"
	else echo "not ok arm64 compiler: same object"; fi
	if cmp -s $G/ref/tarm64 $G/o/tarm64; then echo "ok arm64 compiler: same binary"
	else echo "not ok arm64 compiler: same binary"; fi
} > /tmp/checks.txt
cat /tmp/checks.txt
cat /tmp/out.txt >> /tmp/checks.txt
nok=$(grep -c '^ok ' /tmp/checks.txt)
if grep -q '^not ok' /tmp/checks.txt || [ "$nok" -lt 28 ] || dmesg | grep -q "BUG\|Oops"; then
	echo "RESULT 9frontarm64: FAIL ($nok ok)"
else
	echo "RESULT 9frontarm64: PASS ($nok ok)"
fi
