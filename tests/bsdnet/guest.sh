# Runs inside the QEMU guest: BSD networking with real binaries.
# NetBSD's httpd serves, FreeBSD's fetch and NetBSD's ftp/nc are clients.
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up
cd /mod; insmod abiemu.ko trace=1; insmod abi_bsd.ko
insmod abi_freebsd.ko; insmod abi_netbsd.ko
N=/roots/netbsd F=/roots/freebsd
for r in $N $F; do mount -t devtmpfs dev $r/dev; mkdir -p $r/tmp; done
mkdir -p $N/www; echo "hello over BSD sockets" > $N/www/hello.txt
chroot $N /usr/libexec/httpd -f -I 8080 /www > /tmp/httpd.log 2>&1 &
sleep 1
fail=0
out=$(chroot $F /usr/bin/fetch -q -o - http://127.0.0.1:8080/hello.txt)
echo "FreeBSD fetch: $out"
[ "$out" = "hello over BSD sockets" ] || fail=1
out=$(chroot $N /usr/bin/ftp -V -o - http://127.0.0.1:8080/hello.txt)
echo "NetBSD ftp: $out"
[ "$out" = "hello over BSD sockets" ] || fail=1
(chroot $N /usr/bin/nc -l 9000 > /tmp/nc.out &)
sleep 1
echo "netcat payload" | chroot $N /usr/bin/nc -N 127.0.0.1 9000
sleep 1
echo "NetBSD nc: $(cat /tmp/nc.out)"
[ "$(cat /tmp/nc.out)" = "netcat payload" ] || fail=1
out=$(chroot $N /usr/bin/getent hosts localhost)
echo "NetBSD getent: $out"
case $out in 127.0.0.1*) ;; *) fail=1 ;; esac
dmesg | grep -E "traps:|BUG|Oops|WARNING"
[ $fail = 0 ] && echo "RESULT bsdnet: PASS" || echo "RESULT bsdnet: FAIL"
