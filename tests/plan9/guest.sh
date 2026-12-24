# Runs inside the QEMU guest
cd /mod || exit 1
echo 1 > /proc/sys/debug/exception-trace
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up
insmod abiemu.ko trace=1 && insmod abi_plan9.ko || exit 1
insmod abi_p9net.ko && mkdir -p /net && mount -t p9net none /net
mkdir -p /p9proc && mount -t p9proc none /p9proc
insmod abi_p9draw.ko
# the mouse read before anything has opened /dev/draw was an oops
[ -n "$(timeout 2 dd if=/dev/p9mouse bs=49 count=1 2>/dev/null)" ] || echo "RESULT plan9-mouse: FAIL"
mkdir -p /dev/draw && mount -t p9draw none /dev/draw
ln -sf p9mouse /dev/mouse; ln -sf p9cursor /dev/cursor
ls /dev/fb0 >/dev/null 2>&1 && echo "# frame buffer: $(cat /sys/class/graphics/fb0/virtual_size) $(cat /sys/class/graphics/fb0/bits_per_pixel) bpp"
for p in /t/p9*; do
	n=${p##*/}
	cp $p /bin/$n; chmod +x /bin/$n
	/bin/$n > /tmp/$n.out 2>&1
	rc=$?
	cat /tmp/$n.out
	if [ $rc = 0 ] && grep -q "# all passed" /tmp/$n.out; then
		echo "RESULT plan9-$n: PASS"
	else
		echo "RESULT plan9-$n: FAIL (exit $rc)"
	fi
done
# the red rectangle must have reached the frame buffer (blue, green, red)
if [ -e /dev/fb0 ]; then
	stride=$(cat /sys/class/graphics/fb0/stride)
	px=$(dd if=/dev/fb0 bs=1 skip=$((20 * stride + 20 * $(cat /sys/class/graphics/fb0/bits_per_pixel) / 8)) count=3 2>/dev/null | od -An -tx1 | tr -d ' ')
	echo "# fb0 pixel (20,20): $px"
	# half transparent blue over red, as drawn by p9draw
	case $px in 80007f*|7f0080*) echo "RESULT plan9-framebuffer: PASS" ;;
	*) [ -e /t/p9draw ] && echo "RESULT plan9-framebuffer: FAIL" ;; esac
fi
if [ -n "$P9_SCREENSHOT" ] && [ -e /dev/fb0 ]; then
	echo "=== fb0 begin"
	gzip -c /dev/fb0 | base64
	echo "=== fb0 end"
fi
dmesg | grep -E "abiemu: plan9|p9net|p9draw|traps:|BUG|Oops|WARNING"
