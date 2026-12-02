# SPDX-License-Identifier: GPL-2.0
#
# make -C tests run KVER=<kernel>
#
# Boots the kernel in QEMU once per suite and runs workload.sh inside a
# chroot of the foreign system.  A suite is skipped when its root tree
# is missing.  Fetch the roots with ../scripts/fetch-roots.sh.
KVER ?= $(shell uname -r)
export KVER

SUITES = freebsd netbsd

run: run-rawsys run-plan9 run-9front run-bsdnet $(SUITES:%=run-%)

# Freestanding raw system call programs, one per OS; no roots needed.
run-rawsys:
	@$(MAKE) -s -C rawsys
	@./run-qemu.sh rawsys/guest.sh rawsys/rawsys-* | grep -a -E '^(RESULT|not ok)'

run-%:
	@if [ -d roots/$*/bin ]; then \
		./run-qemu.sh -r $*=roots/$* $*/guest.sh guest-common.sh \
			workload.sh expected.txt | grep -a -E '^(RESULT|MISSING|\[)'; \
	else echo "RESULT $*: SKIP (no roots/$*)"; fi

# Plan 9 a.out programs built with gcc + elf2aout.py
run-plan9:
	@$(MAKE) -s -C plan9
	@APPEND=vga=0x318 ./run-qemu.sh plan9/guest.sh plan9/p9test plan9/p9net plan9/p9draw | grep -a -E '^(RESULT|not ok)'

# 9front's own binaries; needs Linux's 9P modules for ramfs
run-9front:
	@if [ -d roots/9front/bin ]; then \
		KMODS="netfs 9pnet 9pnet_fd 9p" APPEND=vga=0x318 ./run-qemu.sh \
			-r 9front=roots/9front 9front/guest.sh 9front/workload.rc \
			9front/expected.txt ../scripts/abiemu-chroot | \
			grep -a -E '^(RESULT|MISSING|\[)'; \
	else echo "RESULT 9front: SKIP (no roots/9front)"; fi

# BSD networking between the FreeBSD and NetBSD roots
run-bsdnet:
	@if [ -d roots/freebsd/bin ] && [ -e roots/netbsd/usr/bin/nc ]; then \
		./run-qemu.sh -r freebsd=roots/freebsd -r netbsd=roots/netbsd \
			bsdnet/guest.sh | grep -a -E '^(RESULT|[A-Za-z]+BSD|\[)'; \
	else echo "RESULT bsdnet: SKIP (needs roots/freebsd and roots/netbsd)"; fi

.PHONY: run run-rawsys run-plan9 run-9front run-bsdnet
