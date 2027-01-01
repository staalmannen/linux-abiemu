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

run: run-rawsys run-plan9 run-9front run-9front386 run-bsdnet run-threads run-omnios run-bsd386 $(SUITES:%=run-%)

# Freestanding raw system call programs, one per OS; no roots needed.
run-rawsys:
	@$(MAKE) -s -C rawsys
	@./run-qemu.sh rawsys/guest.sh rawsys/rawsys-* rawsys/rawsys32-* | grep -a -E '^(RESULT|not ok)'

run-%:
	@if [ -d roots/$*/bin ]; then \
		./run-qemu.sh -r $*=roots/$* $*/guest.sh guest-common.sh \
			workload.sh expected.txt | grep -a -E '^(RESULT|MISSING|\[)'; \
	else echo "RESULT $*: SKIP (no roots/$*)"; fi

# Plan 9 a.out programs built with gcc + elf2aout.py
run-plan9:
	@$(MAKE) -s -C plan9
	@APPEND=vga=0x318 ./run-qemu.sh plan9/guest.sh plan9/p9test plan9/p9net plan9/p9draw plan9/p9mem | grep -a -E '^(RESULT|not ok)'

# 9front's own binaries; needs Linux's 9P modules for ramfs
run-9front:
	@$(MAKE) -s -C tools
	@if [ -d roots/9front/bin ]; then \
		KMODS="netfs 9pnet 9pnet_fd 9p chacha chacha20poly1305" APPEND=vga=0x318 ./run-qemu.sh \
			-r 9front=roots/9front 9front/guest.sh 9front/workload.rc \
			9front/expected.txt ../scripts/abiemu-chroot tools/uiput tools/peek tools/ptyrun | \
			grep -a -E '^(RESULT|MISSING|\[)'; \
	else echo "RESULT 9front: SKIP (no roots/9front)"; fi

# 386 Plan 9 programs, built in the guest by 9front's compilers
run-9front386:
	@if [ -x roots/9front386/amd64/bin/8c ]; then \
		./run-qemu.sh -t 1800 -r 9front386=roots/9front386 9front386/guest.sh \
			9front386/build.rc 9front386/t386.c ../scripts/abiemu-chroot | \
			grep -a -E '^(RESULT|not ok|\[)'; \
	else echo "RESULT 9front386: SKIP (no roots/9front386)"; fi

# OmniOS's own process tools (ptools, truss, mdb) on illumos /proc
run-omnios:
	@if [ -x roots/omnios/usr/bin/ksh93 ]; then \
		./run-qemu.sh -r omnios=roots/omnios omnios/guest.sh \
			omnios/workload.ksh ../scripts/abiemu-chroot | \
			grep -a -E '^(RESULT|not ok|# |\[)'; \
	else echo "RESULT omnios: SKIP (no roots/omnios)"; fi

# The BSD workload on the i386 roots (fetch-roots.sh roots bsd386)
run-bsd386:
	@if [ -d roots/bsd386 ]; then \
		$(MAKE) -s -C xlink i386 >/dev/null; \
		./run-qemu.sh $(foreach o,freebsd netbsd openbsd,$(if $(wildcard roots/bsd386/$(o)/bin/sh),-r $(o)=roots/bsd386/$(o))) \
			bsd386/guest.sh workload.sh expected.txt ../scripts/abiemu-chroot \
			$$(ls xlink/i386/time-*bsd xlink/i386/sysvipc-*bsd xlink/i386/nosigpipe-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT|MISSING|\[)'; \
	else echo "RESULT bsd386: SKIP (no roots/bsd386)"; fi

# arm64: the BSD workload and the threads tests on the arm64 roots
# (fetch-roots.sh roots bsdarm64), in qemu-system-aarch64.  Not part of
# "run"; needs an arm64 kernel and its modules, an arm64 busybox and the
# modules built with ../scripts/cross-build.sh:
#   make run-arm64 KVER=... KERNEL=vmlinuz KMODDIR=.../lib/modules/KVER \
#	BUSYBOX=arm64/busybox MODTOP=build-arm64
# (the BSD roots in roots/bsdarm64, Plan 9 test programs, and 9front arm64
# programs built in roots/9front386 by an x86 guest first)
run-arm64:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT arm64: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdarm64 ]; then echo "RESULT arm64: SKIP (no roots/bsdarm64)"; \
	else \
		ROOTS="$(foreach o,freebsd netbsd openbsd,$(if $(wildcard roots/bsdarm64/$(o)/bin/sh),-r $(o)=roots/bsdarm64/$(o)))"; \
		ARCH=arm64 ./run-qemu.sh $$ROOTS bsdarm64/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink arm64 >/dev/null; \
		ARCH=arm64 ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/arm64/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@# 32-bit arm BSDs as AArch32 tasks (fetch-roots.sh roots bsdarmv7)
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ ! -d roots/bsdarmv7 ]; then echo "RESULT armv7: SKIP (no roots/bsdarmv7)"; \
	else \
		ROOTS="$(foreach o,freebsd netbsd openbsd,$(if $(wildcard roots/bsdarmv7/$(o)/bin/sh),-r $(o)=roots/bsdarmv7/$(o)))"; \
		ARCH=arm64 ./run-qemu.sh $$ROOTS bsdarmv7/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink armv7 >/dev/null; \
		ARCH=arm64 ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/armv7/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@if [ -n "$(MODTOP)" ]; then \
		$(MAKE) -s -C plan9 arm64 >/dev/null && \
		ARCH=arm64 ./run-qemu.sh plan9/guest.sh plan9/arm64/p9test plan9/arm64/p9net \
			plan9/arm64/p9draw plan9/arm64/p9mem | grep -a -E '^RESULT'; \
	fi
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ -x roots/9front386/amd64/bin/5c ]; then \
		sh 9frontcross/run.sh arm64; sh 9frontcross/run.sh arm; \
	else echo "RESULT 9frontarm64: SKIP (no 7c, 5c in roots/9front386)"; fi

# mips64el: the BSD workload and the threads test on the mips64el roots
# (fetch-roots.sh roots bsdmips64el), in qemu-system-mips64el (Malta).
# Not part of "run"; needs a 64-bit little-endian Malta kernel (KERNEL,
# a vmlinux) with MIPS32_O32/N32, a static mips64el busybox and the
# modules built with ../scripts/cross-build.sh OUT KDIR mips
# mips64el-linux-gnuabi64-:
#   make run-mips64el KERNEL=vmlinux BUSYBOX=mips/busybox MODTOP=build-mips
run-mips64el:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT mips64el: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdmips64el ]; then echo "RESULT mips64el: SKIP (no roots/bsdmips64el)"; \
	else \
		ROOTS="$(foreach o,netbsd openbsd,$(if $(wildcard roots/bsdmips64el/$(o)/bin/sh),-r $(o)=roots/bsdmips64el/$(o)))"; \
		ARCH=mips64el ./run-qemu.sh $$ROOTS bsdmips64el/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink mips64el >/dev/null; \
		ARCH=mips64el ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/mips64el/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@# Plan 9 spim programs as o32 tasks, built in an x86 guest first
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ -x roots/9front386/amd64/bin/vc ]; then sh 9frontcross/run.sh spim; \
	else echo "RESULT 9frontspim: SKIP (no vc in roots/9front386)"; fi

# mips64: the same on a big-endian 64-bit Malta kernel (CPU_BIG_ENDIAN,
# otherwise as above), the big-endian roots (fetch-roots.sh roots
# bsdmips64: NetBSD evbmips-mips64eb, OpenBSD octeon), a mips64 busybox
# and modules built with mips64-linux-gnuabi64-; Plan 9's (big-endian)
# mips programs instead of spim ones:
#   make run-mips64 KERNEL=vmlinux BUSYBOX=mips64/busybox MODTOP=build-mips64
run-mips64:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT mips64: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdmips64 ]; then echo "RESULT mips64: SKIP (no roots/bsdmips64)"; \
	else \
		ROOTS="$(foreach o,netbsd openbsd,$(if $(wildcard roots/bsdmips64/$(o)/bin/sh),-r $(o)=roots/bsdmips64/$(o)))"; \
		ARCH=mips64 ./run-qemu.sh $$ROOTS bsdmips64el/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink mips64 >/dev/null; \
		ARCH=mips64 ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/mips64/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ -d roots/9front386/mips/include ]; then ARCH=mips64 sh 9frontcross/run.sh mips; \
	else echo "RESULT 9frontmips: SKIP (no mips in roots/9front386)"; fi

# sparc64: the BSD workload and the threads tests on the sparc64 roots
# (fetch-roots.sh roots bsdsparc64: NetBSD and OpenBSD sparc64; illumossparc:
# Tribblix's sparcv9 and V8+ programs) in
# qemu-system-sparc64 (sun4u), with a sparc64 kernel, a static sparc64
# busybox and modules built with sparc64-linux-gnu-:
#   make run-sparc64 KERNEL=vmlinux BUSYBOX=sparc/busybox MODTOP=build-sparc
run-sparc64:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT sparc64: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdsparc64 ]; then echo "RESULT sparc64: SKIP (no roots/bsdsparc64)"; \
	else \
		ROOTS="$(foreach o,netbsd openbsd,$(if $(wildcard roots/bsdsparc64/$(o)/bin/sh),-r $(o)=roots/bsdsparc64/$(o)))"; \
		ARCH=sparc64 ./run-qemu.sh $$ROOTS bsdsparc64/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink sparc64 >/dev/null; \
		ARCH=sparc64 ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/sparc64/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@if [ -n "$(MODTOP)" ] && [ -d roots/illumossparc/lib/sparcv9 ]; then \
		$(MAKE) -s -C xlink sparc64 >/dev/null; \
		ARCH=sparc64 ./run-qemu.sh -r illumossparc=roots/illumossparc illumossparc/guest.sh \
			$$(ls xlink/sparc64/watch*-illumos 2>/dev/null) | \
			grep -a -E '^(RESULT|not ok|# |\[)'; \
		ARCH=sparc64 ./run-qemu.sh -r illumos=roots/illumossparc xlink/guest.sh \
			$$(ls xlink/sparc64/*-illumos 2>/dev/null) | grep -a -E '^(RESULT [a-z0-9]+-|\[)'; \
	else echo "RESULT illumossparc: SKIP (no MODTOP or roots/illumossparc)"; fi

# ppc64: the BSD workload and the threads tests on FreeBSD and OpenBSD
# powerpc64 (fetch-roots.sh roots bsdppc64) in qemu-system-ppc64
# (pseries, a big-endian ELFv2 kernel), with a static ppc64 busybox and
# modules built with powerpc64-linux-gnu-:
#   make run-ppc64 KERNEL=vmlinux BUSYBOX=ppc/busybox MODTOP=build-ppc
run-ppc64:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT ppc64: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdppc64 ]; then echo "RESULT ppc64: SKIP (no roots/bsdppc64)"; \
	else \
		ROOTS="$(foreach o,freebsd openbsd,$(if $(wildcard roots/bsdppc64/$(o)/bin/sh),-r $(o)=roots/bsdppc64/$(o)))"; \
		ARCH=ppc64 ./run-qemu.sh $$ROOTS bsdppc64/guest.sh \
			workload.sh expected.txt ../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink ppc64 >/dev/null; \
		ARCH=ppc64 ./run-qemu.sh $$ROOTS xlink/guest.sh \
			$$(ls xlink/ppc64/*-*bsd 2>/dev/null) | grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@# 32-bit powerpc NetBSD and OpenBSD (fetch-roots.sh roots bsdppc)
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ ! -d roots/bsdppc ]; then echo "RESULT ppc: SKIP (no roots/bsdppc)"; \
	else \
		ROOTS="$(foreach o,netbsd openbsd,$(if $(wildcard roots/bsdppc/$(o)/bin/sh),-r $(o)=roots/bsdppc/$(o)))"; \
		ARCH=ppc64 ./run-qemu.sh $$ROOTS bsdppc/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink ppc >/dev/null; \
		ARCH=ppc64 ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/ppc/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ -x roots/9front386/amd64/bin/9c ]; then sh 9frontcross/run.sh power64; \
	else echo "RESULT 9frontpower64: SKIP (no power64 in roots/9front386)"; fi
	@if [ -z "$(MODTOP)" ]; then :; \
	elif [ -x roots/9front386/amd64/bin/qc ]; then sh 9frontcross/run.sh power; \
	else echo "RESULT 9frontpower: SKIP (no power in roots/9front386)"; fi

# ppc64le: the BSD workload and the threads tests on FreeBSD powerpc64le
# (fetch-roots.sh roots bsdppc64le) in qemu-system-ppc64 (pseries, a
# little-endian kernel), with a static ppc64le busybox and modules built
# with powerpc64le-linux-gnu-:
#   make run-ppc64le KERNEL=vmlinux BUSYBOX=ppcle/busybox MODTOP=build-ppcle
run-ppc64le:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT ppc64le: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdppc64le/freebsd/bin ]; then echo "RESULT ppc64le: SKIP (no roots/bsdppc64le)"; \
	else \
		ARCH=ppc64le ./run-qemu.sh -r freebsd=roots/bsdppc64le/freebsd bsdppc64/guest.sh \
			workload.sh expected.txt ../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink ppc64le >/dev/null; \
		ARCH=ppc64le ./run-qemu.sh -r freebsd=roots/bsdppc64le/freebsd xlink/guest.sh \
			$$(ls xlink/ppc64le/*-freebsd 2>/dev/null) | grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi

# riscv64: the BSD workload and the threads tests on FreeBSD, NetBSD and
# OpenBSD riscv64 (fetch-roots.sh roots bsdriscv64) in qemu-system-riscv64
# (virt), with a static riscv64 busybox and modules built with
# riscv64-linux-gnu-:
#   make run-riscv64 KERNEL=Image BUSYBOX=riscv64/busybox MODTOP=build-riscv64
run-riscv64:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT riscv64: SKIP (no MODTOP)"; \
	elif [ ! -d roots/bsdriscv64 ]; then echo "RESULT riscv64: SKIP (no roots/bsdriscv64)"; \
	else \
		ROOTS="$(foreach o,freebsd netbsd openbsd,$(if $(wildcard roots/bsdriscv64/$(o)/bin/sh),-r $(o)=roots/bsdriscv64/$(o)))"; \
		ARCH=riscv64 ./run-qemu.sh $$ROOTS bsdriscv64/guest.sh workload.sh expected.txt \
			../scripts/abiemu-chroot | grep -a -E '^(RESULT|MISSING|\[)'; \
		$(MAKE) -s -C xlink riscv64 >/dev/null; \
		ARCH=riscv64 ./run-qemu.sh $$ROOTS xlink/guest.sh $$(ls xlink/riscv64/*-*bsd 2>/dev/null) | \
			grep -a -E '^(RESULT [a-z0-9]+-|counter|\[)'; \
	fi

# m68k: Plan 9 68020 programs (2c/2l, cross-built in the x86 guest) in
# qemu-system-m68k (virt, a 68040), with a static m68k busybox and the
# modules built with m68k-linux-gnu- (only core and the Plan 9 ones):
#   make run-m68k KERNEL=vmlinux BUSYBOX=m68k/busybox MODTOP=build-m68k
run-m68k:
	@if [ -z "$(MODTOP)" ]; then echo "RESULT 9front68020: SKIP (no MODTOP)"; \
	elif [ -x roots/9front386/amd64/bin/2c ]; then sh 9frontcross/run.sh 68020; \
	else echo "RESULT 9front68020: SKIP (no 2c in roots/9front386)"; fi

# BSD networking between the FreeBSD and NetBSD roots
run-bsdnet:
	@if [ -d roots/freebsd/bin ] && [ -e roots/netbsd/usr/bin/nc ]; then \
		./run-qemu.sh -r freebsd=roots/freebsd -r netbsd=roots/netbsd \
			bsdnet/guest.sh | grep -a -E '^(RESULT|[A-Za-z]+BSD|\[)'; \
	else echo "RESULT bsdnet: SKIP (needs roots/freebsd and roots/netbsd)"; fi

# POSIX threads (and illumos sockets) with each system's own libraries
XL_PROGS = xlink/pthreads-freebsd xlink/pthreads32-omnios xlink/sockets32-omnios xlink/doors32-omnios xlink/kqueue-freebsd xlink/pshared-freebsd \
	xlink/robust-freebsd xlink/time-freebsd xlink/time-netbsd \
	xlink/sysvipc-freebsd xlink/sysvipc-netbsd xlink/nosigpipe-freebsd xlink/nosigpipe-netbsd \
	xlink/pthreads-netbsd xlink/pshared-netbsd xlink/pthreads-illumos xlink/pshared-illumos xlink/pshared32-omnios xlink/ports-illumos xlink/ports32-omnios xlink/sigstop-illumos xlink/sigstop32-omnios xlink/timers-illumos xlink/timers32-omnios xlink/filelock-illumos xlink/filelock32-omnios \
	xlink/sockets-illumos xlink/doors-illumos xlink/procfs-illumos \
	xlink/procctl-illumos
run-threads:
	@$(MAKE) -s -C xlink
	@if [ -n "$$(ls $(XL_PROGS) 2>/dev/null)" ]; then \
		./run-qemu.sh $$(for r in freebsd netbsd illumos omnios; do \
			[ -d roots/$$r/lib ] && echo -r $$r=roots/$$r; done) \
			xlink/guest.sh $$(ls $(XL_PROGS) 2>/dev/null) | \
			grep -a -E '^(RESULT|counter|\[)'; \
	else echo "RESULT threads: SKIP (needs roots/freebsd, netbsd or illumos)"; fi

.PHONY: run-mips64el run-mips64 run-sparc64 run-ppc64 run-ppc64le run-riscv64 run-m68k run run-rawsys run-plan9 run-9front run-9front386 run-bsdnet run-threads run-omnios
