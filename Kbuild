# SPDX-License-Identifier: GPL-2.0
obj-m += core/
ifdef CONFIG_M68K
# m68k: Plan 9 (68020) only so far
obj-m += plan9/
obj-m += p9net/
obj-m += p9draw/
else
obj-m += bsd/
# (on ppc64 for their 32-bit powerpc programs: NetBSD has no 64-bit
# powerpc release, and OpenBSD's powerpc64 is little-endian)
obj-m += netbsd/
obj-m += openbsd/
# (not on sparc64 yet, nor on riscv64, for which 9front has no compiler)
ifeq ($(CONFIG_SPARC64)$(CONFIG_RISCV),)
obj-m += plan9/
obj-m += p9net/
obj-m += p9draw/
endif
# (not on mips or sparc64: FreeBSD has no mips port since 14, no
# sparc64 one since 13)
ifeq ($(CONFIG_MIPS)$(CONFIG_SPARC64),)
obj-m += freebsd/
endif
# (x86 only so far: its register files and frames are amd64/i386 ones)
obj-$(CONFIG_X86_64) += illumos/
obj-$(CONFIG_SPARC64) += illumos/
endif
