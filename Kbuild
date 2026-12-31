# SPDX-License-Identifier: GPL-2.0
obj-m += core/
ifdef CONFIG_M68K
# m68k: Plan 9 (68020) only so far
obj-m += plan9/
obj-m += p9net/
obj-m += p9draw/
else
obj-m += bsd/
# (NetBSD on ppc64 for its 32-bit powerpc programs: it has no 64-bit
# powerpc release; OpenBSD for those and its big-endian powerpc64 ones)
obj-m += netbsd/
obj-m += openbsd/
# (not on sparc64 yet, nor on little-endian ppc64: 9front's power and
# power64 programs are big-endian; on riscv64 the programs are APExp's)
ifeq ($(CONFIG_SPARC64)$(and $(CONFIG_PPC64),$(CONFIG_CPU_LITTLE_ENDIAN)),)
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
