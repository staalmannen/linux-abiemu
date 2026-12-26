# SPDX-License-Identifier: GPL-2.0
obj-m += core/
obj-m += bsd/
obj-m += netbsd/
obj-m += openbsd/
# (not on mips: FreeBSD has no mips port since 14, and the Plan 9
# modules want 32-bit tasks there)
ifndef CONFIG_MIPS
obj-m += freebsd/
obj-m += plan9/
obj-m += p9net/
obj-m += p9draw/
endif
# (x86 only so far: its register files and frames are amd64/i386 ones)
obj-$(CONFIG_X86_64) += illumos/
