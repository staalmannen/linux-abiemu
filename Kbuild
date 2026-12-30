# SPDX-License-Identifier: GPL-2.0
obj-m += core/
obj-m += bsd/
obj-m += netbsd/
obj-m += openbsd/
# (not yet on sparc64)
ifndef CONFIG_SPARC64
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
