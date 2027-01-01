# SPDX-License-Identifier: GPL-2.0
#
# Programs linked against a BSD's own shared libraries (from the trees
# in ../roots), so that the real libc and thread library run.
CC ?= gcc
CFLAGS = -O1 -fno-stack-protector -fno-pie -fcf-protection=none -fno-builtin
ROOTS ?= ../roots
FB = $(ROOTS)/freebsd
NB = $(ROOTS)/netbsd
IL = $(ROOTS)/illumos
OM = $(ROOTS)/omnios

PROGS = $(if $(wildcard $(FB)/lib/libthr.so.3),pthreads-freebsd kqueue-freebsd pshared-freebsd robust-freebsd) \
	$(if $(wildcard $(NB)/usr/lib/libpthread.so.1),pthreads-netbsd pshared-netbsd) \
	$(if $(wildcard $(IL)/lib/amd64/libc.so.1),pthreads-illumos sockets-illumos doors-illumos procfs-illumos procctl-illumos pshared-illumos ports-illumos sigstop-illumos timers-illumos filelock-illumos) \
	$(if $(wildcard $(OM)/lib/libc.so.1),pthreads32-omnios sockets32-omnios doors32-omnios pshared32-omnios ports32-omnios sigstop32-omnios timers32-omnios filelock32-omnios) \
	$(if $(wildcard $(FB)/lib/libc.so.7),time-freebsd sysvipc-freebsd nosigpipe-freebsd) \
	$(if $(wildcard $(NB)/usr/lib/libc.so.12),time-netbsd sysvipc-netbsd nosigpipe-netbsd)

all: $(PROGS)

# arm64 builds against the arm64 roots (fetch-roots.sh bsdarm64), into
# arm64/ with the same names, for an arm64 guest (make arm64)
CC64 ?= aarch64-linux-gnu-gcc
LD64 ?= aarch64-linux-gnu-ld
CFLAGS64 = -O1 -fno-stack-protector -fno-pie -fno-builtin
FB64 = $(ROOTS)/bsdarm64/freebsd
NB64 = $(ROOTS)/bsdarm64/netbsd
OB64 = $(ROOTS)/bsdarm64/openbsd
PROGS64 = $(if $(wildcard $(FB64)/lib/libthr.so.3),arm64/pthreads-freebsd arm64/time-freebsd arm64/sysvipc-freebsd arm64/nosigpipe-freebsd arm64/kqueue-freebsd arm64/pshared-freebsd) \
	$(if $(wildcard $(NB64)/usr/lib/libpthread.so.1),arm64/pthreads-netbsd arm64/time-netbsd arm64/sysvipc-netbsd arm64/nosigpipe-netbsd arm64/pshared-netbsd) \
	$(if $(wildcard $(OB64)/usr/lib/libpthread.so.*),arm64/pthreads-openbsd arm64/time-openbsd arm64/sysvipc-openbsd)

arm64: $(PROGS64)

arm64/%-freebsd: %.c start-freebsd-arm64.S
	@mkdir -p arm64
	$(CC64) $(CFLAGS64) -DOS_FREEBSD -c $*.c -o $@.o
	$(CC64) -c start-freebsd-arm64.S -o arm64/start-freebsd.o
	$(LD64) -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   arm64/start-freebsd.o $@.o $(FB64)/lib/libthr.so.3 $(FB64)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

arm64/%-netbsd: %.c start-netbsd-arm64.S
	@mkdir -p arm64
	$(CC64) $(CFLAGS64) -DOS_NETBSD -c $*.c -o $@.o
	$(CC64) -c start-netbsd-arm64.S -o arm64/start-netbsd.o
	$(LD64) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv arm64/start-netbsd.o $@.o \
	   $(NB64)/usr/lib/libpthread.so.1 $(NB64)/usr/lib/libc.so.12

arm64/%-openbsd: %.c start-openbsd-arm64.S
	@mkdir -p arm64
	$(CC64) $(CFLAGS64) -DOS_OPENBSD -c $*.c -o $@.o
	$(CC64) -c start-openbsd-arm64.S -o arm64/start-openbsd.o
	$(LD64) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv arm64/start-openbsd.o $@.o \
	   $(wildcard $(OB64)/usr/lib/libpthread.so.*) $(wildcard $(OB64)/usr/lib/libc.so.*)

# little-endian 64-bit mips (n64) against the mips64el roots
# (fetch-roots.sh bsdmips64el), into mips64el/, for a mips64el guest
CCM64 ?= mips64el-linux-gnuabi64-gcc
LDM64 ?= mips64el-linux-gnuabi64-ld
CFLAGSM64 = -O1 -fno-stack-protector -fno-builtin -mabicalls -fpic -mno-shared
OBM64 = $(ROOTS)/bsdmips64el/openbsd
NBM64 = $(ROOTS)/bsdmips64el/netbsd
PROGSM64 = $(if $(wildcard $(OBM64)/usr/lib/libpthread.so.*),mips64el/pthreads-openbsd mips64el/time-openbsd mips64el/sysvipc-openbsd) \
	$(if $(wildcard $(NBM64)/usr/lib/libpthread.so.1),mips64el/pthreads-netbsd mips64el/time-netbsd mips64el/sysvipc-netbsd mips64el/nosigpipe-netbsd mips64el/pshared-netbsd)

mips64el: $(PROGSM64)

# NetBSD's mips64el userland is N32
mips64el/%-netbsd: %.c start-netbsd-n32.S
	@mkdir -p mips64el
	$(CCM64) -mabi=n32 $(subst -mno-shared,-mno-plt,$(CFLAGSM64)) -DOS_NETBSD -c $*.c -o $@.o
	$(CCM64) -mabi=n32 -c start-netbsd-n32.S -o mips64el/start-netbsd.o
	$(LDM64) -m elf32ltsmipn32 -o $@ -no-pie -e _start --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv mips64el/start-netbsd.o $@.o \
	   $(NBM64)/usr/lib/libpthread.so.1 $(NBM64)/usr/lib/libc.so.12

mips64el/%-openbsd: %.c start-openbsd-mips64.S
	@mkdir -p mips64el
	$(CCM64) $(CFLAGSM64) -DOS_OPENBSD -c $*.c -o $@.o
	$(CCM64) -c start-openbsd-mips64.S -o mips64el/start-openbsd.o
	$(LDM64) -o $@ -no-pie -e _start --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv mips64el/start-openbsd.o $@.o \
	   $(wildcard $(OBM64)/usr/lib/libpthread.so.*) $(wildcard $(OBM64)/usr/lib/libc.so.*)

# the same for big-endian 64-bit mips against the mips64 roots
# (fetch-roots.sh bsdmips64), into mips64/, for a big-endian guest
CCM64B ?= mips64-linux-gnuabi64-gcc
LDM64B ?= mips64-linux-gnuabi64-ld
OBM64B = $(ROOTS)/bsdmips64/openbsd
NBM64B = $(ROOTS)/bsdmips64/netbsd
PROGSM64B = $(if $(wildcard $(OBM64B)/usr/lib/libpthread.so.*),mips64/pthreads-openbsd mips64/time-openbsd mips64/sysvipc-openbsd) \
	$(if $(wildcard $(NBM64B)/usr/lib/libpthread.so.1),mips64/pthreads-netbsd mips64/time-netbsd mips64/sysvipc-netbsd mips64/nosigpipe-netbsd mips64/pshared-netbsd)

mips64: $(PROGSM64B)

mips64/%-netbsd: %.c start-netbsd-n32.S
	@mkdir -p mips64
	$(CCM64B) -mabi=n32 $(subst -mno-shared,-mno-plt,$(CFLAGSM64)) -DOS_NETBSD -c $*.c -o $@.o
	$(CCM64B) -mabi=n32 -c start-netbsd-n32.S -o mips64/start-netbsd.o
	$(LDM64B) -m elf32btsmipn32 -o $@ -no-pie -e _start --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv mips64/start-netbsd.o $@.o \
	   $(NBM64B)/usr/lib/libpthread.so.1 $(NBM64B)/usr/lib/libc.so.12

mips64/%-openbsd: %.c start-openbsd-mips64.S
	@mkdir -p mips64
	$(CCM64B) $(CFLAGSM64) -DOS_OPENBSD -c $*.c -o $@.o
	$(CCM64B) -c start-openbsd-mips64.S -o mips64/start-openbsd.o
	$(LDM64B) -o $@ -no-pie -e _start --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv mips64/start-openbsd.o $@.o \
	   $(wildcard $(OBM64B)/usr/lib/libpthread.so.*) $(wildcard $(OBM64B)/usr/lib/libc.so.*)

# big-endian powerpc64 (ELFv2) against the ppc64 root (fetch-roots.sh
# bsdppc64), into ppc64/, for a ppc64 guest
CCP64 ?= powerpc64-linux-gnu-gcc
LDP64 ?= powerpc64-linux-gnu-ld
CFLAGSP64 = -O1 -fno-stack-protector -fno-pie -fno-builtin -mabi=elfv2
FBP64 = $(ROOTS)/bsdppc64/freebsd
OBP64 = $(ROOTS)/bsdppc64/openbsd
PROGSP64 = $(if $(wildcard $(FBP64)/lib/libthr.so.3),$(foreach p,pthreads kqueue pshared robust time sysvipc nosigpipe,ppc64/$(p)-freebsd)) \
	   $(if $(wildcard $(OBP64)/usr/lib/libc.so.*),$(foreach p,pthreads time sysvipc,ppc64/$(p)-openbsd))

ppc64: $(PROGSP64)

ppc64/%-freebsd: %.c start-freebsd-ppc64.S
	@mkdir -p ppc64
	$(CCP64) $(CFLAGSP64) -DOS_FREEBSD -c $*.c -o $@.o
	$(CCP64) -mabi=elfv2 -c start-freebsd-ppc64.S -o ppc64/start-freebsd.o
	$(LDP64) -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   ppc64/start-freebsd.o $@.o $(FBP64)/lib/libthr.so.3 $(FBP64)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

ppc64/%-openbsd: %.c start-openbsd-ppc64.S
	@mkdir -p ppc64
	$(CCP64) $(CFLAGSP64) -DOS_OPENBSD -c $*.c -o $@.o
	$(CCP64) -mabi=elfv2 -c start-openbsd-ppc64.S -o ppc64/start-openbsd.o
	$(LDP64) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv ppc64/start-openbsd.o $@.o \
	   $(wildcard $(OBP64)/usr/lib/libpthread.so.*) $(wildcard $(OBP64)/usr/lib/libc.so.*)

# little-endian powerpc64 against the ppc64le root (fetch-roots.sh
# bsdppc64le), into ppc64le/, for a ppc64le guest
CCP64LE ?= powerpc64le-linux-gnu-gcc
LDP64LE ?= powerpc64le-linux-gnu-ld
FBP64LE = $(ROOTS)/bsdppc64le/freebsd
PROGSP64LE = $(if $(wildcard $(FBP64LE)/lib/libthr.so.3),$(foreach p,pthreads kqueue pshared robust time sysvipc nosigpipe,ppc64le/$(p)-freebsd))

ppc64le: $(PROGSP64LE)

ppc64le/%-freebsd: %.c start-freebsd-ppc64.S
	@mkdir -p ppc64le
	$(CCP64LE) $(CFLAGSP64) -DOS_FREEBSD -c $*.c -o $@.o
	$(CCP64LE) -c start-freebsd-ppc64.S -o ppc64le/start-freebsd.o
	$(LDP64LE) -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   ppc64le/start-freebsd.o $@.o $(FBP64LE)/lib/libthr.so.3 $(FBP64LE)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

# riscv64 against the riscv64 roots (fetch-roots.sh bsdriscv64), into
# riscv64/, for a riscv64 guest
CCR64 ?= riscv64-linux-gnu-gcc
LDR64 ?= riscv64-linux-gnu-ld
CFLAGSR64 = -O1 -fno-stack-protector -fno-pie -fno-builtin
FBR64 = $(ROOTS)/bsdriscv64/freebsd
OBR64 = $(ROOTS)/bsdriscv64/openbsd
NBR64 = $(ROOTS)/bsdriscv64/netbsd
PROGSR64 = $(if $(wildcard $(FBR64)/lib/libthr.so.3),$(foreach p,pthreads kqueue pshared robust time sysvipc nosigpipe,riscv64/$(p)-freebsd)) \
	$(if $(wildcard $(NBR64)/usr/lib/libpthread.so.1),riscv64/pthreads-netbsd riscv64/time-netbsd riscv64/sysvipc-netbsd riscv64/nosigpipe-netbsd riscv64/pshared-netbsd) \
	$(if $(wildcard $(OBR64)/usr/lib/libpthread.so.*),riscv64/pthreads-openbsd riscv64/time-openbsd riscv64/sysvipc-openbsd)

riscv64: $(PROGSR64)

riscv64/%-freebsd: %.c start-freebsd-riscv64.S
	@mkdir -p riscv64
	$(CCR64) $(CFLAGSR64) -DOS_FREEBSD -c $*.c -o $@.o
	$(CCR64) -c start-freebsd-riscv64.S -o riscv64/start-freebsd.o
	$(LDR64) -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   riscv64/start-freebsd.o $@.o $(FBR64)/lib/libthr.so.3 $(FBR64)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

riscv64/%-netbsd: %.c start-netbsd-riscv64.S
	@mkdir -p riscv64
	$(CCR64) $(CFLAGSR64) -DOS_NETBSD -c $*.c -o $@.o
	$(CCR64) -c start-netbsd-riscv64.S -o riscv64/start-netbsd.o
	$(LDR64) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv riscv64/start-netbsd.o $@.o \
	   $(NBR64)/usr/lib/libpthread.so.1 $(NBR64)/usr/lib/libc.so.12

riscv64/%-openbsd: %.c start-openbsd-riscv64.S
	@mkdir -p riscv64
	$(CCR64) $(CFLAGSR64) -DOS_OPENBSD -c $*.c -o $@.o
	$(CCR64) -c start-openbsd-riscv64.S -o riscv64/start-openbsd.o
	$(LDR64) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv riscv64/start-openbsd.o $@.o \
	   $(wildcard $(OBR64)/usr/lib/libpthread.so.*) $(wildcard $(OBR64)/usr/lib/libc.so.*)

# sparc64 against the sparc64 roots (fetch-roots.sh bsdsparc64), into
# sparc64/, for a sparc64 guest
CCS64 ?= sparc64-linux-gnu-gcc
LDS64 ?= sparc64-linux-gnu-ld
CFLAGSS64 = -O1 -fno-stack-protector -fno-pie -fno-pic -fno-builtin -mcmodel=medlow
OBS64 = $(ROOTS)/bsdsparc64/openbsd
NBS64 = $(ROOTS)/bsdsparc64/netbsd
PROGSS64 = $(if $(wildcard $(OBS64)/usr/lib/libpthread.so.*),sparc64/pthreads-openbsd sparc64/time-openbsd sparc64/sysvipc-openbsd) \
	$(if $(wildcard $(NBS64)/usr/lib/libpthread.so.1),sparc64/pthreads-netbsd sparc64/time-netbsd sparc64/sysvipc-netbsd sparc64/nosigpipe-netbsd sparc64/pshared-netbsd)

ILS64 = $(ROOTS)/illumossparc
PROGSS64 += $(if $(wildcard $(ILS64)/lib/sparcv9/libc.so.1),$(foreach p,pthreads sockets doors watch pshared ports sigstop timers filelock,sparc64/$(p)-illumos))
PROGSS64 += $(if $(wildcard $(ILS64)/lib/libc.so.1),$(foreach p,pthreads sockets doors watch pshared ports sigstop timers filelock,sparc64/$(p)32-illumos))
sparc64: $(PROGSS64)

# illumos sparcv9 (fetch-roots.sh roots illumossparc): ld.so.1 as the
# interpreter, OSABI Solaris
sparc64/%-illumos: %.c start-illumos-sparcv9.S
	@mkdir -p sparc64
	$(CCS64) $(CFLAGSS64) -DOS_ILLUMOS -c $*.c -o $@.o
	$(CCS64) -c start-illumos-sparcv9.S -o sparc64/start-illumos.o
	$(LDS64) -o $@ -no-pie -e _start --dynamic-linker=/usr/lib/sparcv9/ld.so.1 \
	   --hash-style=sysv -rpath-link=$(ILS64)/lib/sparcv9 --allow-shlib-undefined \
	   sparc64/start-illumos.o $@.o $(ILS64)/lib/sparcv9/libsocket.so.1 \
	   $(ILS64)/lib/sparcv9/libc.so.1
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

# ... and 32-bit (V8+) ones, against /lib
sparc64/%32-illumos: %.c start-illumos-sparc.S
	@mkdir -p sparc64
	$(CCS64) -m32 -mcpu=ultrasparc $(filter-out -mcmodel=%,$(CFLAGSS64)) -DOS_ILLUMOS -c $*.c -o $@.o
	$(CCS64) -m32 -mcpu=ultrasparc -c start-illumos-sparc.S -o sparc64/start-illumos32.o
	$(LDS64) -m elf32_sparc -o $@ -no-pie -e _start --dynamic-linker=/usr/lib/ld.so.1 \
	   --hash-style=sysv -rpath-link=$(ILS64)/lib --allow-shlib-undefined \
	   sparc64/start-illumos32.o $@.o $(ILS64)/lib/libsocket.so.1 \
	   $(ILS64)/lib/libc.so.1
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

sparc64/%-netbsd: %.c start-netbsd-sparc64.S
	@mkdir -p sparc64
	$(CCS64) $(CFLAGSS64) -DOS_NETBSD -c $*.c -o $@.o
	$(CCS64) -c start-netbsd-sparc64.S -o sparc64/start-netbsd.o
	$(LDS64) -o $@ -no-pie -e _start --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv sparc64/start-netbsd.o $@.o \
	   $(NBS64)/usr/lib/libpthread.so.1 $(NBS64)/usr/lib/libc.so.12

sparc64/%-openbsd: %.c start-openbsd-sparc64.S
	@mkdir -p sparc64
	$(CCS64) $(CFLAGSS64) -DOS_OPENBSD -c $*.c -o $@.o
	$(CCS64) -c start-openbsd-sparc64.S -o sparc64/start-openbsd.o
	$(LDS64) -o $@ -no-pie -e _start --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv sparc64/start-openbsd.o $@.o \
	   $(wildcard $(OBS64)/usr/lib/libpthread.so.*) $(wildcard $(OBS64)/usr/lib/libc.so.*)

# 32-bit powerpc against the bsdppc roots (fetch-roots.sh bsdppc), into
# ppc/, run as 32-bit tasks in a ppc64 guest (make ppc)
CCP32 ?= powerpc64-linux-gnu-gcc -m32
LDP32 ?= powerpc64-linux-gnu-ld -m elf32ppc
CFLAGSP32 = -O1 -fno-stack-protector -fno-pie -fno-builtin -msdata=none
NBP32 = $(ROOTS)/bsdppc/netbsd
OBP32 = $(ROOTS)/bsdppc/openbsd
PROGSP32 = $(if $(wildcard $(NBP32)/usr/lib/libpthread.so.1),ppc/pthreads-netbsd ppc/time-netbsd ppc/sysvipc-netbsd ppc/nosigpipe-netbsd ppc/pshared-netbsd) \
	$(if $(wildcard $(OBP32)/usr/lib/libpthread.so.*),ppc/pthreads-openbsd ppc/time-openbsd ppc/sysvipc-openbsd)

ppc: $(PROGSP32)

ppc/%-netbsd: %.c start-netbsd-ppc.S
	@mkdir -p ppc
	$(CCP32) $(CFLAGSP32) -DOS_NETBSD -c $*.c -o $@.o
	$(CCP32) -c start-netbsd-ppc.S -o ppc/start-netbsd.o
	$(LDP32) -o $@ -no-pie --secure-plt --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv ppc/start-netbsd.o $@.o \
	   $(NBP32)/usr/lib/libpthread.so.1 $(NBP32)/usr/lib/libc.so.12

ppc/%-openbsd: %.c start-openbsd-ppc.S
	@mkdir -p ppc
	$(CCP32) $(CFLAGSP32) -DOS_OPENBSD -c $*.c -o $@.o
	$(CCP32) -c start-openbsd-ppc.S -o ppc/start-openbsd.o
	$(LDP32) -o $@ -no-pie --secure-plt --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv ppc/start-openbsd.o $@.o \
	   $(wildcard $(OBP32)/usr/lib/libpthread.so.*) $(wildcard $(OBP32)/usr/lib/libc.so.*)

# 32-bit arm builds against the armv7 roots (fetch-roots.sh bsdarmv7),
# into armv7/, run as AArch32 tasks in an arm64 guest (make armv7)
CC32A ?= arm-linux-gnueabihf-gcc
LD32A ?= arm-linux-gnueabihf-ld
CFLAGS32A = -O1 -fno-stack-protector -fno-pie -fno-builtin -marm -march=armv7-a+fp -mfloat-abi=hard
FB32A = $(ROOTS)/bsdarmv7/freebsd
NB32A = $(ROOTS)/bsdarmv7/netbsd
OB32A = $(ROOTS)/bsdarmv7/openbsd
PROGS32A = $(if $(wildcard $(FB32A)/lib/libthr.so.3),armv7/pthreads-freebsd armv7/time-freebsd armv7/sysvipc-freebsd armv7/nosigpipe-freebsd armv7/kqueue-freebsd armv7/pshared-freebsd armv7/robust-freebsd) \
	$(if $(wildcard $(NB32A)/usr/lib/libpthread.so.1),armv7/pthreads-netbsd armv7/time-netbsd armv7/sysvipc-netbsd armv7/nosigpipe-netbsd armv7/pshared-netbsd) \
	$(if $(wildcard $(OB32A)/usr/lib/libpthread.so.*),armv7/pthreads-openbsd armv7/time-openbsd armv7/sysvipc-openbsd)

armv7: $(PROGS32A)

armv7/%-freebsd: %.c start-freebsd-armv7.S
	@mkdir -p armv7
	$(CC32A) $(CFLAGS32A) -DOS_FREEBSD -c $*.c -o $@.o
	$(CC32A) -c start-freebsd-armv7.S -o armv7/start-freebsd.o
	$(LD32A) -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 -rpath-link=$(FB32A)/lib \
	   armv7/start-freebsd.o $@.o $(FB32A)/lib/libthr.so.3 $(FB32A)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

armv7/%-netbsd: %.c start-netbsd-armv7.S
	@mkdir -p armv7
	$(CC32A) $(CFLAGS32A) -DOS_NETBSD -c $*.c -o $@.o
	$(CC32A) -c start-netbsd-armv7.S -o armv7/start-netbsd.o
	$(LD32A) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv armv7/start-netbsd.o $@.o \
	   $(NB32A)/usr/lib/libpthread.so.1 $(NB32A)/usr/lib/libc.so.12

armv7/%-openbsd: %.c start-openbsd-armv7.S
	@mkdir -p armv7
	$(CC32A) $(CFLAGS32A) -DOS_OPENBSD -c $*.c -o $@.o
	$(CC32A) -c start-openbsd-armv7.S -o armv7/start-openbsd.o
	$(LD32A) -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv armv7/start-openbsd.o $@.o \
	   $(wildcard $(OB32A)/usr/lib/libpthread.so.*) $(wildcard $(OB32A)/usr/lib/libc.so.*)

time-freebsd sysvipc-freebsd nosigpipe-freebsd: %-freebsd: %.c start-freebsd.S
	$(CC) $(CFLAGS) -DOS_FREEBSD -c $*.c -o $@.o
	$(CC) -c start-freebsd.S -o start-freebsd.o
	ld -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   start-freebsd.o $@.o $(FB)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

time-netbsd sysvipc-netbsd nosigpipe-netbsd: %-netbsd: %.c start-netbsd.S
	$(CC) $(CFLAGS) -DOS_NETBSD -c $*.c -o $@.o
	$(CC) -c start-netbsd.S -o start-netbsd.o
	ld -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv start-netbsd.o $@.o $(NB)/usr/lib/libc.so.12

# i386 builds against the i386 roots (fetch-roots.sh bsd386), into
# i386/, for the bsd386 suite (make i386)
B386 = $(ROOTS)/bsd386
CFLAGS386 = -m32 $(CFLAGS) -DOS_I386
PROGS386 = $(if $(wildcard $(B386)/freebsd/lib/libc.so.7),i386/time-freebsd i386/sysvipc-freebsd i386/nosigpipe-freebsd) \
	$(if $(wildcard $(B386)/netbsd/usr/lib/libc.so.12),i386/time-netbsd i386/sysvipc-netbsd i386/nosigpipe-netbsd) \
	$(if $(wildcard $(B386)/openbsd/usr/lib/libc.so.*),i386/time-openbsd i386/sysvipc-openbsd)

i386: $(PROGS386)

i386/%-freebsd: %.c start-freebsd386.S
	@mkdir -p i386
	$(CC) $(CFLAGS386) -DOS_FREEBSD -c $*.c -o $@.o
	$(CC) -m32 -c start-freebsd386.S -o i386/start-freebsd.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   i386/start-freebsd.o $@.o $(B386)/freebsd/lib/libthr.so.3 \
	   $(B386)/freebsd/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

i386/%-netbsd: %.c start-netbsd386.S
	@mkdir -p i386
	$(CC) $(CFLAGS386) -DOS_NETBSD -c $*.c -o $@.o
	$(CC) -m32 -c start-netbsd386.S -o i386/start-netbsd.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv i386/start-netbsd.o $@.o $(B386)/netbsd/usr/lib/libc.so.12

i386/%-openbsd: %.c start-openbsd386.S
	@mkdir -p i386
	$(CC) $(CFLAGS386) -DOS_OPENBSD -c $*.c -o $@.o
	$(CC) -m32 -c start-openbsd386.S -o i386/start-openbsd.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.so \
	   --hash-style=sysv i386/start-openbsd.o $@.o \
	   $(wildcard $(B386)/openbsd/usr/lib/libc.so.*)

pthreads-freebsd: pthreads.c start-freebsd.S
	$(CC) $(CFLAGS) -DOS_FREEBSD -c pthreads.c -o $@.o
	$(CC) -c start-freebsd.S -o start-freebsd.o
	ld -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   start-freebsd.o $@.o $(FB)/lib/libthr.so.3 $(FB)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

kqueue-freebsd: kqueue.c start-freebsd.S
	$(CC) $(CFLAGS) -DOS_FREEBSD -c kqueue.c -o $@.o
	$(CC) -c start-freebsd.S -o start-freebsd.o
	ld -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   start-freebsd.o $@.o $(FB)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

pshared-freebsd: pshared.c start-freebsd.S
	$(CC) $(CFLAGS) -DOS_FREEBSD -c pshared.c -o $@.o
	$(CC) -c start-freebsd.S -o start-freebsd.o
	ld -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   start-freebsd.o $@.o $(FB)/lib/libthr.so.3 $(FB)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

robust-freebsd: robust.c start-freebsd.S
	$(CC) $(CFLAGS) -DOS_FREEBSD -c robust.c -o $@.o
	$(CC) -c start-freebsd.S -o start-freebsd.o
	ld -o $@ -no-pie --dynamic-linker=/libexec/ld-elf.so.1 \
	   start-freebsd.o $@.o $(FB)/lib/libthr.so.3 $(FB)/lib/libc.so.7
	printf '\011' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

pshared-netbsd: pshared.c start-netbsd.S
	$(CC) $(CFLAGS) -DOS_NETBSD -c pshared.c -o $@.o
	$(CC) -c start-netbsd.S -o start-netbsd.o
	ld -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv start-netbsd.o $@.o \
	   $(NB)/usr/lib/libpthread.so.1 $(NB)/usr/lib/libc.so.12

pthreads-netbsd: pthreads.c start-netbsd.S
	$(CC) $(CFLAGS) -DOS_NETBSD -c pthreads.c -o $@.o
	$(CC) -c start-netbsd.S -o start-netbsd.o
	ld -o $@ -no-pie --dynamic-linker=/usr/libexec/ld.elf_so \
	   --hash-style=sysv start-netbsd.o $@.o \
	   $(NB)/usr/lib/libpthread.so.1 $(NB)/usr/lib/libc.so.12

# illumos: crt1.o from the tree, ld.so.1 as interpreter, OSABI Solaris
pthreads-illumos: pthreads.c
	$(CC) $(CFLAGS) -DOS_ILLUMOS -c pthreads.c -o $@.o
	ld -o $@ -no-pie --dynamic-linker=/usr/lib/amd64/ld.so.1 \
	   --hash-style=sysv $(IL)/usr/lib/amd64/crt1.o \
	   $(IL)/usr/lib/amd64/crti.o $@.o $(IL)/lib/amd64/libc.so.1 \
	   $(IL)/usr/lib/amd64/crtn.o
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

pshared-illumos ports-illumos sigstop-illumos timers-illumos filelock-illumos: %-illumos: %.c
	$(CC) $(CFLAGS) -DOS_ILLUMOS -c $*.c -o $@.o
	ld -o $@ -no-pie --dynamic-linker=/usr/lib/amd64/ld.so.1 \
	   --hash-style=sysv $(IL)/usr/lib/amd64/crt1.o \
	   $(IL)/usr/lib/amd64/crti.o $@.o $(IL)/lib/amd64/libc.so.1 \
	   $(IL)/usr/lib/amd64/crtn.o
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

pshared32-omnios ports32-omnios sigstop32-omnios timers32-omnios filelock32-omnios: %32-omnios: %.c start-illumos32.S
	$(CC) -m32 $(CFLAGS) -DOS_ILLUMOS -c $*.c -o $@.o
	$(CC) -m32 -c start-illumos32.S -o start-illumos32.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/usr/lib/ld.so.1 \
	   --hash-style=sysv start-illumos32.o $@.o $(OM)/lib/libc.so.1
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

# 32-bit (i386): against OmniOS's 32-bit libc, run in the OmniOS tree
pthreads32-omnios: pthreads.c start-illumos32.S
	$(CC) -m32 $(CFLAGS) -DOS_ILLUMOS -c pthreads.c -o $@.o
	$(CC) -m32 -c start-illumos32.S -o start-illumos32.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/usr/lib/ld.so.1 \
	   --hash-style=sysv start-illumos32.o $@.o $(OM)/lib/libc.so.1
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

sockets32-omnios: sockets.c start-illumos32.S
	$(CC) -m32 $(CFLAGS) -c sockets.c -o $@.o
	$(CC) -m32 -c start-illumos32.S -o start-illumos32.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/usr/lib/ld.so.1 \
	   --hash-style=sysv -rpath-link=$(OM)/lib --allow-shlib-undefined \
	   start-illumos32.o $@.o $(OM)/lib/libsocket.so.1 $(OM)/lib/libc.so.1
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

sockets-illumos: sockets.c
	$(CC) $(CFLAGS) -c sockets.c -o $@.o
	ld -o $@ -no-pie --dynamic-linker=/usr/lib/amd64/ld.so.1 \
	   --hash-style=sysv -rpath-link=$(IL)/lib/amd64 --allow-shlib-undefined $(IL)/usr/lib/amd64/crt1.o \
	   $(IL)/usr/lib/amd64/crti.o $@.o $(IL)/lib/amd64/libsocket.so.1 \
	   $(IL)/lib/amd64/libc.so.1 $(IL)/usr/lib/amd64/crtn.o
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

doors32-omnios: doors.c start-illumos32.S
	$(CC) -m32 $(CFLAGS) -c doors.c -o $@.o
	$(CC) -m32 -c start-illumos32.S -o start-illumos32.o
	ld -m elf_i386 -o $@ -no-pie --dynamic-linker=/usr/lib/ld.so.1 \
	   --hash-style=sysv start-illumos32.o $@.o $(OM)/lib/libc.so.1
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

doors-illumos: doors.c
	$(CC) $(CFLAGS) -c doors.c -o $@.o
	ld -o $@ -no-pie --dynamic-linker=/usr/lib/amd64/ld.so.1 \
	   --hash-style=sysv $(IL)/usr/lib/amd64/crt1.o \
	   $(IL)/usr/lib/amd64/crti.o $@.o $(IL)/lib/amd64/libc.so.1 \
	   $(IL)/usr/lib/amd64/crtn.o
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

procfs-illumos: procfs.c
	$(CC) $(CFLAGS) -c procfs.c -o $@.o
	ld -o $@ -no-pie --dynamic-linker=/usr/lib/amd64/ld.so.1 \
	   --hash-style=sysv -rpath-link=$(IL)/lib/amd64 \
	   -rpath-link=$(IL)/usr/lib/amd64 --allow-shlib-undefined \
	   $(IL)/usr/lib/amd64/crt1.o $(IL)/usr/lib/amd64/crti.o $@.o \
	   $(IL)/lib/amd64/libproc.so.1 $(IL)/lib/amd64/libc.so.1 \
	   $(IL)/usr/lib/amd64/crtn.o
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

procctl-illumos: procctl.c
	$(CC) $(CFLAGS) -c procctl.c -o $@.o
	ld -o $@ -no-pie --dynamic-linker=/usr/lib/amd64/ld.so.1 \
	   --hash-style=sysv -rpath-link=$(IL)/lib/amd64 \
	   -rpath-link=$(IL)/usr/lib/amd64 --allow-shlib-undefined \
	   $(IL)/usr/lib/amd64/crt1.o $(IL)/usr/lib/amd64/crti.o $@.o \
	   $(IL)/lib/amd64/libproc.so.1 $(IL)/lib/amd64/libc.so.1 \
	   $(IL)/usr/lib/amd64/crtn.o
	printf '\006' | dd of=$@ bs=1 seek=7 conv=notrunc status=none

clean:
	rm -f procctl-illumos procctl-illumos.o pthreads-freebsd pthreads-netbsd pthreads-illumos sockets-illumos sockets-illumos.o doors-illumos doors-illumos.o procfs-illumos procfs-illumos.o pthreads-freebsd.o \
	      pthreads-netbsd.o pthreads-illumos.o start-freebsd.o start-netbsd.o
	rm -rf arm64 i386 ppc64le
.PHONY: riscv64 ppc64le i386 all clean
