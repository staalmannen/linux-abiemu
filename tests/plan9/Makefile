# SPDX-License-Identifier: GPL-2.0
# Plan 9 a.out test programs, built with gcc and converted by elf2aout.py
CC ?= gcc
CFLAGS = -O1 -ffreestanding -fno-stack-protector -fno-pie -fno-builtin \
	 -fcf-protection=none -mno-red-zone -fno-asynchronous-unwind-tables \
	 -mgeneral-regs-only -Wall -Wno-unused-variable
LDFLAGS = -nostdlib -static -no-pie -Wl,--build-id=none \
	  -Wl,-T,../../scripts/plan9-aout.ld

PROGS = p9test p9net p9draw p9mem
all: $(PROGS)

%.elf: %.c sys.S p9lib.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $*.c sys.S

p9test: p9test.elf
	python3 ../../scripts/elf2aout.py $< $@
	chmod +x $@

p9draw: p9draw.elf
	python3 ../../scripts/elf2aout.py $< $@
	chmod +x $@

p9mem: p9mem.elf
	python3 ../../scripts/elf2aout.py $< $@
	chmod +x $@

p9net: p9net.elf
	python3 ../../scripts/elf2aout.py $< $@
	chmod +x $@

clean:
	rm -f $(PROGS) *.elf
	rm -rf arm64

# arm64 (make arm64): the same programs in arm64/, for an arm64 guest
CC64 ?= aarch64-linux-gnu-gcc
CFLAGS64 = -O1 -ffreestanding -fno-stack-protector -fno-pie -fno-builtin \
	 -fno-asynchronous-unwind-tables -mgeneral-regs-only -Wall \
	 -Wno-unused-variable
LDFLAGS64 = -nostdlib -static -no-pie -Wl,--build-id=none \
	  -Wl,-T,../../scripts/plan9-aout-arm64.ld

arm64: $(PROGS:%=arm64/%)

arm64/%: %.c sys-arm64.S p9lib.h
	@mkdir -p arm64
	$(CC64) $(CFLAGS64) $(LDFLAGS64) -o $@.elf $*.c sys-arm64.S
	python3 ../../scripts/elf2aout.py $@.elf $@
	chmod +x $@

