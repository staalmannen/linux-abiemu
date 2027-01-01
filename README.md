# linux-abiemu

Run binaries of other Unix and Unix-like systems on a stock Linux kernel,
the way FreeBSD and NetBSD run Linux binaries.

This started as a revival of [linux-abi][1] (itself the successor of iBCS).
That 2.6-era code hooked into exec domains and the `lcall7` gate, and both
are long gone. It has been rewritten from scratch as loadable modules for
current kernels (developed and tested on 6.17) that need **no kernel
patches**. The old tree is in the git history (`legacy/` up to commit
ef138b1).

The modules work the same on every Linux architecture they are built
for. Each personality runs the programs of the architectures below, on
a Linux kernel of the same family (32-bit programs on a 64-bit kernel,
as Linux runs its own compat tasks):

| module            | runs                                   | programs (Linux kernel)                         |
|-------------------|----------------------------------------|-------------------------------------------------|
| `abiemu.ko`       | core: interception, exec, signals      | x86-64, arm64, mips64 (both byte orders), sparc64, ppc64 (both byte orders), riscv64, m68k |
| `abi_bsd.ko`      | code shared by the BSDs                |                                                 |
| `abi_freebsd.ko`  | FreeBSD ELF                            | amd64, i386 (x86-64); arm64, armv7 (arm64); powerpc64 (ppc64); powerpc64le (ppc64le); riscv64 |
| `abi_netbsd.ko`   | NetBSD ELF                             | amd64, i386 (x86-64); arm64, armv7 (arm64); evbmips N32 (mips64, mips64el); sparc64; evbppc (ppc64); riscv64 |
| `abi_openbsd.ko`  | OpenBSD ELF                            | amd64, i386 (x86-64); arm64, armv7 (arm64); loongson, octeon (mips64el, mips64); sparc64; powerpc64, macppc (ppc64); riscv64 |
| `abi_illumos.ko`  | illumos ELF (OmniOS, SmartOS, Tribblix…) | amd64, i386 (x86-64); sparcv9, V8+ (sparc64)  |
| `abi_plan9.ko`    | Plan 9 (9front) a.out                  | amd64, 386 (x86-64); arm64, arm (arm64); spim, mips (mips64el, mips64); power64, power (ppc64); 68020 (m68k); riscv64 (compiled with APExp) |
| `abi_p9net.ko`    | Plan 9 `/net` (`cs`, `tcp`, `udp`)     | with `abi_plan9.ko` (tested on x86-64 and arm64) |
| `abi_p9draw.ko`   | Plan 9 `/dev/draw`, `/dev/mouse`, `/dev/cursor`, keyboard `/dev/cons` | the same; output on the Linux frame buffer |

What has been run, on each:

* FreeBSD (14.3 to 14.5): the base system's `sh`, `ls`, `cp`, `dd`,
  `fetch`, `bsdtar`, `pwait`; libthr, kqueue.
* NetBSD (10.1, 10.2): `sh`, `ls`, `df`, `httpd`, `ftp`, `nc`, `xz -T2`,
  `tail -F`; libpthread, kqueue.
* OpenBSD (7.x): the base system's commands, with its own `ld.so` and
  libc; libpthread, kqueue; raw system call tests.
* illumos: the real `ld.so.1`, `libc`, `libsocket` and `libproc`:
  pthreads, TCP/UDP/IPv6, fd passing, doors, `/proc` with `ps`, the
  p-tools, `truss` and `mdb` (breakpoints and watchpoints).
* Plan 9: 9front's own `rc`, coreutils, `mk`, the compilers, `ramfs`,
  `ps`, `kill`, `ns`, `clock`, `colors`, `acme` (typing works);
  dial/announce/listen through `/net`; the draw(3) protocol.

Real FreeBSD and NetBSD userlands pass the same shell workload: pipes, file
operations, symlinks, traps and signal handlers, job control, `wait`
statuses and here-documents. They also talk to each other over TCP
(NetBSD's `httpd` serving FreeBSD's `fetch`), and their own thread
libraries (FreeBSD libthr, NetBSD libpthread) run multithreaded programs.
illumos programs run with the system's own dynamic linker and libraries,
and OmniOS's own commands run in a chroot of OmniOS packages: `ksh93`,
`ps`, the process tools (`pstack`, `pmap`, `pargs`, `pcred`, `psig`,
`ptree`, `pwdx`, `pfiles`, ...), `truss` and `mdb`. OpenBSD's own
dynamically linked commands run from its i386 base set (see below); on
amd64, OpenBSD is exercised by the freestanding test programs in
`tests/rawsys`. The i386 userlands of FreeBSD, NetBSD and OpenBSD run
the same shell workload as the amd64 FreeBSD and NetBSD roots.

9front runs from the root archive of [nativix][7]: `rc`, the usual tools,
`mk`, `ramfs` mounted over 9P, and graphical programs on `/dev/draw`:

| `clock` | `colors` | `acme` |
|---|---|---|
| ![clock](docs/9front-clock.png) | ![colors](docs/9front-colors.png) | ![acme](docs/9front-acme.png) |

The Plan 9 support follows [Glendix][6] (Plan 9 user space on Linux
2.6/i386), but runs as modules on an unmodified kernel. It adds what Glendix
left unfinished: notes, `await` messages, name spaces, 9P mounts, a working
`/net` and `/dev/draw`.

![frame buffer after the /dev/draw test](docs/p9draw-screen.png)

*The Linux frame buffer after a Plan 9 program drew on it through
`/dev/draw`.*

## Building

You need the headers of the kernel you want to run (`linux-headers-$(uname -r)`
on Debian/Ubuntu). The kernel needs `CONFIG_HAVE_SYSCALL_TRACEPOINTS`
(every distribution kernel has it). x86_64 runs every personality; arm64
runs FreeBSD, NetBSD, OpenBSD and Plan 9 (see
[Architectures](#architectures)).

```
make                        # against the running kernel
make KVER=6.17.0-42-generic # or another installed one
make KDIR=/path/to/linux    # or a kernel build tree
sudo make modules_install
```

To build for another architecture next to a native build, in a separate
directory (the target's kernel build tree, and a cross compiler):

```
scripts/cross-build.sh build-arm64 /path/to/arm64/linux-headers arm64 aarch64-linux-gnu-
```

### DKMS and Arch Linux

`dkms.conf` lets DKMS rebuild the modules for every installed kernel and
after each kernel upgrade (x86-64 and arm64, Linux 6.12 or later; on
arm64 without the illumos module).
`packaging/arch/PKGBUILD` is a `-git` package for the AUR that
installs the sources to `/usr/src/linux-abiemu-<version>` for DKMS,
`abiemu-chroot` to `/usr/bin`, and the root-fetching scripts to
`/usr/share/linux-abiemu/scripts`:

```
cd packaging/arch && makepkg -si
```

Install the headers of each kernel you use (`linux-headers`,
`linux-lts-headers`, ...). Without a build tree next to it,
`abiemu-chroot` loads the installed modules with `modprobe`.

## Running a foreign system in a chroot

```
scripts/fetch-roots.sh /srv/roots      # FreeBSD 14.3, NetBSD 10.1, 9front, OmniOS
sudo scripts/abiemu-chroot freebsd /srv/roots/freebsd
sudo scripts/abiemu-chroot netbsd /srv/roots/netbsd /bin/ls -l /
sudo scripts/abiemu-chroot plan9 /srv/roots/9front     # rc
sudo scripts/abiemu-chroot illumos /srv/roots/omnios /usr/bin/ksh93
scripts/fetch-roots.sh /srv/roots bsd386    # i386 FreeBSD, NetBSD and OpenBSD
sudo scripts/abiemu-chroot openbsd /srv/roots/bsd386/openbsd
scripts/fetch-roots.sh /srv/roots bsdarmv7  # armv7 FreeBSD, NetBSD and OpenBSD (on arm64)
scripts/fetch-roots.sh /srv/roots bsdmips64el  # mips64el NetBSD and OpenBSD
scripts/fetch-roots.sh /srv/roots bsdmips64    # big-endian mips64 NetBSD and OpenBSD
scripts/fetch-roots.sh /srv/roots bsdsparc64   # sparc64 NetBSD and OpenBSD
scripts/fetch-roots.sh /srv/roots illumossparc # illumos SPARC (Tribblix packages)
scripts/fetch-roots.sh /srv/roots bsdppc64     # FreeBSD and OpenBSD powerpc64 (big-endian)
scripts/fetch-roots.sh /srv/roots bsdppc64le   # FreeBSD powerpc64le
scripts/fetch-roots.sh /srv/roots bsdppc       # 32-bit powerpc NetBSD and OpenBSD
scripts/fetch-roots.sh /srv/roots bsdriscv64   # riscv64 FreeBSD, NetBSD and OpenBSD
```

For BSD and illumos roots, `abiemu-chroot` also gives `/dev/fd` and
`/dev/stdin`, `/dev/stdout` and `/dev/stderr` (through a Linux procfs
mounted at `/dev/.lxproc`). OpenBSD's base set ships `/usr/libexec/ld.so`
without an execute bit, which Linux needs on a dynamic linker;
`abiemu-chroot` adds one and says so.

The OmniOS tree (`scripts/fetch-omnios.py`, which `fetch-roots.sh` runs)
is a set of packages from pkg.omnios.org rather than an installed
system, with their 32-bit and 64-bit files (`-6` leaves the 32-bit ones
out): many of OmniOS's own `/usr/bin` commands (`cat`, `ls`, `grep`,
`tar`) are 32-bit only. For illumos, `abiemu-chroot` also mounts the
binary `/proc` and puts an `/etc/mnttab` made from Linux's mounts in
place, with the device numbers that `statvfs` reports.

`abiemu-chroot` loads the modules, mounts `devtmpfs` and a `tmpfs` on
`/tmp` inside the tree and chroots. For Plan 9 it also mounts `/net`,
`/dev/draw`, `/srv`, `/proc` and a `/env`, and links `/dev/mouse`, `/dev/cursor`,
`/dev/cons` (the terminal, or without one its own console node `/dev/p9console`), `/dev/consctl` and the `#c` files (`/dev/bintime`, `/dev/pid`,
`/dev/user`, …), and sets `/env/timezone`. Each Plan 9 session runs in a
mount name space of its own (`unshare -m`), as a Plan 9 login does: what
it mounts goes away with it, and sessions share servers through `/srv`.
A root with `/lib/namespace` and `/amd64/bin/auth/newns` (9front has both)
gets its name space from them, as a Plan 9 login does: the session starts
under 9front's own `newns`, which binds `/amd64/bin` and `/rc/bin` on an
empty `/bin` (and `/net`, `/tmp`, … as the file says), changes to `$home`
and runs the command (default: `rc -i`). `-N` skips that and starts the
command in the plain chroot; a root without `newns` needs a `/bin` of its
own, and `fetch-roots.sh` then builds one of links. Plan 9's `ramfs` and other file servers need Linux's 9P client
(`modprobe 9p 9pnet_fd`). Graphical programs need a frame buffer
(`/dev/fb0`) when `abi_p9draw` is loaded; `abiemu-chroot -g` then makes
`/dev/cons` the keyboard (`p9cons`), so acme can be typed into.

rio runs on the frame buffer:

```
sudo modprobe -a 9p 9pnet_fd
sudo scripts/abiemu-chroot -g plan9 /srv/roots/9front /bin/rio
```

Button 3 on the background opens rio's menu (New, Resize, Move, Delete,
Hide); a new window is swept out with button 3 and runs `rc`. Programs
started in windows (acme, clock, …) get their own `/dev/draw` window,
and `/dev/snarf` and the button 2 menu work. Start windows at once with
`rio -i 'window -r 0 0 640 480 acme'`.

The plumber works too. Start it before rio, so that rio and everything
started in it share the plumber's `/mnt/plumb`; acme then opens files
clicked with button 3 and files sent with `plumb`. A script like this,
run with `abiemu-chroot -g plan9 ROOT /bin/rc /usr/glenda/start.rc`:

```
plumber
rio -i 'window -r 0 0 1000 700 acme'
```

The rules are read from `$home/lib/plumbing` (`fetch-roots.sh` writes
one with acme as the editor). `abiemu-chroot` sets `$user` (`P9USER`,
default `glenda`), `$home` (`/usr/$user` if it exists) and `$sysname`
(`P9SYSNAME`, default the host name).

exportfs serves a directory tree over a pipe or the network, without
an auth server: `srvfs name dir` posts `/srv/name` for `mount`, and

```
aux/listen1 -t 'tcp!*!17007' /bin/exportfs -r /usr/glenda/share &
srv 'tcp!127.0.0.1!17007' share
mount /srv/share /n
```

does the same over TCP (any Plan 9 or 9P client can connect).

factotum works as well: `auth/factotum` (with `-s factotum` it posts
`/srv/factotum` for other sessions) holds keys, and clients such as
`auth/userpasswd` get them through its `rpc` file. Its `private` and
`noswap` requests are carried out: no debugger can read the process
(Linux: not dumpable), and its memory is locked in RAM (`mlockall`; as
non-root this needs a large `RLIMIT_MEMLOCK`, see DESIGN.md).

An auth server runs too, with 9front's own tools. Add an authentication
domain to the root's `/lib/ndb/local`:

```
authdom=nativix auth=127.0.0.1
```

and then, in `rc` (`$nvram` names a plain file that stands in for the
machine's nvram):

```
nvram=/adm/nvram          # an empty file of 1024 bytes to begin with
auth/wrkey                # asks for authid, authdom and the password
auth/keyfs                # serves /mnt/keys; creates /adm/keys
auth/changeuser glenda    # the user's password, kept in /adm/keys
aux/listen1 -t 'tcp!*!567' /bin/auth/authsrv &
```

Clients find it through `/net/cs`, which reads `/lib/ndb/local` for
`authdom=` and `$auth`. A factotum holding
`key proto=dp9ik dom=nativix user=glenda !password=…` then gets tickets
from it, so file servers that ask for authentication can be mounted:
`hjfs -A -a 'tcp!*!564' …` on one side, `srv 'tcp!host!564' name /n` on
the other (`fauth`, `p9any`/`dp9ik`); a wrong password is refused.

With the auth server running, TLS works too (`/net/tls`, Plan 9's
`#a/tls`): `tlssrv`/`tlsclient` with a `dp9ik` key or with a certificate
(`auth/rsagen`, `auth/rsa2x509`), and `rcpu`:

```
aux/listen1 -t 'tcp!*!17019' /rc/bin/service/tcp17019 &
rcpu -h 'tcp!127.0.0.1!17019' -c 'cat /dev/user; ls /mnt/term'
```

The server becomes the user who logged in (`/dev/capuse`), builds a name
space from `/lib/namespace` and mounts the client's files on `/mnt/term`
over the encrypted connection. `rimport` and `rexport` use the same
service, to mount a tree of the other side here or one of ours there:

```
rimport 'tcp!host!17019' /usr/glenda/tree /n/tree
rexport -m /n/tree /usr/glenda/tree 'tcp!host!17019' rc -c '...'
```

9front has no `cpu` or `import` any more; these three replace them.
`rcpu -p` runs the session through `aan`, which reconnects when the
network connection is cut and carries on where it left off. The ciphers are those of 9front:
ChaCha20-Poly1305 (the `chacha20poly1305` kernel module), AES-GCM and
AES-CBC with SHA-1 or SHA-256, all done by the kernel's crypto API.

![rio with acme, clock and rc](docs/9front-rio.png)

FreeBSD's official `freebsd/freebsd-runtime` OCI image is a convenient
source of a FreeBSD base system. `scripts/fetch-oci-rootfs.py` unpacks any
OCI image with nothing but Python; absolute symbolic links in the image
are made relative, so they point into the tree and not at the host.

## Booting a foreign system on a Linux kernel

```
scripts/mkinitramfs-foreign.sh freebsd initrd-freebsd.gz
qemu-system-x86_64 -kernel /boot/vmlinuz -initrd initrd-freebsd.gz \
    -drive file=freebsd-root.img,if=virtio \
    -append "root=/dev/vda rootfstype=ext4 abiemu.init=/bin/sh"
```

The initramfs mounts the root given by `root=` and runs `abiemu.init`
(default `/sbin/init`) from it under the personality, as PID 1. This works:
PID 1 can be a FreeBSD binary. Foreign `init` and `rc` scripts, however,
expect to mount their own disks and configure their own hardware, which
cannot work here. A small rc script that starts the services you want is
the realistic way to build a "FreeBSD/kLinux" today.

## How it works

See [docs/DESIGN.md](docs/DESIGN.md). In short:

* A task is marked foreign by the low byte of `current->personality`, which
  is inherited across `fork()`.
* System calls of foreign tasks are intercepted with the `sys_enter` and
  `sys_exit` tracepoints. The generic entry code lets a `sys_enter` probe
  change the call number and arguments, or skip the call. Each foreign call
  is either emulated in place, or rewritten into a native Linux call whose
  result is converted on the way out.
* A binfmt handler recognises foreign binaries. Foreign ELF files are still
  mapped by the kernel's own ELF loader; Plan 9 a.out files have their own
  loader.
* Signal handlers are reached through a two-instruction trampoline page.
  The personality builds the signal frame the foreign handler expects.

## Testing

```
scripts/fetch-roots.sh                  # optional: FreeBSD, NetBSD, 9front, illumos, OmniOS trees
make test KVER=6.17.0-42-generic        # needs qemu-system-x86_64 and busybox
```

Each suite boots the kernel in QEMU with a busybox initramfs:

* `rawsys`: libc-free programs for FreeBSD, NetBSD, OpenBSD and illumos,
  including sockets, threads and kqueue on the BSDs.
* `plan9`: Plan 9 a.out programs covering the system calls, `/net` and
  `/dev/draw`. The last one also checks the frame buffer.
* `9front`: 9front's own `rc`, tools, `ramfs` and `clock`.
* `freebsd`, `netbsd`: a shell workload in a chroot of the real systems.
* `bsd386`: the same workload in chroots of the i386 FreeBSD, NetBSD and
  OpenBSD base sets, started with `abiemu-chroot` (roots from
  `fetch-roots.sh tests/roots bsd386`, which is not part of the default
  fetch: about 500 MB of downloads).
* `bsdnet`: NetBSD's `httpd`, `ftp`, `nc` and FreeBSD's `fetch` over TCP.
* `threads`: a pthreads program linked against FreeBSD's libthr,
  NetBSD's libpthread and illumos' libc, a sockets test linked
  against illumos' libsocket, and a kqueue test linked against FreeBSD's
  libc, a process-shared objects test for FreeBSD, NetBSD and illumos
  (64- and 32-bit), a
  robust mutex test for FreeBSD, and doors and `/proc` tests linked
  against illumos' libc and libproc (`tests/xlink`).
* `omnios`: OmniOS's `ps`, process tools (`pfiles` through the agent
  LWP), `truss` (tracing a command, counting with `-c`, following with
  `-f`, attaching with `-p`, function calls with `-u`) and `mdb`: stack,
  status and registers of a live process, breakpoints and watchpoints
  in it, and starting a program under a breakpoint at `main` and
  single-stepping.

arm64 is tested separately, in `qemu-system-aarch64` (not part of
`make test`). `make run-arm64` runs the shared workload in chroots of
the arm64 FreeBSD, NetBSD and OpenBSD base sets
(`fetch-roots.sh tests/roots bsdarm64`), and the pthreads, kqueue and
process-shared tests built for arm64 against their libraries. For Plan
9 it runs the `plan9` test programs built for arm64 (with
`aarch64-linux-gnu-gcc`), and `tests/9frontcross`, once for arm64 and
once for 32-bit arm: an x86 guest first builds the libraries, rc, a few
commands, the compiler (`7c`/`7l` or `5c`/`5l`) and a test program with
the compilers of `tests/roots/9front386`; the arm64 guest then runs
them, the compiler included (the arm ones as AArch32 tasks). It also
runs the workload and the pthreads, kqueue, process-shared and robust
mutex tests on the armv7 FreeBSD, NetBSD and OpenBSD roots
(`fetch-roots.sh tests/roots bsdarmv7`; FreeBSD's from its pkgbase
packages on pkg.freebsd.org), as AArch32 tasks. It needs an arm64 kernel image with its
modules, a static arm64 busybox, and the modules from
`scripts/cross-build.sh`:

```
scripts/cross-build.sh build-arm64 /path/to/arm64/linux-headers
make -C tests run-arm64 KVER=6.17.0-42-generic KERNEL=/path/to/arm64/vmlinuz \
	KMODDIR=/path/to/arm64/lib/modules/6.17.0-42-generic \
	BUSYBOX=/path/to/arm64/busybox MODTOP=$PWD/build-arm64
```

On Debian or Ubuntu, `dpkg --add-architecture arm64` gives the arm64
`linux-image`, `linux-modules`, `linux-headers` and `busybox-static`
packages; `gcc-aarch64-linux-gnu` and `qemu-system-arm` do the rest.
The arm64 headers package has arm64 helper programs, so copy
`scripts/basic/fixdep`, `scripts/mod/modpost` and the other programs in
`scripts/` from the same kernel's x86 headers over them first.

`make -C tests run-mips64el` runs the workload and the threads tests on
the NetBSD evbmips (N32) and OpenBSD loongson roots
(`fetch-roots.sh tests/roots bsdmips64el`) in
`qemu-system-mips64el -M malta`. No distribution has a mips64el kernel
package that QEMU's Malta boots, so build one: `malta_defconfig` with
`64BIT`, `CPU_MIPS64_R2`, `CPU_LITTLE_ENDIAN`, `MIPS32_O32`,
`MIPS32_N32`, `MODULES` and `FTRACE_SYSCALLS`, made with
`gcc-mips64el-linux-gnuabi64` (`KPROBES` too, for the Plan 9 module);
the modules are built against that tree, and busybox statically with
the same compiler:

```
scripts/cross-build.sh build-mips /path/to/linux mips mips64el-linux-gnuabi64-
make -C tests run-mips64el KERNEL=/path/to/linux/vmlinux \
	BUSYBOX=/path/to/mips64el/busybox MODTOP=$PWD/build-mips
```

`make -C tests run-sparc64` does the same on the NetBSD and OpenBSD
sparc64 roots (`fetch-roots.sh tests/roots bsdsparc64`) in
`qemu-system-sparc64 -M sun4u`, with a kernel built from
`sparc64_defconfig` plus `MODULES`, `FTRACE_SYSCALLS` and `KPROBES`
(the core finds `task_work_add` through kallsyms), made with
`gcc-sparc64-linux-gnu`, and a static sparc64 busybox:

```
scripts/cross-build.sh build-sparc /path/to/linux sparc sparc64-linux-gnu-
make -C tests run-sparc64 KERNEL=/path/to/linux/vmlinux \
	BUSYBOX=/path/to/sparc64/busybox MODTOP=$PWD/build-sparc
```

`make -C tests run-ppc64` runs the workload and the threads tests on
the FreeBSD and OpenBSD powerpc64 roots (`fetch-roots.sh tests/roots
bsdppc64`) and on the 32-bit NetBSD and OpenBSD ones (`bsdppc`), and the Plan 9 power64
and power programs, in `qemu-system-ppc64 -M pseries -cpu
POWER9`, with a big-endian kernel built from `ppc64_defconfig` (ELFv2,
`COMPAT`) plus `FTRACE_SYSCALLS` and `KPROBES`, made with
`gcc-powerpc64-linux-gnu`, and a static big-endian ppc64 busybox:

```
scripts/cross-build.sh build-ppc /path/to/linux powerpc powerpc64-linux-gnu-
make -C tests run-ppc64 KERNEL=/path/to/linux/vmlinux \
	BUSYBOX=/path/to/ppc64/busybox MODTOP=$PWD/build-ppc
```

`make -C tests run-ppc64le` does the same for FreeBSD powerpc64le
(`fetch-roots.sh tests/roots bsdppc64le`) with a little-endian kernel
(the same configuration with `CPU_LITTLE_ENDIAN`), made with
`gcc-powerpc64le-linux-gnu`, and a static ppc64le busybox:

```
scripts/cross-build.sh build-ppcle /path/to/linux-le powerpc powerpc64le-linux-gnu-
make -C tests run-ppc64le KERNEL=/path/to/linux-le/vmlinux \
	BUSYBOX=/path/to/ppc64le/busybox MODTOP=$PWD/build-ppcle
```

`make -C tests run-riscv64` runs the workload and the threads tests on
the FreeBSD, NetBSD and OpenBSD riscv64 roots (`fetch-roots.sh
tests/roots bsdriscv64`) in `qemu-system-riscv64 -M virt`, with a
kernel built from the riscv `defconfig` plus `FTRACE_SYSCALLS`,
`KPROBES` and `UPROBES`, made with `gcc-riscv64-linux-gnu`, and a
static riscv64 busybox:

```
scripts/cross-build.sh build-riscv64 /path/to/linux riscv riscv64-linux-gnu-
make -C tests run-riscv64 KERNEL=/path/to/linux/arch/riscv/boot/Image \
	BUSYBOX=/path/to/riscv64/busybox MODTOP=$PWD/build-riscv64
```

`make -C tests run-m68k` cross-builds Plan 9 68020 programs (rc, a few
commands, `2c`/`2l`) in the x86 guest and runs them in `qemu-system-m68k
-M virt -cpu m68040`, with a kernel built from `virt_defconfig` plus
`MODULES`, the crypto API and 9P (as modules: list them in `KMODS` to
load them first), made with `gcc-m68k-linux-gnu`, and a static m68k
busybox:

```
scripts/cross-build.sh build-m68k /path/to/linux m68k m68k-linux-gnu-
make -C tests run-m68k KERNEL=/path/to/linux/vmlinux \
	BUSYBOX=/path/to/m68k/busybox MODTOP=$PWD/build-m68k \
	KMODDIR=/path/to/modules/lib/modules/6.17.0 \
	KMODS="libcryptoutils crypto crypto_algapi crypto_hash crypto_skcipher aead netfs 9pnet 9pnet_fd 9p"
```

## Status and limitations

Working (tested):
* FreeBSD and NetBSD base system tools; OpenBSD's dynamically linked
  base tools (i386); illumos programs using the real `ld.so.1` and libc.
* Processes, files, directories, pipes, terminals (termios), signals with
  handlers, resource limits, `sysctl` for the common nodes.
* BSD sockets: IPv4/IPv6/Unix, `sa_len` sockaddrs, socket options,
  `sendmsg`/`recvmsg` with descriptor passing, `accept4`/`paccept`.
* BSD threads: FreeBSD `thr_new` and `_umtx_op` (mutexes, condition
  variables, rwlocks, semaphores, waits), NetBSD LWPs (`_lwp_create`,
  park/unpark, `_lwp_wait`, `_lwp_ctl`, kernel semaphores, `__futex`),
  OpenBSD `__tfork`/`__threxit`/`futex`.
* BSD process-shared thread objects: FreeBSD's shared mutexes, condition
  variables, barriers, rwlocks and semaphores (`UMTX_OP_SHM`), NetBSD's
  shared semaphores (the only kind its libpthread has; OpenBSD's has
  none), and illumos' process-shared mutexes, condition variables,
  barriers, rwlocks and semaphores (`lwp_sema_*`, `lwp_rwlock_sys`), in
  64- and 32-bit programs.
* FreeBSD robust mutexes: when the owner exits, is killed, or is a
  thread that ends, the next locker (also one already waiting) gets
  `EOWNERDEAD`; `pthread_mutex_consistent` repairs it, otherwise it
  becomes `ENOTRECOVERABLE`. Priority-protect and priority-inheritance
  mutexes lock, unlock and keep their ceiling, but priorities are not
  actually raised.
* BSD kqueue: `EVFILT_READ`/`WRITE` on pipes, sockets, terminals and
  regular files, `EVFILT_VNODE`, `EVFILT_TIMER`, `EVFILT_USER`,
  `EVFILT_SIGNAL` (counted even when ignored), `EVFILT_PROC`
  (`NOTE_EXIT` with the status, `NOTE_FORK`, `NOTE_EXEC`); `EV_CLEAR`,
  `EV_ONESHOT`, `EV_DISPATCH`, `EV_RECEIPT`, `EV_DISABLE`; FreeBSD's
  `pwait` and NetBSD's `tail -F` use it.
* BSD `SO_NOSIGPIPE` (FreeBSD, NetBSD; NetBSD's `SOCK_NOSIGPIPE` and
  `F_SETNOSIGPIPE` on sockets too): `write`, `writev`, `send*` to a
  socket whose peer is gone fail with `EPIPE` without a `SIGPIPE`; an
  accepted socket inherits the option.
* BSD System V IPC: shared memory, semaphores and message queues on
  Linux's own, with `IPC_STAT`/`IPC_SET` in each system's structures,
  for 64- and 32-bit programs (FreeBSD's i386 32-bit `time_t`
  included). `IPC_INFO`, `SHM_INFO` and `SHM_STAT` are refused.
* illumos 32-bit (i386) programs: OmniOS's 32-bit `cat`, `ls`, `cp`,
  `grep`, `sed`, `nawk`, `tar`, `pax`, `diff`, `find`, `xargs`, `date`,
  `pgrep`, `getfacl`, `touch`, `dd`, `csh` and many more run alongside
  the 64-bit ones, signal handlers (the 32-bit frame of illumos'
  `sendsig32`) and threads included: `lwp_create` takes the
  `ucontext32_t` 32-bit libc builds, and each LWP gets its own `%gs`. `libc`'s `int $0x91` system calls and `int $0xd2` fast traps are
  rewritten to `int $0x80` as they are mapped; the 32-bit structures
  (`stat32`, `stat64` packed, `dirent32`, `rlimit32`, `ucontext32_t`,
  `siginfo32_t`, `stack32_t`, the split 64-bit offsets) are converted;
  `%gs` is a Linux TLS segment. A 32-bit reader of `/proc` gets the
  32-bit layouts (`auxv`, `psinfo`, `status`, `lwpstatus`, `map`,
  `sigact`, ...) and may send 32-bit `ctl` messages, so the 32-bit `mdb`
  runs, attaches to, steps and watches a 32-bit process, shows its FPU
  registers and runs the agent LWP in it (`pfiles`), and `truss` traces
  one (its code reads as `libc`'s original `int $0x91`); a 32-bit process shows as `_ILP32` to the 64-bit tools
  (`pflags`, `pargs`, `ps`). `sendmsg`/`recvmsg` (descriptor passing
  included), `statvfs`/`statvfs64` and doors (`door_arg_t`,
  `struct door_results32` on the server's stack) have their 32-bit
  forms.
  `/etc/mnttab` answers mntfs' `MNTIOC_GETMNTENT`/`GETEXTMNTENT` ioctls,
  which `getextmntent()` needs, so `df` and `mount -p` work.
  `acl()`/`facl()` answer with the trivial ACL made from the mode bits
  (for 64-bit programs too), `utimesys` sets file times; `pathconf`,
  `fpathconf` and `rusagesys` (`getrusage`) are there in both models.
  `SIGINFO` is Linux signal 32 (so `dd` reports on `kill -INFO`), and
  `sigaction` on the illumos signals that are never sent here
  (`SIGWAITING`, `SIGLWP`, `SIGCANCEL`, ...) succeeds without effect.
* illumos event ports (`port_create`, `port_associate`, `port_get`,
  `port_getn`, `port_send`, `port_sendn`, `port_alert`,
  `port_dissociate`): user events, one-shot descriptor events (a blocked
  `port_get` wakes when a watched descriptor becomes ready), file watches
  (`PORT_SOURCE_FILE`: access, modification, attribute change, removal)
  and alert mode, in 64- and 32-bit programs (`tests/xlink/ports.c`);
  also the events of timers, asynchronous I/O and message queues.
* illumos timers and queued signals: `timer_create` with a signal, a
  thread or a port event, overrun counts, `setitimer`, `clock_getres`,
  `sigqueue`, `sigtimedwait`/`sigwaitinfo`; libc's own asynchronous I/O
  (`aio_read`, `lio_listio`, `aio_suspend`, ...) and message queues
  (`mq_open`, `mq_send`, `mq_notify`, ...) work with every kind of
  notification (`tests/xlink/timers.c`).
* illumos `fcntl` locks (`F_SETLK`, `F_SETLKW`, `F_GETLK`, the `F_OFD_`
  ones, `lockf`, `flock`) and file space (`F_FREESP`, which is how
  `ftruncate` and `truncate` work there, and `F_ALLOCSP`:
  `posix_fallocate`), with 32- and 64-bit offsets
  (`tests/xlink/filelock.c`).
* illumos: `mmapobj` (how `ld.so.1` maps libraries), fast traps
  (`int $0xd2`: `gethrtime`, `gettimeofday`), LWPs (`lwp_create` held
  until `lwp_continue`, park/unpark, `lwp_wait`), the kernel side of
  libc's mutexes and condition variables, sockets (`so_socket`,
  `sockaddr_in6` of 32 bytes, `SCM_RIGHTS`), and doors: `door_create`,
  `door_call`/`door_return` across processes with descriptors passed both
  ways, results too big for the caller's buffer in a new mapping, more
  server threads when they run out, `door_info`, `door_ucred`,
  `door_revoke`, `door_bind`, `door_setparam`, and `fattach`/`fdetach`
  (`stat` shows `S_IFDOOR`), and the calls that tell a server nobody
  else holds its door any more (`DOOR_UNREF`, `DOOR_UNREF_MULTI`).
  `ucred_get()` and `getpeerucred()` (the
  process at the other end of a Unix socket, which `pfiles` shows as
  "peer:"). `privsys` and `zone` answer as much as libc's
  `ucred_*` and `priv_*` need (the global zone; root holds every
  privilege, others the basic set). A binary `/proc` (`ilproc`, mounted
  by `abiemu-chroot`): `psinfo`, `status`, `cred`, `map`, `as`,
  `lpsinfo`/`lstatus`, `lwp/N/lwpsinfo`/`lwpstatus`, `path/` and `fd/`
  links, `cwd`, `root`, `self`, and `ctl`/`lwp/N/lwpctl` to stop and
  trace (stop, run, system call entry and exit stops, signal and fault
  stops with clearing or replacing the signal, setting registers and
  held signals, run- and kill-on-last-close, aborting a call with
  `PRSABORT`), the agent LWP (`PCAGENT`, `lwp/agent/`), `auxv`, `sigact`,
  `priv`, `object/`, `fdinfo/` (with a socket's type, addresses and
  options, which `pfiles` prints); libproc's `Pgrab` (also stopping the
  process), `Pcreate`, `Pcreate_agent`, `Psyscall` and `Prelease` work on
  it, and with them OmniOS's `ps`, `pstack`, `pmap` (also `-x`, from
  `xmap`), `ptime` and `prstat -m` (from `usage` and `lwp/N/lwpusage`),
  `pargs`, `pcred`, `pflags`, `psig`, `ptree`, `pwdx`, `pfiles`, `truss` (also `-c`, `-f`,
  `-p` and `-u`) and `mdb` (breakpoints, `::step`, `::wp`, `-p`), through
  signal stops (`PCSTRACE`, `PCUNKILL`; also for signals ignored, or
  blocked when sent), breakpoints (`PCREAD`/`PCWRITE`, `PR_BPTADJ`),
  single steps (`PRSTEP`)
  and watchpoints (`PCWATCH`, with the x86 debug registers: up to 4
  aligned pieces of 1 to 8 bytes, stopping after a read or write and
  before an instruction runs).
  `statvfs`/`fstatvfs`, `pause`, `times` and `__sigresend` (how libc
  replays a signal it held back).
* Plan 9: the a.out loader and `_tos`, all file system calls with
  Plan 9 `Dir` records, 32 bit `int`/`long` arguments, `rfork` (name
  spaces, fd groups, and `RFMEM` with shared data and private stacks, as
  in Plan 9), `exec`, `exits` and `await`, notes, `alarm`, `rendezvous`,
  semaphores, `bind` (including union directories with `-a`/`-b`, and
  `#|` pipes), `mount` of 9P servers (via the Linux 9P client,
  `trans=fd`, one channel mounted any number of times), the `#c` files, `/dev/consctl` (`rawon`/`rawoff`), `/fd/N` and `/fd/Nctl`,
  kernel device names (`#c`, `#d`, `#e`, `#p`, `#s`, `#I`, `#a`, `#¤`,
  `#σ`, `#/`, as in `/lib/namespace` and `syslog`'s `#c/cons`), `#c/drivers`
  with `chdev` (9front's sandboxing), `#σ` global mount points (shares
  of 9P services that every session sees, as nusb uses),
  `/srv` (posting channels, as `ramfs -S` and acme do), `/proc` (`status`,
  `args`, `note`, `notepg`, `ctl` with `private` and `noswap`, `fd`,
  `ns`: enough for `ps`, `kill` and `ns`), `/net`, `/dev/draw` with windows (screens, stacking,
  backing store), a pointer, mouse and keyboard.
* 9front's rio with acme, clock and rc in its windows, driven by mouse
  and keyboard; the plumber, with acme opening plumbed and button 3
  clicked files; file servers' own error strings (`unrecognized wctl
  command`), and creating, removing and renaming files in union
  directories (`bind -c`, with Plan 9's error without it);
  factotum, with `auth/userpasswd` as a client and `/srv/factotum`;
  exportfs through `srvfs` and over TCP (`aux/listen1`, `srv`, `mount`);
  an auth server (`wrkey`, `keyfs`, `changeuser`, `authsrv`) and an hjfs
  mount over TCP authenticated with `dp9ik` (`fauth`); TLS (`/net/tls`)
  with `tlssrv` and `tlsclient`, and `rcpu` (`/dev/caphash`,
  `/dev/capuse`, `newns`, the client's name space on `/mnt/term`),
  `rimport` and `rexport`; `rcpu -p` (through `aan`) surviving a cut
  connection.
* Debugging with acid: `new()` stops a program at `main`, breakpoints,
  `stk()` with source lines, `gpr()` and `fpr()`, `step()`, `cont()`, and attaching
  to a running process (`acid pid`), through `/proc/N/mem`, `regs`, `fpregs`,
  `text`, `segment`, `note` and the `ctl` messages `hang`, `stop`,
  `waitstop`, `startstop` and `start`.
* `/proc/N/wait`, as `aux/listen1 -p` and APE's `wait4(WNOHANG)` use it.
* Plan 9 386 programs (`8.out`, magic `0x01EB`) on an x86-64 kernel: they
  run in 32-bit mode with Plan 9's 386 layout (text at 0x1000, the stack
  under the `Tos` page below 0xF0000000) and its 386 system call
  convention (`INT $64`, arguments on the stack, `vlong` in two words;
  the stubs are rewritten to `int $0x80` as Glendix's were). Notes get
  the 386 `Ureg`. Text at 0x1000 is below Linux's default
  `vm.mmap_min_addr` (65536): lower it to 4096 (or run as root with
  `CAP_SYS_RAWIO`). The test (`make run-9front386`) builds 9front's 386
  `libc`, `libbio`, `rc`, `cat`, `echo`, `ls`, `wc` and the compiler with
  9front's own `8c`/`8l` in the chroot, runs them, and checks that the
  compiler built as a 386 program produces the same object and binary as
  the amd64 one.
* BSD i386 programs (FreeBSD, NetBSD, OpenBSD) on an x86-64 kernel: their
  `int $0x80` convention (arguments on the stack, `off_t` in two words,
  the indirect `syscall`/`__syscall`, 64-bit results in `%edx:%eax`),
  `stat` with each system's i386 layout, signal handlers with each
  system's i386 frame and `sigaction`, threads (`thr_new`,
  `_lwp_create`, `__tfork`) with the thread pointer in `%gs`, futexes
  and `_umtx_op`, kqueue with the i386 `struct kevent`, sockets and
  descriptor passing, and the time structures (32-bit `time_t` on
  FreeBSD, 64-bit with a 12-byte `timespec`/`timeval` on NetBSD and
  OpenBSD). Tested with `rawsys` built `-m32` (`make run-rawsys`), and
  with the real i386 userlands of FreeBSD 14.5, NetBSD 10.2 and OpenBSD
  7.9 (`make run-bsd386`): their shells, `ls`, `cp`, `find`, `awk`,
  `sort`, `tail -F` and the rest of the shared workload, dynamically
  linked, and `tests/xlink/time.c` through each system's own i386 libc
  (times after 2038 where `time_t` is 64 bits).
* BSD calls that carry times, on every architecture: `utimes`,
  `futimes`, `lutimes`, `pselect`, `sigtimedwait` (FreeBSD's
  `sigwaitinfo` and `sigwait`, OpenBSD's `__thrsigdivert`, with each
  system's `siginfo`), the POSIX timers (NetBSD's `timer_*`, FreeBSD's
  `ktimer_*`, with `SIGEV_NONE` and `SIGEV_SIGNAL`), `clock_settime`
  and `settimeofday`; tested by `tests/xlink/time.c` on each
  architecture's BSDs.
* BSD arm64 programs (FreeBSD, NetBSD, OpenBSD) on an arm64 kernel: each
  system's way of passing the call number (`x8`, the `svc` immediate on
  NetBSD, the indirect `syscall`/`__syscall`), results with PSTATE.C,
  program start-up (`x0`/`x2` per system), signal handlers with each
  system's arm64 `ucontext`/`sigcontext`, threads with the thread
  pointer in TPIDR_EL0, and the old Linux calls that arm64 lacks
  (`core/legacy.c`). Unaligned `mmap` file offsets, which OpenBSD's
  `ld.so` uses, work on every architecture. Tested with the real arm64
  userlands of FreeBSD 14.5, NetBSD 10.2 and OpenBSD 7.9 (`make
  run-arm64`). Not done yet on arm64: the FP/SIMD registers in signal
  contexts (they stay in the Linux frame, so handlers preserve them but
  cannot see or change them) and `rawsys`, whose programs are x86
  assembly.
* Plan 9 arm64 programs (`7c`/`7l`) on an arm64 kernel: their a.out
  (`R_MAGIC`, text at 64 KB), `svc #0` with the call number in `R0`,
  notes with the arm64 `Ureg` (`NSAVE`/`NRSTR` too), the 9front names
  for faults, `/proc` registers, `FPsave` and `brk #0` breakpoints for
  acid, and `/net` and `/dev/draw` (the same modules). The Tos page
  cannot sit below the text as on amd64 and is at a fixed page under
  64 GB. Tested with gcc-built test programs and with rc, cat, ls, wc
  and the compiler itself built by 9front's own compilers: the arm64
  `7c`/`7l`, running here, make the same object and binary as the
  amd64 cross compiler (`make run-arm64`).
* Plan 9 arm programs (`5c`/`5l`) on an arm64 kernel, as 32-bit AArch32
  tasks (where the CPU runs AArch32 code at EL0): their a.out
  (`E_MAGIC`, text at 4 KB, so `vm.mmap_min_addr` must be 4096 as for
  386), `SWI 0` with the number in `R0` and 4-byte arguments on the
  stack, the 386 Tos, and notes with the arm `Ureg`. Tested as for
  arm64: rc, cat, ls, wc and `5c`/`5l` built by 9front's compilers,
  the arm compiler making the same object and binary as the amd64 one.
  Not done yet for arm programs: `/proc` registers for acid.
* armv7 FreeBSD 14.5, NetBSD 10.1 and OpenBSD 7.9 programs on an arm64
  kernel, as AArch32 tasks: their call conventions (FreeBSD's number
  in `r7`, NetBSD's in the `svc` immediate, OpenBSD's in `r12`), the
  EABI layout of their structures, their own arm signal frames,
  threads (`thr_new`, `_lwp_create`, `__tfork`) and TLS in `TPIDRURO`
  (FreeBSD's `sysarch(ARM_SET_TP)`). Their shells, `ls`, `date`,
  signals, pipelines, kqueue, pthreads and FreeBSD's robust mutexes
  work (`make run-arm64`).
* OpenBSD 7.9 loongson (64-bit little-endian mips, n64) programs on a
  mips64el kernel: the number in `v0` and the error flag in `a3`, the
  mips64 signal frame, `__tfork` threads and TLS in UserLocal. The
  shared workload and pthreads pass (`make run-mips64el`).
* NetBSD 10.1 evbmips-mips64el programs, which are N32 (32-bit
  pointers, 64-bit registers), as 32-bit tasks on the same kernel:
  their native calls issued again as n32 ones, the N32 signal frame
  and `ucontext`, `_lwp_create` threads and TLS. The shared workload,
  pthreads and process-shared objects pass.
* Plan 9 spim programs (little-endian 32-bit mips, `0c`/`0l`) on the
  same kernel, as o32 tasks: their a.out (`P_MAGIC`, text at 16 KB,
  so `vm.mmap_min_addr` must be at most 16384), `syscall` with the
  number in `R1` and 4-byte arguments on the stack, the 386 Tos,
  notes with the mips `Ureg`, and `/proc` registers for acid. Tested
  as for arm: rc, cat, ls, wc and `vc`/`vl` built by 9front's
  compilers, the spim compiler making the same object and binary as
  the amd64 one (`make run-mips64el`). The modules find two kernel
  symbols through kallsyms, which needs `KPROBES`. 9front's own spim
  libc takes the big-endian `strcpy` and `memmove` from `mips/`; the
  test build puts in the portable C ones.
* The same on a big-endian mips64 kernel (`CPU_BIG_ENDIAN`): OpenBSD
  7.9 octeon (n64) and NetBSD 10.2 evbmips-mips64eb (N32) programs, and
  Plan 9's own mips programs (`vc`/`vl`, `V_MAGIC`), whose stubs, unlike
  spim's, leave sp alone around `syscall`. Byte order shows in a few
  places: OpenBSD's auxv entries are `{int; long}`, so the type is
  moved to the upper half; a 32-bit (N32) program's `tv_nsec` is the
  upper half of Linux's 64-bit field; an o32 64-bit argument pair has
  its high word first; Plan 9's vlongs are big-endian; and
  `hw.byteorder` says 4321. The workload, pthreads, the process-shared
  test and the 28 Plan 9 checks pass (`make run-mips64`).
* NetBSD 10.2 and OpenBSD 7.9 sparc64 programs on a sparc64 kernel.
  Their `ta 0` reaches Linux's `bad_trap`; a die notifier moves the
  task to a trampoline that makes it an ordinary Linux call (`ta 0x6d`),
  which the tracepoints then see. Interception is on from boot there,
  because the entry code decides on tracing from flags read before the
  call. Errors come back with the carry flag and a positive errno,
  where the BSD stubs continue at `%g2`/`%g5` on success; each system's
  own signal frames (NetBSD's `ucontext`, which its `longjmp` also
  goes through, and OpenBSD's short `sigcontext`) are made from and
  returned into the Linux frame, so that Linux flushes the register
  windows; threads (`_lwp_create`, `__tfork`) and TLS in `%g7`.
  NetBSD's `ld.elf_so` is moved below 4 GB at exec and the executable
  parts of its libraries are mapped there, since its PLT code cannot
  reach code above. The workload, pthreads and the process-shared test
  pass (`make run-sparc64`).
* illumos SPARC programs on a sparc64 kernel, from Tribblix's packages
  (`fetch-roots.sh tests/roots illumossparc`): `ld.so.1`, libc and the
  commands, both the 64-bit (sparcv9) ones (`ls`, `wc`, `cut`, `uniq`,
  `cksum`, `uptime`, ...) and the 32-bit (V8+) ones, the shell (ksh93)
  among them, with pipelines, traps, background jobs, threads, doors
  and sockets in both models, and `/proc` with its tools: `ps`, the
  p-tools (`pfiles`, `pstack`, `pmap`, `pldd`, ...), `truss` (`-f`,
  `-p`) and `mdb` (breakpoints, `::step`, `-p`, watchpoints for reads,
  writes and execution, by page protection as illumos does it) on 32-
  and 64-bit targets (`make run-sparc64`).
  Under QEMU load the module with `machine=sun4`: with the real name
  (`sun4u`) libc picks its VIS routines, which need the `%gsr`
  register, and QEMU's sparc64 guests lose it now and then (native
  Linux programs too).
* FreeBSD 14.5 powerpc64 programs (big-endian, ELFv2) on a big-endian
  ppc64 kernel. Calls come with the number in `r0` and errors go back
  with CR0.SO and a positive errno, as on Linux; numbers past Linux's
  own table are moved aside by a kprobe before the entry code drops
  them (`core/ppc.c`). FreeBSD's `long` thread ids and umtx words take
  Linux's 32-bit values in their low half, which is the second word on
  big-endian. The workload, pthreads, kqueue, the process-shared test
  and robust mutexes pass (`make run-ppc64`).
* OpenBSD 7.9 powerpc64 programs (big-endian too) on the same kernel:
  the workload, pthreads and the time calls pass (`make run-ppc64`).
  Errors come back in r0 as on macppc, the program starts with argc,
  argv, envp and the AuxInfo in r3-r6, and every stub keeps a return
  guard in r11 across the `sc`, which the uprobes described below keep
  for 64-bit programs too.
* FreeBSD 14.5 powerpc64le programs on a little-endian ppc64 kernel:
  the workload, pthreads, kqueue, the process-shared test, robust
  mutexes and the time calls pass (`make run-ppc64le`). The Plan 9
  modules are not built there: 9front's power programs are big-endian.
* Plan 9 power64 programs (`9c`/`9l`, `T_MAGIC`) on the same kernel:
  rc, the commands, notes and `9c` itself, cross-built by 9front's amd64
  compilers; the 27 checks pass (`make run-ppc64`). The call number is
  in `R3` and the arguments on the stack, and results go back in `R3`
  as they are. The stack is executable there, because Linux enters a
  signal handler of a task without a vdso through a trampoline in the
  frame. The `9c` and `9l` that `9c` builds for power64 are
  miscompiled (9c drops the sign extension of a `long` made by shifts
  when it becomes a `vlong`), so their own objects and links differ;
  the test compares `9c -S` listings there instead.
* 32-bit powerpc programs on the same kernel, as compat tasks: NetBSD
  10.2 evbppc and OpenBSD 7.9 macppc (the workload, pthreads and, on
  NetBSD, the process-shared test pass), and Plan 9 power (`qc`/`ql`,
  `Q_MAGIC`; its checks pass). The BSDs pass up to eight arguments in
  r3-r10 and the rest on the stack, a 64-bit one in an aligned register
  pair; OpenBSD also returns its errors in r0. Linux's `sc` entry
  overwrites r9-r12 before it saves them (they hold mmap's file offset,
  and OpenBSD's return guard), so a uprobe on the instruction before
  each `sc` in a foreign program's code saves them, and the core puts
  them back (`core/ppc.c`). A new thread's pointer is in r2.
* FreeBSD 14.5, NetBSD 11.1 and OpenBSD 7.9 riscv64 programs on a
  riscv64 kernel: the workload, pthreads (all three), kqueue, robust
  mutexes (FreeBSD) and the process-shared test (FreeBSD, NetBSD) pass
  (`make run-riscv64`). FreeBSD and OpenBSD pass the call number in
  `t0` and return errors with `t0` set; NetBSD passes it in `t6` and
  has no error flag: the instruction after the `ecall` jumps to the
  error path, and a successful call returns 8 bytes further on. FreeBSD
  marks its riscv64 programs only with its ABI note, not in the ELF
  header.
* Plan 9 68020 programs (`2c`/`2l`, `A_MAGIC`) on a Linux m68k kernel
  (QEMU's `virt` machine, a 68040): rc, the commands, notes and `2c`
  itself, cross-built by 9front's compilers; the 28 checks pass
  (`make run-m68k`). m68k has no syscall tracepoints, no kprobes and no
  ftrace, so the core takes over the `trap #0` vector itself while a
  personality is loaded (`core/m68k.c`); Linux programs go on to the
  kernel's own entry. Only the core and the Plan 9 modules are built
  there. Without kprobes, 9P error strings are not kept and `bind -a`
  and `-b` replace instead of making a union. 9front's 2c miscompiles
  switches over unsigned values above 0x7fffffff when it runs on a
  64-bit host; the test builds a fixed one (see "m68k" in
  `docs/DESIGN.md`).
* OpenBSD's dynamic linker: `mquery` to find room for a library, maps
  with `__MAP_NOREPLACE`, the executable's base in `AT_BASE` for a
  static PIE, and binaries marked `ELFOSABI_OPENBSD`.
* FreeBSD process descriptors (`pdfork`, `pdkill`, `pdgetpid`) on
  Linux pidfds, which casper (`libcasper`, used by `tail` and other base
  tools) needs; `copy_file_range` between file systems.

Not done yet (roughly in order of importance):
* illumos: signal stops for a signal taken by `sigwait()`, watchpoints on
  larger areas than the debug registers cover
  or on the kernel's accesses outside system calls; privilege sets in
  `door_ucred()`, cancelling a server thread whose caller gave up,
  setting privileges (accepted, no effect), `lwp_suspend` of a running
  LWP; event port file watches that are noticed rather than looked for
  every 100 ms, and a port's own `poll` seeing ready descriptors (it sees
  only queued events, timers and alerts); share reservations
  (`fcntl(F_SHARE)`); `mq_notify` signals from a sender of another uid.
* BSD kqueue: `EVFILT_AIO`, `EVFILT_FS`, `EVFILT_EMPTY`, OpenBSD's
  `EVFILT_DEVICE`/`EXCEPT`, `NOTE_TRACK`; files and vnodes are checked
  every 100 ms rather than notified; a kqueue is shared with a forked child
  instead of left behind.
* NetBSD's `F_SETNOSIGPIPE` on a pipe (accepted, no effect); NetBSD and
  OpenBSD robust mutexes (their thread
  libraries have none to emulate); real priority boosting for FreeBSD's
  priority mutexes.
* Plan 9 kernel devices without a Linux counterpart here (`#¶`,
  `#l`, `#S`, `#r`, …) give "file does not exist"; a spec after the
  letter (`#S0`) is ignored; `/proc/N/wait` can only be read by process N
  itself; `fpregs` shows `MXCSRMASK` as 0 (Linux does not keep it).
* Plan 9 386 programs: `/proc/N/regs`, `fpregs` and acid are amd64
  only; `segattach` and the 9P mount calls are untested.
* Plan 9: the user set by `/dev/capuse` is only the Plan 9 name (the
  Linux uid stays the same); TLS has no SSLv3 and no RC4 or 3DES; `/net/cs` reads only
  `/lib/ndb/local`; mothra (the browser in the default plumbing rules)
  is not in the test root.
* illumos 32-bit programs: the 64-bit tools debug 32-bit processes only
  as far as their 64-bit view goes.
* illumos `/proc`: the AVX-512 items of `xregs` (read and `PCSXREG`)
  are untested (the test VM's CPU has AVX only); a 32-bit controller's
  `PCSXREG` is untested.
* `/dev/draw`: arcs; line end styles.
* FreeBSD process descriptors: closing the last one does not kill the
  child (as it does on FreeBSD without `PD_DAEMON`), and `fstat` on one
  does not report a process descriptor.
* BSD i386 programs: FreeBSD's i386 `sysarch` handles only the `%gs` base;
  `ioctl`s, `sysctl`s and other calls whose structures hold pointers or
  `long`s are passed on unconverted; a 32-bit program's `settimeofday`
  ignores the time zone.
* BSD calls with times that are not emulated at all (on any
  architecture): `adjtime`, `ntp_*`, `mq_timedsend`/`mq_timedreceive`,
  `aio_suspend`, `recvmmsg` and `timerfd_*`; NetBSD's `semtimedop`.
* Other architectures (see "Architectures" below).

## Architectures

Everything runs on x86-64, with 32-bit x86 programs of illumos, Plan 9
and the BSDs on the same kernel. FreeBSD, NetBSD, OpenBSD and Plan 9
also run on arm64, NetBSD, OpenBSD and Plan 9 on mips64 of either
byte order, NetBSD, OpenBSD and illumos (64- and 32-bit) on
sparc64, FreeBSD, OpenBSD and Plan 9 on big-endian ppc64, NetBSD,
OpenBSD and Plan 9 32-bit powerpc programs on it, FreeBSD on
little-endian ppc64, FreeBSD, NetBSD and
OpenBSD on riscv64, and Plan 9 68020 programs on m68k. The plan, in
this order:

1. **386** (32-bit x86 on an x86-64 kernel): illumos, Plan 9 and the
   BSDs done, each with its real i386 userland.
2. **arm64**: FreeBSD 14.5, NetBSD 10.2 and OpenBSD 7.9 done. Their real
   arm64 userlands pass the shared workload (shell, pipes, files,
   signals, `tail -F` through kqueue, ...), and pthreads, kqueue and
   process-shared tests linked against their own arm64 libraries pass
   too (`make run-arm64`). Plan 9 done too: rc, the commands and the
   compiler, built for arm64 by 9front's amd64 compilers (kencc is a
   cross compiler) in an x86 guest, run in the arm64 one. Still to do:
   illumos (an unofficial arm64 port only); the `illumos` module is
   built on x86 and sparc64 only.
3. **arm** (32-bit): Plan 9 done on arm64, as AArch32 tasks: rc, the
   commands and `5c`/`5l`, cross-built by 9front's amd64 compilers, run
   there. The core turns a personality's Linux calls into the arm EABI
   ones for those tasks (`core/nrarm.h`). The armv7 NetBSD and OpenBSD
   work the same way, with their own call conventions, structure
   layout, signal frames and threads, and so does FreeBSD armv7 (from
   its pkgbase packages). Still to do: arm kernels themselves (a 32-bit
   host).
4. **mips64**: OpenBSD loongson (n64, little-endian) and NetBSD
   evbmips (N32, as 32-bit tasks) done, on a 64-bit Malta kernel;
   NetBSD and OpenBSD build without FreeBSD (no mips port since 14)
   and illumos. **mips**: Plan 9 spim programs (`0c`/`0l`) done, as
   o32 tasks (9front has no mips64 compiler). Big-endian done too:
   OpenBSD octeon, NetBSD mips64eb and Plan 9's `vc`/`vl` programs.
   Still to do: mips kernels themselves (a 32-bit host).
5. **sparc64**: NetBSD and OpenBSD done (FreeBSD dropped sparc64 after
   12). illumos done too, its 64-bit and 32-bit (V8+) programs, on a
   Tribblix root. Plan 9 sparc
   programs (9front's `kc`/`kl`) are left out: they cannot run
   correctly on a Linux sparc64 kernel (see "sparc64" in
   `docs/DESIGN.md`). Still to do: for older programs, Solaris itself, whose system calls and ELF files
   are close to illumos' (Linux had a Solaris layer for sparc until
   2.6.25), for which no root is at hand. Other old
   Unix systems become possible where Linux still runs on their
   hardware: HP-UX on PA-RISC (Linux once had an HP-UX layer there, in
   `arch/parisc/hpux`, removed in 4.14) and AIX on POWER (XCOFF
   binaries whose system calls are imported from the kernel by name).
6. **power64**: FreeBSD powerpc64, OpenBSD powerpc64 (both
   big-endian) and Plan 9 power64 done, on a big-endian ppc64 kernel
   (NetBSD has no 64-bit powerpc release), and FreeBSD powerpc64le on
   a little-endian one. Still to do: AIX (see 5). **power**
   (32-bit): Plan 9 `qc`/`ql`, NetBSD evbppc and OpenBSD macppc done,
   as 32-bit tasks on ppc64. FreeBSD dropped 32-bit powerpc after 14.
7. **risc-v**: FreeBSD 14.5, NetBSD 11.1 (its first riscv64 release)
   and OpenBSD 7.9 done, on a riscv64 kernel; the workload and the
   threads tests pass (`make run-riscv64`). Plan 9 programs run too:
   9front has no risc-v compiler, but [APExp][8] has one, and what
   9front's source needs besides (`sys/src/riscv64`). Still to do:
   illumos (an unofficial risc-v port only) and 32-bit risc-v.
8. **m68k**: Plan 9 68020 programs (`2c`/`2l`) done, on a Linux m68k
   kernel (tested on QEMU's `virt` machine, a 68040; Atari, Amiga and
   Macintosh kernels should behave the same, untested). m68k lacks the
   tracepoints and
   kprobes the other ports use, so the core hooks the `trap #0` vector
   (see "m68k" in `docs/DESIGN.md`). Still to do: 68000 programs
   (`1c`/`1l`, for 68000-only machines, which Linux does not run on
   with an MMU), and NetBSD's m68k ports (amiga, atari, mac68k, ...),
   whose personality code would need the m68k calling convention,
   signal frames and threads.

What a port needs (arm64 shows how):
* The system call interception (tracepoints on `sys_enter`/`sys_exit`)
  works on every architecture that has them, which includes all of the
  above. The core's register accesses go through
  `include/abiemu/arch.h`: the call number, skipping a call, the stack
  and program counters, the result, the saved argument registers and
  the trampoline code for signal returns.
* Newer architectures lack the old Linux calls that personalities map
  to (`fork`, `dup2`, `rename`, `select`, `poll`, ... on arm64).
  `core/legacy.c` turns those into the `*at`, `clone`, `dup3`,
  `pselect6` and `ppoll` calls, so the personalities stay as they are.
* How a foreign call reaches the kernel differs. On arm64, FreeBSD and
  OpenBSD put the number in `x8`, as Linux does, but NetBSD uses the
  `svc` instruction's immediate (`svc #n`), which the decoder reads back
  from the instruction. Errors are flagged with PSTATE.C, as with the
  carry flag on x86. Plan 9 puts the number in `R0` and the arguments
  on the stack. On sparc64 the BSDs trap with `ta 0` and Solaris with
  `ta 8`, which Linux no longer routes to its system calls: a die
  notifier sends the task through a trampoline (`core/sparc.c`), as
  `INT $64` is rewritten for Plan 9 386.
* Each personality's signal frames, `ucontext` and register files
  (illumos `/proc`, Plan 9's `Ureg`, `/proc/N/regs`) are per
  architecture; most of the 13 000 lines of the illumos module and the
  Plan 9 module are not.
* Loaders: the ELF brand of each system on that architecture, and the
  Plan 9 a.out magic and layout of each (`a.out.h`; the 64-bit ones have
  `HDR_MAGIC` and a 64-bit entry after the header, as amd64 does).
* Tests: `tests/run-qemu.sh` boots `qemu-system-x86_64`, or with
  `ARCH=arm64` `qemu-system-aarch64 -M virt`, using a distribution kernel
  and the foreign roots of that architecture; with `ARCH=mips64el` or
  `ARCH=mips64`, `qemu-system-mips64el` or `qemu-system-mips64`
  `-M malta` with a kernel built for it, with `ARCH=sparc64`
  `qemu-system-sparc64 -M sun4u`, with `ARCH=ppc64` or `ARCH=ppc64le`
  `qemu-system-ppc64 -M pseries`, with `ARCH=riscv64`
  `qemu-system-riscv64 -M virt`, and with `ARCH=m68k`
  `qemu-system-m68k -M virt -cpu m68040`.

## History and references

The original linux-abi svn sources were downloaded 2018-07-02 from
SourceForge, and the Glendix git sources on the same day from GitHub.

1. linux-abi: http://linux-abi.sourceforge.net/
2. FreeBSD Linux emulation: https://svnweb.freebsd.org/base/head/sys/i386/linux/syscalls.master?view=log
3. NetBSD Linux emulation: http://cvsweb.netbsd.org/bsdweb.cgi/src/sys/compat/linux/arch/i386/syscalls.master?only_with_tag=MAIN
4. A question about BSD kernel syscalls/ABI: https://www.reddit.com/r/BSD/comments/8vysxg/a_question_about_bsd_kernel_syscallsabi/e1vj277/
5. Building external modules: https://docs.kernel.org/kbuild/modules.html
6. Glendix: https://github.com/anantn/glendix
7. Nativix: https://github.com/staalmannen/nativix

[1]: http://linux-abi.sourceforge.net/
[6]: https://github.com/anantn/glendix
[7]: https://github.com/staalmannen/nativix
[8]: https://github.com/staalmannen/APExp
