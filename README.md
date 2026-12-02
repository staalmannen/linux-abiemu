# linux-abiemu

Run binaries of other Unix and Unix-like systems on a stock Linux kernel,
the way FreeBSD and NetBSD run Linux binaries.

This started as a revival of [linux-abi][1] (itself the successor of iBCS).
That 2.6-era code hooked into exec domains and the `lcall7` gate, and both
are long gone. It has been rewritten from scratch as loadable modules for
current kernels (developed and tested on 6.17) that need **no kernel
patches**. The old tree is kept in `legacy/` for reference.

| module            | runs                                   | tested with                                   |
|-------------------|----------------------------------------|-----------------------------------------------|
| `abiemu.ko`       | core: interception, exec, signals      | everything below                              |
| `abi_bsd.ko`      | code shared by the BSDs                |                                               |
| `abi_freebsd.ko`  | FreeBSD/amd64 ELF                      | FreeBSD 14.3 base system: `sh`, `ls`, `cp`, `dd`, … |
| `abi_netbsd.ko`   | NetBSD/amd64 ELF                       | NetBSD 10.1 base system: `sh`, `ls`, `df`, `stty`, … |
| `abi_openbsd.ko`  | OpenBSD/amd64 ELF                      | raw system call test programs only            |
| `abi_illumos.ko`  | illumos/amd64 ELF (OmniOS, SmartOS…)   | raw system call test programs only            |
| `abi_plan9.ko`    | Plan 9 (9front) amd64 a.out            | Plan 9 test programs (built with gcc)         |
| `abi_p9net.ko`    | Plan 9 `/net` (`cs`, `tcp`, `udp`)     | dial/announce/listen from a Plan 9 a.out      |
| `abi_p9draw.ko`   | Plan 9 `/dev/draw`, `/dev/mouse`, `/dev/cursor` | draw(3) protocol, output on the Linux frame buffer |

Real FreeBSD and NetBSD userlands pass the same shell workload: pipes, file
operations, symlinks, traps and signal handlers, job control, `wait`
statuses and here-documents. OpenBSD and illumos userlands could not be
downloaded in the development environment, so those personalities are only
exercised by the freestanding test programs in `tests/rawsys`.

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
(every distribution kernel has it). Only x86_64 is supported for now.

```
make                        # against the running kernel
make KVER=6.17.0-42-generic # or another installed one
make KDIR=/path/to/linux    # or a kernel build tree
sudo make modules_install
```

## Running a foreign system in a chroot

```
scripts/fetch-roots.sh /srv/roots      # FreeBSD 14.3 and NetBSD 10.1 trees
sudo scripts/abiemu-chroot freebsd /srv/roots/freebsd
sudo scripts/abiemu-chroot netbsd /srv/roots/netbsd /bin/ls -l /
```

`abiemu-chroot` loads the modules, mounts `devtmpfs` and a `tmpfs` on
`/tmp` inside the tree and chroots. For Plan 9 it also mounts `/net`,
`/dev/draw` and a `/env`, and links `/dev/mouse`, `/dev/cursor` and
`/dev/cons`.

FreeBSD's official `freebsd/freebsd-runtime` OCI image is a convenient
source of a FreeBSD base system. `scripts/fetch-oci-rootfs.py` unpacks any
OCI image with nothing but Python.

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
scripts/fetch-roots.sh                  # optional: real FreeBSD/NetBSD trees
make test KVER=6.17.0-42-generic        # needs qemu-system-x86_64 and busybox
```

Each suite boots the kernel in QEMU with a busybox initramfs:

* `rawsys`: libc-free programs for FreeBSD, NetBSD, OpenBSD and illumos.
* `plan9`: Plan 9 a.out programs covering the system calls, `/net` and
  `/dev/draw`. The last one also checks the frame buffer.
* `freebsd`, `netbsd`: a shell workload in a chroot of the real systems.

## Status and limitations

Working (tested):
* FreeBSD and NetBSD base system tools; OpenBSD and illumos basics.
* Processes, files, directories, pipes, terminals (termios), signals with
  handlers, resource limits, `sysctl` for the common nodes.
* Plan 9: the a.out loader and `_tos`, all file system calls with
  Plan 9 `Dir` records, `rfork` (name spaces, fd groups), `exec`, `exits`
  and `await`, notes, `alarm`, `rendezvous`, semaphores, `bind`, `mount` of
  9P servers (via the Linux 9P client, `trans=fd`), `/net`, `/dev/draw`.

Not done yet (roughly in order of importance):
* Sockets for the BSDs and illumos (`socket`, `connect`, …), and with them
  networking tools.
* Threads: FreeBSD `thr_new`/`_umtx_op`, NetBSD `_lwp_create`, OpenBSD
  `__tfork`/`futex`, illumos `lwp_create`. Single-threaded programs work.
* Plan 9 `rfork(RFMEM)`: a Linux thread cannot have a private stack at
  the same address, so it currently forks without sharing memory (this
  breaks libthread's `proccreate`). Also missing are `#` device paths,
  `/proc`, `/srv`, and Plan 9 i386 binaries (`int $64`, as in Glendix's
  samples).
* `/dev/draw`: overlapping windows have no occlusion or backing store
  (rio will draw, but windows paint over each other); arcs; line end
  styles.
* Other architectures, 32-bit binaries.

## History and references

The original linux-abi svn sources were downloaded 2018-07-02 from
SourceForge, and the Glendix git sources on the same day from GitHub.

1. linux-abi: http://linux-abi.sourceforge.net/
2. FreeBSD Linux emulation: https://svnweb.freebsd.org/base/head/sys/i386/linux/syscalls.master?view=log
3. NetBSD Linux emulation: http://cvsweb.netbsd.org/bsdweb.cgi/src/sys/compat/linux/arch/i386/syscalls.master?only_with_tag=MAIN
4. A question about BSD kernel syscalls/ABI: https://www.reddit.com/r/BSD/comments/8vysxg/a_question_about_bsd_kernel_syscallsabi/e1vj277/
5. Building external modules: https://docs.kernel.org/kbuild/modules.html
6. Glendix: https://github.com/anantn/glendix

[1]: http://linux-abi.sourceforge.net/
[6]: https://github.com/anantn/glendix
