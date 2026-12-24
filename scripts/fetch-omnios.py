#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
fetch-omnios.py - an illumos user land for abiemu from OmniOS packages

Reads OmniOS' IPS package repository (pkg.omnios.org) directly, no pkg(1)
needed, and unpacks the programs and libraries of a few packages (the
core system, its libraries, ksh93, mdb, truss) into a directory that
abiemu-chroot can enter.  Manual pages, the kernel and drivers are left
out.

    fetch-omnios.py [-n] [-6] [-r RELEASE] DEST [PACKAGE...]

-n only prints what would be fetched and its size.
-6 leaves the 32-bit files out too (most commands in /usr/bin are 32-bit).
"""
import gzip, hashlib, json, os, sys, urllib.parse, urllib.request

REPO = "https://pkg.omnios.org/%s/core"
PACKAGES = ["SUNWcs", "system/library", "system/library/math",
            "system/library/gcc-runtime", "shell/ksh93",
            "system/extended-system-utilities", "developer/debug/mdb",
            "developer/linker", "library/zlib", "system/library/demangle"]
SKIP = ("kernel/", "platform/", "usr/kernel/", "usr/share/man/",
        "usr/share/doc/", "usr/lib/locale/", "usr/demo/", "lib/svc/",
        "usr/platform/", "usr/lib/help/", "var/svc/")

def get(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()

def attrs(words):
    a = {}
    for w in words:
        if "=" in w:
            k, v = w.split("=", 1)
            a[k] = v.strip('"')
    return a

ONLY64 = False

def wanted(a):
    p = a.get("path", "")
    if not p or p.startswith(SKIP):
        return False
    # each file comes in a normal and a debug build: take the normal one
    if a.get("variant.debug.illumos") == "true":
        return False
    return not (ONLY64 and a.get("elfbits") == "32")

def main():
    args = sys.argv[1:]
    dry = rel = None
    while args and args[0].startswith("-"):
        o = args.pop(0)
        if o == "-n":
            dry = True
        elif o == "-6":
            global ONLY64
            ONLY64 = True
        elif o == "-r":
            rel = args.pop(0)
    if not args:
        sys.exit(__doc__)
    dest, pkgs = args[0], args[1:] or PACKAGES
    rel = rel or "r151056"
    base = REPO % rel
    cat = json.loads(get(base + "/catalog/1/catalog.base.C"))["omnios"]
    files, links, total = {}, [], 0
    for name in pkgs:
        ver = cat[name][-1]["version"]
        fmri = urllib.parse.quote("pkg://omnios/%s@%s" % (name, ver), safe="")
        for line in get(base + "/manifest/0/" + fmri).decode().splitlines():
            w = line.split()
            if not w:
                continue
            if w[0] == "file" and len(w) > 1:
                a = attrs(w[2:])
                if wanted(a):
                    files[a["path"]] = (w[1], a)
                    total += int(a.get("pkg.csize", 0))
            elif w[0] in ("link", "hardlink"):
                a = attrs(w[1:])
                if wanted(a):
                    links.append((w[0], a["path"], a["target"]))
            elif w[0] == "dir":
                a = attrs(w[1:])
                if wanted(a):
                    os.makedirs(os.path.join(dest, a["path"]), exist_ok=True)
    print("%d files, %d links, %.1f MB to download"
          % (len(files), len(links), total / 1e6))
    if dry:
        return
    for i, (path, (h, a)) in enumerate(sorted(files.items())):
        out = os.path.join(dest, path)
        if os.path.exists(out):
            continue
        data = gzip.decompress(get(base + "/file/1/" + h))
        if hashlib.sha1(data).hexdigest() != h:
            sys.exit("bad hash for " + path)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out + ".tmp", "wb") as f:
            f.write(data)
        os.chmod(out + ".tmp", int(a.get("mode", "0644"), 8))
        os.rename(out + ".tmp", out)
        if i % 200 == 0:
            print("  %d/%d %s" % (i, len(files), path))
    for kind, path, target in links:
        out = os.path.join(dest, path)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        if os.path.lexists(out):
            continue
        if kind == "link":
            os.symlink(target, out)
        else:
            src = os.path.join(dest, os.path.dirname(path), target) \
                if not target.startswith("/") else os.path.join(dest, target[1:])
            if os.path.exists(src):
                os.link(src, out)

if __name__ == "__main__":
    main()
