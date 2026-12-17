#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Download an OCI image from Docker Hub and unpack it as a root tree.

usage: fetch-oci-rootfs.py [--layer-min BYTES] [--link-root DIR]
                           <repo> <tag> <arch> <outdir>
e.g.   fetch-oci-rootfs.py freebsd/freebsd-runtime 14.3 amd64 roots/freebsd

--layer-min only unpacks layers of at least that size (handy for images
that wrap a foreign root tree inside a Linux image).  Absolute symbolic
links are made relative, as if the image's root were DIR (--link-root,
default the image's own root): /libexec/ld.elf_so in bsd/usr/libexec
becomes ../../libexec/ld.elf_so with --link-root bsd.

The FreeBSD project publishes its base system as OCI images, which is
the easiest way to get a FreeBSD userland onto a Linux box.  Only the
Python standard library is needed.
"""
import json
import os
import sys
import tarfile
import tempfile
import urllib.request

ACCEPT = ",".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def get(url, headers, raw=False):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=300) as r:
        data = r.read()
    return data if raw else json.loads(data)


def main():
    args = sys.argv[1:]
    layer_min = 0
    link_root = ""
    while args and args[0].startswith("--"):
        if args[0] == "--layer-min":
            layer_min = int(args[1])
        elif args[0] == "--link-root":
            link_root = args[1].strip("/")
        else:
            sys.exit(__doc__)
        args = args[2:]
    repo, tag, arch, out = args[:4]
    tok = get("https://auth.docker.io/token?service=registry.docker.io"
              "&scope=repository:%s:pull" % repo, {})["token"]
    auth = {"Authorization": "Bearer " + tok}
    reg = "https://registry-1.docker.io/v2/" + repo
    m = get("%s/manifests/%s" % (reg, tag), dict(auth, Accept=ACCEPT))
    if "manifests" in m:
        d = [e["digest"] for e in m["manifests"]
             if e["platform"]["architecture"] == arch][0]
        m = get("%s/manifests/%s" % (reg, d), dict(auth, Accept=ACCEPT))
    os.makedirs(out, exist_ok=True)
    for layer in m["layers"]:
        if layer["size"] < layer_min:
            continue
        print("layer %s (%d bytes)" % (layer["digest"][:19], layer["size"]))
        blob = get("%s/blobs/%s" % (reg, layer["digest"]), auth, raw=True)
        with tempfile.NamedTemporaryFile() as f:
            f.write(blob)
            f.flush()
            unpack(f.name, out, link_root)


def unpack(path, out, link_root=""):
    """Unpack a layer.  Absolute symbolic links (/libexec/ld.elf_so) are
    made relative, so that they point into the tree, not at the host's
    files; anything that would land outside the tree is skipped."""
    with tarfile.open(path) as tf:
        for m in tf:
            if m.issym() and m.linkname.startswith("/"):
                target = os.path.join(link_root, m.linkname.lstrip("/"))
                m.linkname = os.path.relpath(target or ".",
                                             os.path.dirname(m.name) or ".")
            try:
                tf.extract(m, out, filter="data")
            except (tarfile.FilterError, OSError) as e:
                print("skipped %s: %s" % (m.name, e))


if __name__ == "__main__":
    main()
