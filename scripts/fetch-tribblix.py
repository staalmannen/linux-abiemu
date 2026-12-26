#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Fetch an illumos SPARC root from Tribblix's package repository:

    scripts/fetch-tribblix.py DESTDIR [PACKAGE...]

Tribblix packages ("zaps") are zip files of SVR4 packages: the files
under PKG/reloc/, and PKG/pkgmap, which also lists the symbolic and
hard links and every file's mode.  Without a list the core packages are
fetched (core commands, devices, the core libraries, libm, ksh93).
"""
import io
import os
import sys
import urllib.request
import zipfile

REPO = 'https://pkgs.tribblix.org/illumos-m34.sparc/'
VERSION = '0.34'
CORE = ['SUNWcs', 'SUNWcsd', 'TRIBsys-library', 'TRIBsys-lib-math',
        'TRIBshell-ksh93']


def fetch(name):
    url = '%s%s.%s.zap' % (REPO, name, VERSION)
    print('  ' + url, flush=True)
    with urllib.request.urlopen(url, timeout=300) as r:
        return zipfile.ZipFile(io.BytesIO(r.read()))


def safe(root, path):
    dst = os.path.normpath(os.path.join(root, path.lstrip('/')))
    if dst != root and not dst.startswith(root + os.sep):
        raise ValueError('path outside the root: ' + path)
    return dst


def install(root, name):
    z = fetch(name)
    pfx = name + '/reloc/'
    for info in z.infolist():
        if not info.filename.startswith(pfx) or info.is_dir():
            continue
        dst = safe(root, info.filename[len(pfx):])
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst):
            os.unlink(dst)
        with open(dst, 'wb') as f:
            f.write(z.read(info))
    links = []
    for line in z.read(name + '/pkgmap').decode('latin-1').splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        kind = f[1]
        if kind in ('f', 'v', 'e') and len(f) >= 5:
            dst = safe(root, f[3])
            if os.path.isfile(dst):
                os.chmod(dst, int(f[4], 8) & 0o7777)
        elif kind == 'd' and len(f) >= 5:
            os.makedirs(safe(root, f[3]), exist_ok=True)
        elif kind in ('s', 'l'):
            path, target = f[3].split('=', 1)
            links.append((kind, path, target))
    # hard links after the files, symbolic ones as they are
    for kind, path, target in links:
        dst = safe(root, path)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst):
            os.unlink(dst)
        if kind == 's':
            os.symlink(target, dst)
        else:
            src = safe(root, target) if target.startswith('/') else \
                safe(root, os.path.join(os.path.dirname(path), target))
            if os.path.isfile(src):
                os.link(src, dst)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__.strip())
    root = os.path.abspath(sys.argv[1])
    os.makedirs(root, exist_ok=True)
    for name in sys.argv[2:] or CORE:
        install(root, name)
    for d in ('tmp', 'dev', 'proc'):
        os.makedirs(os.path.join(root, d), exist_ok=True)


if __name__ == '__main__':
    main()
