#!/usr/bin/env python3
"""Build the LAN Gallery .eagleplugin package.

Only runtime resources are included — no docs, no nested installers, no
config/cache leftovers. An .eagleplugin is a plain ZIP.
"""
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'LAN Gallery.eagleplugin')

INCLUDE = [
    'manifest.json',
    'index.html',
    'logo.png',
    'js/panel.js',
    'js/qrcode.js',
    'js/service.js',
    'server/gallery.html',
    'server/server.js',
]

def main():
    missing = [f for f in INCLUDE if not os.path.isfile(os.path.join(ROOT, f))]
    if missing:
        sys.exit('missing runtime files: ' + ', '.join(missing))
    if os.path.exists(OUT):
        os.remove(OUT)
    with zipfile.ZipFile(OUT, 'w', zipfile.ZIP_DEFLATED) as z:
        for rel in INCLUDE:
            z.write(os.path.join(ROOT, rel), rel.replace(os.sep, '/'))
    with zipfile.ZipFile(OUT) as z:
        names = z.namelist()
        bad = z.testzip()
    assert bad is None, 'corrupt entry: ' + str(bad)
    assert sorted(names) == sorted(INCLUDE), names
    print('wrote %s (%d bytes, %d entries)' % (OUT, os.path.getsize(OUT), len(names)))
    for n in names:
        print('  ' + n)

if __name__ == '__main__':
    main()
