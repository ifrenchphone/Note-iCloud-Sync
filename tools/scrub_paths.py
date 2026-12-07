#!/usr/bin/env python3
"""Replace the build machine's home path (/Users/<name>) in binaries by /build/// of the same length
(OpenSSL and usrsctp keep their build paths in the binary). usage: scrub_paths.py file... — leo vza"""
import os, re, sys
home = os.path.expanduser('~').encode()
for p in sys.argv[1:]:
    d = open(p, 'rb').read()
    n = d.count(home)
    if n:
        d = d.replace(home, b'/build' + b'/' * (len(home) - 6))
        open(p, 'wb').write(d)
    left = len(re.findall(rb'/Users/[A-Za-z0-9._-]+', d))
    print(f'{p}: {n} path(s) replaced, {left} /Users/... left')
