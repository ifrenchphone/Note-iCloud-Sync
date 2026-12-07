#!/usr/bin/env python3
"""Builds the Notes iCloud Sync .deb — leo vza
usage: python3 tools/make_deb.py VERSION OUT_DIR   (after ./build.sh)"""
import os, plistlib, shutil, struct, subprocess, sys, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION, OUT = sys.argv[1], sys.argv[2]
PKG = 'fr.leovza.notesicloudsync'
L = os.path.join(ROOT, 'build', 'layout')
shutil.rmtree(L, ignore_errors=True)
SUB = os.path.join(L, 'Library/MobileSubstrate/DynamicLibraries')
PREF = os.path.join(L, 'Library/PreferenceLoader/Preferences')
os.makedirs(SUB); os.makedirs(PREF); os.makedirs(os.path.join(L, 'DEBIAN'))
shutil.copy(os.path.join(ROOT, 'build/NotesSync.dylib'), SUB)
with open(os.path.join(SUB, 'NotesSync.plist'), 'wb') as f:
    plistlib.dump({'Filter': {'Bundles': ['com.apple.mobilenotes']}}, f)

D = 'fr.leovza.notessync'
prefs = {
    'title': 'Notes iCloud',
    'entry': {'cell': 'PSLinkCell', 'label': 'Notes iCloud', 'icon': 'NotesSync.png'},
    'items': [
        {'cell': 'PSGroupCell', 'label': 'Sync',
         'footerText': "In Notes, pull the list down to sync. The first time: Apple ID + password, then the "
                       "verification code (shown on your Apple devices, or by SMS)."},
        {'cell': 'PSSwitchCell', 'label': 'Sync with iCloud', 'key': 'enabled', 'default': True, 'defaults': D},
        {'cell': 'PSSwitchCell', 'label': 'Sync when Notes opens', 'key': 'autoSync', 'default': True, 'defaults': D},
        {'cell': 'PSGroupCell', 'label': 'Account',
         'footerText': "Turn on, then open Notes: the iCloud session is erased from this iPhone "
                       "(notes already on the iPhone stay there)."},
        {'cell': 'PSSwitchCell', 'label': 'Sign Out', 'key': 'signOut', 'default': False, 'defaults': D},
        {'cell': 'PSGroupCell',
         'footerText': f"Notes iCloud Sync {VERSION} by leo vza\niCloud Notes (CloudKit) <-> \"On My iPhone\" notes. "
                       "Lists, checklists and attachments are shown as text."},
    ],
}
with open(os.path.join(PREF, 'NotesSync.plist'), 'wb') as f:
    plistlib.dump(prefs, f)

def png(size):
    """Yellow note with ruled lines and a small blue cloud, rounded corners (iOS 6 settings icon)."""
    px = []
    r = size * 0.22
    for y in range(size):
        row = []
        for x in range(size):
            cx, cy = min(max(x + .5, r), size - r), min(max(y + .5, r), size - r)
            d = ((x + .5 - cx) ** 2 + (y + .5 - cy) ** 2) ** .5
            a = 255 if d <= r - .5 else (0 if d >= r + .5 else int(255 * (r + .5 - d)))
            c = (255, 214, 64)
            if y < size * 0.22: c = (196, 150, 70)                      # binding
            elif int(y - size * 0.22) % max(3, size // 7) == 0: c = (222, 186, 90)  # lines
            fx, fy = x / size, y / size                                  # cloud
            if ((fx - .58) ** 2 + (fy - .62) ** 2 < .045 or (fx - .42) ** 2 + (fy - .68) ** 2 < .03
                    or (fx - .72) ** 2 + (fy - .69) ** 2 < .025 or (.42 < fx < .72 and .66 < fy < .78)):
                c = (66, 150, 240)
            row.append(c + (a,))
        px.append(row)
    raw = b''.join(b'\0' + bytes(v for p in row for v in p) for row in px)
    def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))
open(os.path.join(PREF, 'NotesSync.png'), 'wb').write(png(29))
open(os.path.join(PREF, 'NotesSync@2x.png'), 'wb').write(png(58))

size_kb = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(L) for f in fs) // 1024 + 1
control = f"""Package: {PKG}
Name: Notes iCloud Sync
Version: {VERSION}
Architecture: iphoneos-arm
Section: Tweaks
Maintainer: leo vza
Author: leo vza
Installed-Size: {size_kb}
Depends: mobilesubstrate, preferenceloader, firmware (>= 6.0), firmware (<< 7.0)
Description: Your modern iCloud Notes in the iOS 6 Notes app, synced both ways.
 iCloud notes (CloudKit format of iOS 9+) show up under "On My iPhone"; notes created, edited or
 deleted on the iPhone are sent to iCloud. Pull the list down to sync (progress bar in the Notes
 style). Sign-in with your Apple ID + verification code (trusted devices or SMS). English / French.
 Settings: Settings > Notes iCloud.
"""
open(os.path.join(L, 'DEBIAN/control'), 'w').write(control)
for name, body in (('postinst', '#!/bin/sh\nkillall -9 MobileNotes 2>/dev/null\nexit 0\n'),
                   ('postrm', '#!/bin/sh\nkillall -9 MobileNotes 2>/dev/null\nexit 0\n')):
    p = os.path.join(L, 'DEBIAN', name)
    open(p, 'w').write(body); os.chmod(p, 0o755)
for dp, dns, fs in os.walk(L):
    for d in dns: os.chmod(os.path.join(dp, d), 0o755)
    for f in fs:
        p = os.path.join(dp, f)
        if not p.endswith(('postinst', 'postrm')): os.chmod(p, 0o755 if p.endswith('.dylib') else 0o644)
os.makedirs(OUT, exist_ok=True)
deb = os.path.join(OUT, f'{PKG}_{VERSION}_iphoneos-arm.deb')
env = dict(os.environ, COPYFILE_DISABLE='1')
subprocess.check_call(['dpkg-deb', '--root-owner-group', '-Zgzip', '-b', L, deb], env=env, stdout=subprocess.DEVNULL)
print(deb)
