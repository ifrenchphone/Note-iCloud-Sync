# Notes iCloud Sync

Your modern iCloud Notes in the **iOS 6** Notes app, synced both ways.

Since iOS 9, iCloud Notes are stored in CloudKit, a format the iOS 6 Notes app can't read, even
when your Apple ID signs in fine. This MobileSubstrate tweak talks to iCloud the way icloud.com does
and keeps the notes of the stock Notes app ("On My iPhone") in sync with your iCloud notes.

- iCloud → iPhone: new, edited and deleted notes.
- iPhone → iCloud: new notes, edits, and deletions (moved to "Recently Deleted").
- Pull down the notes list to sync. A progress bar in the iOS 6 Notes style (stitched leather,
  yellow paper, Marker Felt) shows each step. It also syncs when Notes opens.
- Sign-in with Apple ID + password, then a verification code: the code is pushed to your Apple
  devices (the same trusted-device prompt icloud.com uses) or sent by SMS.
- English and French UI.

Package: `fr.leovza.notesicloudsync` · iOS 6.x · needs MobileSubstrate and PreferenceLoader.

## How it works

| Part | File |
| --- | --- |
| HTTPS on OpenSSL 1.1.1w, with the DigiCert / Apple roots iOS 6 lacks; certificate and host name checked | `src/Http.m`, `src/roots.h` |
| Apple web sign-in: SRP-6a (s2k / s2k_fo), 2FA, `2sv/trust`, `accountLogin`, PCS consent for Advanced Data Protection | `src/ICloud.m`, `src/srp.c` |
| Trusted-device prompt ("HSA2 bridge"): WebSocket to Apple's web push service, bridge steps, SPAKE2 (P-256 + scrypt), AES-GCM code | `src/Bridge.m` |
| Notes documents: zlib + protobuf; edits extend the CRDT history (new replica, old text tombstoned) | `src/NoteDoc.m` |
| CloudKit sync (`changes/zone`, `records/modify`, `records/lookup`) and Notes.framework (Core Data) bridge, UI | `src/Tweak.m` |

Rules:

- **Notes with checklists, lists or attachments** are shown as text (☐ / ☑ / [image]). If one of
  them is edited on iOS 6, the edit is uploaded as a new note and the original stays untouched.
- **Edited on both sides:** the iCloud version wins and the iPhone version is kept as a copy.
- **Safety net:** if most linked notes disappear from the iPhone at once, nothing is deleted on
  iCloud; they are downloaded again instead.
- **Not synced yet:** folders (everything goes into one list), locked notes, shared notes.

State lives in `/var/mobile/Library/Notes/NotesSync/` (`state.plist`, `records/`, `sync.log`).
The password is kept in the keychain when available.

## Build

Requirements: macOS with the Command Line Tools, [Theos](https://theos.dev) with the iPhoneOS 9.3 SDK
(`~/theos/sdks/iPhoneOS9.3.sdk`), `ldid`, `dpkg-deb`.

```sh
./build.sh                               # build/NotesSync.dylib (armv7, iOS 6, ldid-signed)
python3 tools/make_deb.py 1.1.0 build    # build/fr.leovza.notesicloudsync_1.1.0_iphoneos-arm.deb
```

`deps/openssl` holds OpenSSL 1.1.1w built for armv7 (static). `stub/` holds minimal `.tbd` stubs
(the current linker can't read the 9.3 SDK's own). UIKit, CoreData and Notes.framework symbols are
resolved at load time inside the Notes app.

Tests on macOS (note codec and SPAKE2 prover; needs Homebrew `openssl@3` and Python `cryptography`):

```sh
PYTHON=/path/to/python-with-cryptography ./tests/run.sh
```

## Credits

- Protocol knowledge from [pyicloud](https://github.com/timlaing/pyicloud) (MIT): web sign-in,
  trusted-device bridge, Notes CloudKit records and edit format. Reimplemented here in
  Objective-C / C.
- [OpenSSL](https://www.openssl.org) 1.1.1w, under the OpenSSL / SSLeay license (`deps/openssl/LICENSE`).
- Notes.framework headers of iOS 6.1 from [nst/iOS-Runtime-Headers](https://github.com/nst/iOS-Runtime-Headers).
- Built with the help of Claude (Anthropic).

Unofficial project, not affiliated with Apple. Back up your notes before the first sync.

© 2026 leo vza, MIT license (see `LICENSE`).
