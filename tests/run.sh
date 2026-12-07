#!/bin/sh
# macOS tests of the platform-independent parts — leo vza
# needs Homebrew openssl@3 and, for the SPAKE2 test, `pip install cryptography`
set -e
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
O=${OPENSSL:-/opt/homebrew/opt/openssl@3}
OUT=${TMPDIR:-/tmp}/notessync-tests; mkdir -p "$OUT"
clang -fobjc-arc -framework Foundation -lz -I../src doctest.m ../src/NoteDoc.m -o "$OUT/doctest"
clang -fobjc-arc -Wno-deprecated-declarations -framework Foundation -I../src -I$O/include provertest.m ../src/Bridge.m ../src/Http.m \
  -L$O/lib -lssl -lcrypto -o "$OUT/provertest"
cp "$OUT/doctest" "$OUT/provertest" . 2>/dev/null || true
echo "== note documents (pyicloud's history rules)"; "$PY" -I docval.py "$PWD"
echo "== SPAKE2 prover vs independent verifier"; "$PY" -I verifier.py "$PWD/provertest"
rm -f doctest provertest *.bin t*.txt
