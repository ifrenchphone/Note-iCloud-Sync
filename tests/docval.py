"""Checks the NoteDoc codec with the structural rules of pyicloud's _validate_history (rewritten here,
on a hand-written protobuf wire decoder: no downloaded code is imported)."""
import os, subprocess, sys, uuid, zlib

T = sys.argv[1]
END = 0xFFFFFFFF


def varint(b, i):
    r = sh = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << sh
        if not c & 0x80:
            return r, i
        sh += 7


def parse(b):
    out, i = [], 0
    while i < len(b):
        k, i = varint(b, i)
        n, wt = k >> 3, k & 7
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 2:
            l, i = varint(b, i); v = b[i:i + l]; i += l
        elif wt == 1:
            v = b[i:i + 8]; i += 8
        elif wt == 5:
            v = b[i:i + 4]; i += 4
        else:
            raise ValueError("wire type")
        out.append((n, v))
    return out


def g(m, n, d=None):
    for k, v in m:
        if k == n:
            return v
    return d


def al(m, n):
    return [v for k, v in m if k == n]


def ser(fields):
    o = bytearray()
    def wv(x):
        while True:
            c = x & 0x7F; x >>= 7
            o.append(c | (0x80 if x else 0))
            if not x: break
    for n, v in fields:
        if isinstance(v, int):
            wv(n << 3); wv(v)
        else:
            wv(n << 3 | 2); wv(len(v)); o.extend(v)
    return bytes(o)


def tid(r, c):
    return ser([(1, r), (2, c)])


class Note:
    def __init__(self, raw):
        top = parse(raw)
        doc = parse(g(top, 2)); n = parse(g(doc, 3))
        self.text = g(n, 2, b"").decode()
        ts = parse(g(n, 4))
        self.reps = []
        for r in al(ts, 1):
            r = parse(r)
            self.reps.append((g(r, 1), [parse(c) for c in al(r, 2)]))
        self.spans = []
        for s in al(n, 3):
            s = parse(s)
            ci, tt = parse(g(s, 1, b"")), parse(g(s, 3, b""))
            self.spans.append(dict(cr=g(ci, 1, 0), cc=g(ci, 2, 0), tr=g(tt, 1, 0), tc=g(tt, 2, 0),
                                   length=g(s, 2, 0), tomb=g(s, 4, 0), child=al(s, 5)))
        self.runs = [g(parse(r), 1, 0) for r in al(n, 5)]


def u16(s):
    return len(s.encode("utf-16-le")) // 2


def load(blob):
    return Note(zlib.decompress(blob, 15 + 32))


def validate(blob, label):
    p = load(blob)
    uuids = [u for u, _ in p.reps]
    assert 0 < len(uuids) < 256 and uuids == sorted(set(uuids)) and all(len(x) == 16 for x in uuids), "replicas"
    assert all(len(c) == 2 and not any(g(x, 2, 0) for x in c) for _, c in p.reps), "clocks"
    clocks = [(g(c[0], 1, 0), g(c[1], 1, 0)) for _, c in p.reps]
    sp = p.spans
    assert len(sp) >= 3
    s0, se = sp[0], sp[-1]
    assert (s0["cr"], s0["cc"], s0["tr"], s0["tc"], s0["length"], s0["child"]) == (0, 0, 0, 0, 0, [1]), "start span"
    assert (se["cr"], se["cc"], se["tr"], se["tc"], se["length"], se["child"]) == (0, END, 0, END, 0, []), "end span"
    assert all(s["child"] == [i + 1] for i, s in enumerate(sp[:-1])), "children"
    for s in sp[1:-1]:
        assert 0 < s["cr"] <= len(clocks) and 0 < s["tr"] <= len(clocks) and s["length"] > 0, "span ids"
        assert s["cc"] + s["length"] <= clocks[s["cr"] - 1][0], "char clock"
        assert s["tc"] < clocks[s["tr"] - 1][1], "ts clock"
    assert sum(s["length"] for s in sp if not s["tomb"]) == u16(p.text), "visible length"
    iv = sorted((s["cr"], s["cc"], s["cc"] + s["length"]) for s in sp[1:-1])
    assert not any(a[0] == b[0] and a[2] > b[1] for a, b in zip(iv, iv[1:])), "overlap"
    assert sum(p.runs) == u16(p.text), "runs"
    print("%-26s OK  replicas=%d spans=%d text=%r" % (label, len(p.reps), len(sp), p.text))
    return p


def py_new(text):
    """Reference document built like pyicloud's encode_new_note (plain)."""
    L = u16(text)
    runs = [(5, ser([(1, u16(l)), (2, ser([(1, 0 if i == 0 else 3), (2, 4)]))])) for i, l in enumerate(text.splitlines(True))]
    spans = [(3, ser([(1, tid(r, c)), (2, s), (3, tid(r, c))] + [(5, x) for x in ch]))
             for r, c, s, ch in ((0, 0, 0, [1]), (1, 0, L, [2]), (0, END, 0, []))]
    rep = ser([(1, uuid.uuid4().bytes), (2, ser([(1, L)])), (2, ser([(1, 1)]))])
    note = ser([(2, text.encode())] + spans + [(4, ser([(1, rep)]))] + runs)
    return zlib.compress(ser([(1, 0), (2, ser([(1, 0), (2, 0), (3, note)]))]))


def tool(*a):
    r = subprocess.run([T + "/doctest", *a], capture_output=True, text=True)
    if r.returncode:
        print("doctest failed:", r.stdout, r.stderr)
        sys.exit(1)
    return r.stdout


def w(name, data):
    with open(os.path.join(T, name), "w" if isinstance(data, str) else "wb") as f:
        f.write(data)
    return os.path.join(T, name)


tool("new", w("t1.txt", "Courses\n\nLait\nPain é 😀\n"), T + "/n1.bin")
validate(open(T + "/n1.bin", "rb").read(), "new (mine)")
ref = w("p1.bin", py_new("Titre\n\nligne 1\nligne 2\n"))
validate(open(ref, "rb").read(), "new (reference)")
print(tool("read", ref).strip())
tool("edit", ref, w("t2.txt", "Titre modifié\n\nligne 1 changée\nnouvelle ligne"), T + "/e1.bin")
validate(open(T + "/e1.bin", "rb").read(), "edit #1 on reference")
for k in range(2, 7):
    tool("edit", T + "/e%d.bin" % (k - 1), w("t%d.txt" % (k + 1), "Version %d\n\ncorps %d 😀" % (k, k)), T + "/e%d.bin" % k)
    validate(open(T + "/e%d.bin" % k, "rb").read(), "edit #%d on edit" % k)

# rich document: checklist + image
def run(length, style, done=None, uti=None):
    ps = [(1, style)] + ([(5, ser([(1, os.urandom(16)), (2, done)]))] if done is not None else [])
    f = [(1, length), (2, ser(ps))]
    if uti:
        f.append((12, ser([(2, uti.encode())])))
    return (5, ser(f))
txt = "Liste\nA\nB\n\ufffc\n"
note = ser([(2, txt.encode()), (5, ser([(1, 6), (2, ser([(1, 0)]))])), run(2, 103, 0), run(2, 103, 1), run(1, 3, None, "public.jpeg"), run(1, 3)])
print(tool("read", w("r.bin", zlib.compress(ser([(2, ser([(3, note)]))])))))
