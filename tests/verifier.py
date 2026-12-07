"""Independent SPAKE2 verifier (server side) written from the protocol description, drives provertest."""
import base64, hashlib, hmac, os, subprocess, sys
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
def dec(h):
    r = bytes.fromhex(h)
    if r[0] == 4: return (int.from_bytes(r[1:33], 'big'), int.from_bytes(r[33:], 'big'))
    x = int.from_bytes(r[1:], 'big'); y = pow((x**3 + A*x + B) % P, (P + 1)//4, P)
    if y & 1 != r[0] & 1: y = P - y
    return (x, y)
def enc(p): return b'\x04' + p[0].to_bytes(32, 'big') + p[1].to_bytes(32, 'big')
def add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0: return None
    l = (3*p[0]*p[0] + A) * pow(2*p[1], -1, P) if p == q else (q[1]-p[1]) * pow(q[0]-p[0], -1, P)
    l %= P; x = (l*l - p[0] - q[0]) % P
    return (x, (l*(p[0]-x) - p[1]) % P)
def mul(p, k):
    k %= n; r = None
    while k:
        if k & 1: r = add(r, p)
        p = add(p, p); k >>= 1
    return r
def neg(p): return (p[0], (-p[1]) % P)
M = dec("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f")
N = dec("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")
def hk(ikm, info, L):
    prk = hmac.new(b'\0'*32, ikm, hashlib.sha256).digest(); out = b''; prev = b''; c = 1
    while len(out) < L:
        prev = hmac.new(prk, prev + info + bytes([c]), hashlib.sha256).digest(); out += prev; c += 1
    return out[:L]
def lp(*parts): return b''.join(len(x).to_bytes(8, 'little') + x for x in parts)

def run(code_client, code_server):
    salt = os.urandom(16)
    d = Scrypt(salt=salt, length=64, n=16384, r=8, p=1).derive(code_server.encode())
    w0, w1 = int.from_bytes(d[:32], 'big'), int.from_bytes(d[32:], 'big')
    y = int.from_bytes(os.urandom(32), 'big') % n or 1
    pr = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def send(s): pr.stdin.write(s + "\n"); pr.stdin.flush()
    send(base64.b64encode(salt).decode()); send(code_client)
    X = dec(pr.stdout.readline().strip())
    Yp = add(mul(G, y), mul(N, w0))
    Yhex = bytes([2 + (Yp[1] & 1)]) + Yp[0].to_bytes(32, 'big')   # server sends a compressed point
    send(Yhex.hex())
    adj = add(X, neg(mul(M, w0)))
    Z = mul(adj, y); V = mul(mul(G, w1), y)
    t = lp(b"SPAKE2Web", b"com.apple.security.webprover", b"com.apple.security.webverifier", enc(M), enc(N), enc(X), enc(Yp), enc(Z), enc(V),
           w0.to_bytes(max(1, (w0.bit_length() + 7)//8), 'big'))
    dg = hashlib.sha256(t).digest()
    conf = hk(dg, b"ConfirmationKeys", 64); cc, cs = conf[:32], conf[32:]
    shared = hk(dg, b"SharedKey", 32)
    client_conf = pr.stdout.readline().strip()
    exp_client = hmac.new(cc, Yhex, hashlib.sha256).hexdigest()
    send(hmac.new(cs, enc(X), hashlib.sha256).hexdigest())
    ok = pr.stdout.readline().strip()
    vk = hk(shared, b"webVerifier", 32); iv = os.urandom(12)
    ct = AESGCM(vk).encrypt(iv, b"492817", b"\x00")
    send(base64.b64encode(b"\x00" + iv + ct[-16:] + ct[:-16]).decode())
    decrypted = pr.stdout.readline().strip()
    pr.wait()
    return client_conf == exp_client, ok, decrypted
print("same code  :", run("123456", "123456"))
print("wrong code :", run("654321", "123456"))
