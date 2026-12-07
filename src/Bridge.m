// Apple's HSA2 trusted-device bridge — leo vza (see Bridge.h)
#import "Bridge.h"
#import "Loc.h"
#import "Http.h"
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#define BLOG(fmt, ...) NSLog(@"[NotesSync] bridge: " fmt, ##__VA_ARGS__)

#pragma mark - tiny protobuf

static void pbVarint(NSMutableData *o, uint64_t v) {
    uint8_t b[10]; int k = 0;
    do { uint8_t c = v & 0x7f; v >>= 7; if (v) c |= 0x80; b[k++] = c; } while (v);
    [o appendBytes:b length:k];
}
static void pbBytes(NSMutableData *o, int num, NSData *d) { pbVarint(o, ((uint64_t)num << 3) | 2); pbVarint(o, d.length); [o appendData:d]; }
static void pbUint(NSMutableData *o, int num, uint64_t v) { pbVarint(o, (uint64_t)num << 3); pbVarint(o, v); }

// field number -> array of NSData (length-delimited) or NSNumber (varint)
static NSDictionary *pbDecode(NSData *data) {
    const uint8_t *p = data.bytes; size_t n = data.length, i = 0;
    NSMutableDictionary *f = [NSMutableDictionary dictionary];
    while (i < n) {
        uint64_t key = 0, v = 0; int sh = 0;
        while (i < n) { uint8_t b = p[i++]; key |= (uint64_t)(b & 0x7f) << sh; sh += 7; if (!(b & 0x80)) break; }
        int num = (int)(key >> 3), wt = (int)(key & 7);
        id val;
        if (wt == 0) {
            sh = 0;
            while (i < n) { uint8_t b = p[i++]; v |= (uint64_t)(b & 0x7f) << sh; sh += 7; if (!(b & 0x80)) break; }
            val = @(v);
        } else if (wt == 2) {
            sh = 0;
            while (i < n) { uint8_t b = p[i++]; v |= (uint64_t)(b & 0x7f) << sh; sh += 7; if (!(b & 0x80)) break; }
            if (v > n - i) return nil;
            val = [data subdataWithRange:NSMakeRange(i, (NSUInteger)v)]; i += (size_t)v;
        } else return nil;
        NSMutableArray *a = f[@(num)] ?: (f[@(num)] = [NSMutableArray array]);
        [a addObject:val];
    }
    return f;
}
static id pbFirst(NSDictionary *f, int num) { NSArray *a = f[@(num)]; return a.count ? a[0] : nil; }
static uint64_t pbNum(NSDictionary *f, int num) { id v = pbFirst(f, num); return [v isKindOfClass:[NSNumber class]] ? [v unsignedLongLongValue] : 0; }

static NSString *hexOf(NSData *d) {
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    const uint8_t *p = d.bytes;
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

#pragma mark - SPAKE2 prover

static EC_GROUP *p256(void) {
    static EC_GROUP *g;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1); });
    return g;
}
static EC_POINT *pointFromHex(const char *hex, BN_CTX *ctx) {
    BIGNUM *b = NULL; BN_hex2bn(&b, hex);
    uint8_t buf[65]; int n = BN_bn2binpad(b, buf, 33);
    BN_free(b);
    EC_POINT *pt = EC_POINT_new(p256());
    if (n != 33 || EC_POINT_oct2point(p256(), pt, buf, 33, ctx) != 1) { EC_POINT_free(pt); return NULL; }
    return pt;
}
static NSData *encodePoint(const EC_POINT *pt, BN_CTX *ctx) {
    uint8_t buf[65];
    if (EC_POINT_is_at_infinity(p256(), pt)) return nil;
    size_t n = EC_POINT_point2oct(p256(), pt, POINT_CONVERSION_UNCOMPRESSED, buf, sizeof buf, ctx);
    return n == 65 ? [NSData dataWithBytes:buf length:65] : nil;
}
static NSData *hkdf(NSData *ikm, NSString *info, size_t length) {
    uint8_t salt[32] = {0}, prk[32], prev[32];
    unsigned int l = 32;
    HMAC(EVP_sha256(), salt, 32, ikm.bytes, ikm.length, prk, &l);
    NSMutableData *out = [NSMutableData data];
    NSData *inf = [info dataUsingEncoding:NSUTF8StringEncoding];
    size_t prevLen = 0;
    for (uint8_t counter = 1; out.length < length; counter++) {
        NSMutableData *m = [NSMutableData dataWithBytes:prev length:prevLen];
        [m appendData:inf];
        [m appendBytes:&counter length:1];
        HMAC(EVP_sha256(), prk, 32, m.bytes, m.length, prev, &l);
        prevLen = 32;
        [out appendBytes:prev length:32];
    }
    out.length = length;
    return out;
}
static NSData *hmac256(NSData *key, NSData *msg) {
    uint8_t o[32]; unsigned int l = 32;
    HMAC(EVP_sha256(), key.bytes, (int)key.length, msg.bytes, msg.length, o, &l);
    return [NSData dataWithBytes:o length:32];
}
static void lp(NSMutableData *t, NSData *part) {
    uint64_t n = part.length;
    uint8_t le[8];
    for (int i = 0; i < 8; i++) le[i] = (uint8_t)(n >> (8 * i));
    [t appendBytes:le length:8];
    [t appendData:part];
}

static const char *kM = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
static const char *kN = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";

@implementation HSAProver {
    BIGNUM *_x, *_w0, *_w1, *_w0r, *_w1r;
    NSData *_shareP, *_shareV, *_confirmServer, *_sharedKey, *_verifierKey, *_confirmClient;
    BOOL _ok;
}

- (instancetype)initWithSalt:(NSData *)salt code:(NSString *)code {
    if (!(self = [super init])) return nil;
    NSData *pw = [code dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t d[64];
    if (EVP_PBE_scrypt(pw.bytes, pw.length, salt.bytes, salt.length, 16384, 8, 1, 64 * 1024 * 1024, d, 64) != 1) return nil;
    BN_CTX *ctx = BN_CTX_new();
    const BIGNUM *order = EC_GROUP_get0_order(p256());
    _w0 = BN_bin2bn(d, 32, NULL); _w1 = BN_bin2bn(d + 32, 32, NULL);
    _w0r = BN_new(); _w1r = BN_new();
    BN_nnmod(_w0r, _w0, order, ctx); BN_nnmod(_w1r, _w1, order, ctx);
    _x = BN_new();
    do { BN_rand_range(_x, order); } while (BN_is_zero(_x));
    // X = x*G + w0*M
    EC_POINT *M = pointFromHex(kM, ctx), *X = EC_POINT_new(p256());
    EC_POINT_mul(p256(), X, _x, M, _w0r, ctx);
    _shareP = encodePoint(X, ctx);
    EC_POINT_free(M); EC_POINT_free(X);
    BN_CTX_free(ctx);
    memset(d, 0, sizeof d);
    _ok = _shareP != nil;
    return _ok ? self : nil;
}

- (void)dealloc {
    BN_clear_free(_x); BN_clear_free(_w0); BN_clear_free(_w1); BN_clear_free(_w0r); BN_clear_free(_w1r);
}

- (NSData *)message1 { return _shareP; }

- (NSData *)processMessage1:(NSData *)server {
    BN_CTX *ctx = BN_CTX_new();
    EC_POINT *Y = EC_POINT_new(p256()), *N = pointFromHex(kN, ctx), *M = pointFromHex(kM, ctx);
    EC_POINT *T = EC_POINT_new(p256()), *A = EC_POINT_new(p256()), *Z = EC_POINT_new(p256()), *V = EC_POINT_new(p256());
    NSData *result = nil;
    if (EC_POINT_oct2point(p256(), Y, server.bytes, server.length, ctx) == 1 && !EC_POINT_is_at_infinity(p256(), Y)) {
        // A = Y - w0*N ; Z = x*A ; V = w1*A
        EC_POINT_mul(p256(), T, NULL, N, _w0r, ctx);
        EC_POINT_invert(p256(), T, ctx);
        EC_POINT_add(p256(), A, Y, T, ctx);
        EC_POINT_mul(p256(), Z, NULL, A, _x, ctx);
        EC_POINT_mul(p256(), V, NULL, A, _w1r, ctx);
        NSData *eM = encodePoint(M, ctx), *eN = encodePoint(N, ctx), *eY = encodePoint(Y, ctx), *eZ = encodePoint(Z, ctx), *eV = encodePoint(V, ctx);
        if (eM && eN && eY && eZ && eV) {
            NSMutableData *t = [NSMutableData data];
            lp(t, [@"SPAKE2Web" dataUsingEncoding:NSUTF8StringEncoding]);
            lp(t, [@"com.apple.security.webprover" dataUsingEncoding:NSUTF8StringEncoding]);
            lp(t, [@"com.apple.security.webverifier" dataUsingEncoding:NSUTF8StringEncoding]);
            lp(t, eM); lp(t, eN); lp(t, _shareP); lp(t, eY); lp(t, eZ); lp(t, eV);
            uint8_t w0b[64]; int n = BN_bn2bin(_w0, w0b);
            if (n == 0) { w0b[0] = 0; n = 1; }
            lp(t, [NSData dataWithBytes:w0b length:(NSUInteger)n]);
            uint8_t digest[32];
            SHA256(t.bytes, t.length, digest);
            NSData *dg = [NSData dataWithBytes:digest length:32];
            NSData *conf = hkdf(dg, @"ConfirmationKeys", 64);
            _confirmClient = [conf subdataWithRange:NSMakeRange(0, 32)];
            _confirmServer = [conf subdataWithRange:NSMakeRange(32, 32)];
            _sharedKey = hkdf(dg, @"SharedKey", 32);
            _shareV = [server copy];
            result = hmac256(_confirmClient, _shareV);
        }
    }
    EC_POINT_free(Y); EC_POINT_free(N); EC_POINT_free(M); EC_POINT_free(T); EC_POINT_free(A); EC_POINT_free(Z); EC_POINT_free(V);
    BN_CTX_free(ctx);
    return result;
}

- (BOOL)processMessage2:(NSData *)serverConfirmation {
    if (!_confirmServer) return NO;
    NSData *expected = hmac256(_confirmServer, _shareP);
    if (serverConfirmation.length != 32 || CRYPTO_memcmp(expected.bytes, serverConfirmation.bytes, 32) != 0) return NO;
    _verifierKey = hkdf(_sharedKey, @"webVerifier", 32);
    return YES;
}

- (NSString *)decrypt:(NSData *)payload {
    if (!_verifierKey || payload.length < 1 + 12 + 16) return nil;
    const uint8_t *p = payload.bytes;
    if (p[0] != 0) return nil;
    const uint8_t *iv = p + 1, *tag = p + 13, *ct = p + 29;
    int ctlen = (int)payload.length - 29, len = 0, fin = 0;
    NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)ctlen + 16];
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    BOOL ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1
        && EVP_DecryptInit_ex(c, NULL, NULL, _verifierKey.bytes, iv) == 1
        && EVP_DecryptUpdate(c, NULL, &len, p, 1) == 1      // AAD = version byte
        && EVP_DecryptUpdate(c, out.mutableBytes, &len, ct, ctlen) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1
        && EVP_DecryptFinal_ex(c, (uint8_t *)out.mutableBytes + len, &fin) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) return nil;
    out.length = (NSUInteger)(len + fin);
    return [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding];
}
@end

#pragma mark - WebSocket

@interface BridgeSocket : NSObject
- (instancetype)initWithURLPath:(NSString *)path host:(NSString *)host origin:(NSString *)origin ua:(NSString *)ua error:(NSString **)err;
- (BOOL)sendBinary:(NSData *)d;
- (NSData *)readMessage;   // nil = closed / timeout
- (void)close;
@end

@implementation BridgeSocket {
    TLSConn _c;
    NSMutableData *_buf;
    BOOL _open;
}

- (BOOL)fill:(NSUInteger)want {
    uint8_t tmp[8192];
    while (_buf.length < want) {
        int r = TLSRead(&_c, tmp, sizeof tmp);
        if (r <= 0) return NO;
        [_buf appendBytes:tmp length:(NSUInteger)r];
    }
    return YES;
}
- (NSData *)take:(NSUInteger)n {
    if (![self fill:n]) return nil;
    NSData *d = [_buf subdataWithRange:NSMakeRange(0, n)];
    [_buf replaceBytesInRange:NSMakeRange(0, n) withBytes:NULL length:0];
    return d;
}

- (instancetype)initWithURLPath:(NSString *)path host:(NSString *)host origin:(NSString *)origin ua:(NSString *)ua error:(NSString **)err {
    if (!(self = [super init])) return nil;
    _buf = [NSMutableData data];
    if (!TLSOpen(host, 443, &_c, err)) return nil;
    uint8_t k[16]; RAND_bytes(k, 16);
    NSString *key = B64Enc([NSData dataWithBytes:k length:16]);
    NSString *req = [NSString stringWithFormat:@"GET %@ HTTP/1.1\r\nHost: %@\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: %@\r\n"
                     "User-Agent: %@\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %@\r\n\r\n", path, host, origin, ua, key];
    NSData *rd = [req dataUsingEncoding:NSUTF8StringEncoding];
    if (!TLSWriteAll(&_c, rd.bytes, rd.length)) { if (err) *err = TR(@"WebSocket : envoi impossible", @"WebSocket: send failed"); TLSClose(&_c); return nil; }
    NSData *sep = [NSData dataWithBytes:"\r\n\r\n" length:4];
    NSRange e;
    while ((e = [_buf rangeOfData:sep options:0 range:NSMakeRange(0, _buf.length)]).location == NSNotFound) {
        if (![self fill:_buf.length + 1] || _buf.length > 65536) { if (err) *err = TR(@"WebSocket : pas de réponse", @"WebSocket: no answer"); TLSClose(&_c); return nil; }
    }
    NSString *head = [[NSString alloc] initWithData:[_buf subdataWithRange:NSMakeRange(0, e.location)] encoding:NSISOLatin1StringEncoding];
    [_buf replaceBytesInRange:NSMakeRange(0, e.location + 4) withBytes:NULL length:0];
    NSArray *lines = [head componentsSeparatedByString:@"\r\n"];
    if ([lines[0] rangeOfString:@" 101 "].location == NSNotFound) {
        if (err) *err = [NSString stringWithFormat:TR(@"WebSocket refusé (%@)", @"WebSocket refused (%@)"), lines[0]];
        TLSClose(&_c); return nil;
    }
    NSString *accept = nil;
    for (NSString *l in lines) {
        NSRange c = [l rangeOfString:@":"];
        if (c.location != NSNotFound && [[[l substringToIndex:c.location] lowercaseString] isEqualToString:@"sec-websocket-accept"])
            accept = [[l substringFromIndex:c.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    }
    NSData *kg = [[key stringByAppendingString:@"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"] dataUsingEncoding:NSASCIIStringEncoding];
    uint8_t h[20]; SHA1(kg.bytes, kg.length, h);
    if (![accept isEqualToString:B64Enc([NSData dataWithBytes:h length:20])]) {
        if (err) *err = TR(@"WebSocket : clé d'acceptation invalide", @"WebSocket: invalid accept key");
        TLSClose(&_c); return nil;
    }
    _open = YES;
    return self;
}

- (BOOL)sendFrame:(int)opcode payload:(NSData *)p {
    if (!_open) return NO;
    NSMutableData *f = [NSMutableData data];
    uint8_t b0 = 0x80 | (uint8_t)opcode;
    [f appendBytes:&b0 length:1];
    NSUInteger n = p.length;
    if (n < 126) { uint8_t b = 0x80 | (uint8_t)n; [f appendBytes:&b length:1]; }
    else if (n < 65536) { uint8_t b[3] = {0x80 | 126, (uint8_t)(n >> 8), (uint8_t)n}; [f appendBytes:b length:3]; }
    else { uint8_t b[9] = {0x80 | 127}; for (int i = 0; i < 8; i++) b[8 - i] = (uint8_t)((uint64_t)n >> (8 * i)); [f appendBytes:b length:9]; }
    uint8_t mask[4]; RAND_bytes(mask, 4);
    [f appendBytes:mask length:4];
    NSMutableData *m = [p mutableCopy];
    uint8_t *mb = m.mutableBytes;
    for (NSUInteger i = 0; i < n; i++) mb[i] ^= mask[i % 4];
    [f appendData:m];
    return TLSWriteAll(&_c, f.bytes, f.length);
}
- (BOOL)sendBinary:(NSData *)d { return [self sendFrame:2 payload:d]; }

- (NSData *)readMessage {
    NSMutableData *msg = [NSMutableData data];
    while (_open) {
        NSData *h = [self take:2];
        if (!h) return nil;
        const uint8_t *hb = h.bytes;
        int op = hb[0] & 0x0f; BOOL fin = (hb[0] & 0x80) != 0, masked = (hb[1] & 0x80) != 0;
        uint64_t len = hb[1] & 0x7f;
        if (len == 126) { NSData *x = [self take:2]; if (!x) return nil; const uint8_t *b = x.bytes; len = ((uint64_t)b[0] << 8) | b[1]; }
        else if (len == 127) { NSData *x = [self take:8]; if (!x) return nil; const uint8_t *b = x.bytes; len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | b[i]; }
        if (len > 8u * 1024 * 1024) return nil;
        NSData *mk = masked ? [self take:4] : nil;
        NSData *pl = [self take:(NSUInteger)len];
        if (!pl || (masked && !mk)) return nil;
        if (masked) {
            NSMutableData *u = [pl mutableCopy]; uint8_t *ub = u.mutableBytes; const uint8_t *k = mk.bytes;
            for (NSUInteger i = 0; i < u.length; i++) ub[i] ^= k[i % 4];
            pl = u;
        }
        if (op == 8) { _open = NO; return nil; }
        if (op == 9) { [self sendFrame:10 payload:pl]; continue; }
        if (op == 10) continue;
        [msg appendData:pl];
        if (fin) return msg;
    }
    return nil;
}

- (void)close {
    if (_open) [self sendFrame:8 payload:[NSData data]];
    _open = NO;
    TLSClose(&_c);
}
- (void)dealloc { TLSClose(&_c); }
@end

#pragma mark - bridge flow

static NSDictionary *extractJSON(NSData *payload) {
    id j = [NSJSONSerialization JSONObjectWithData:payload options:0 error:nil];
    if ([j isKindOfClass:[NSDictionary class]]) return j;
    NSString *t = [[NSString alloc] initWithData:payload encoding:NSUTF8StringEncoding];
    if (!t) t = [[NSString alloc] initWithData:payload encoding:NSISOLatin1StringEncoding];
    for (NSUInteger start = 0; start < t.length; start++) {
        if ([t characterAtIndex:start] != '{') continue;
        int depth = 0; BOOL inStr = NO, esc = NO;
        for (NSUInteger i = start; i < t.length; i++) {
            unichar c = [t characterAtIndex:i];
            if (inStr) { if (esc) esc = NO; else if (c == '\\') esc = YES; else if (c == '"') inStr = NO; continue; }
            if (c == '"') inStr = YES;
            else if (c == '{') depth++;
            else if (c == '}' && --depth == 0) {
                NSData *d = [[t substringWithRange:NSMakeRange(start, i - start + 1)] dataUsingEncoding:NSUTF8StringEncoding];
                id o = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
                if ([o isKindOfClass:[NSDictionary class]]) return o;
                break;
            }
        }
    }
    return nil;
}

static NSString *str(id v) { return [v isKindOfClass:[NSString class]] ? v : ([v isKindOfClass:[NSNumber class]] ? [v stringValue] : nil); }

@implementation HSABridge {
    BridgeSocket *_ws;
    BridgePost _post;
    NSString *_topic, *_topicHash, *_pushToken, *_session;
    NSDictionary *_last;   // last push payload
}

- (BOOL)usesLegacyVerifier { return [str(_last[@"txnid"]) hasSuffix:@"_W"]; }

// next push for our topic (acks every push)
- (NSDictionary *)waitPush:(NSString **)err {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:30];
    while ([deadline timeIntervalSinceNow] > 0) {
        NSData *m = [_ws readMessage];
        if (!m) { if (err) *err = TR(@"connexion aux notifications Apple coupée", @"connection to Apple push closed"); return nil; }
        NSDictionary *f = pbDecode(m);
        NSData *sub = pbFirst(f, 3);
        if ([sub isKindOfClass:[NSData class]]) {
            uint64_t st = pbNum(pbDecode(sub), 3);
            if (st != 0) { if (err) *err = [NSString stringWithFormat:TR(@"abonnement refusé (%llu)", @"subscription refused (%llu)"), st]; return nil; }
        }
        NSData *push = pbFirst(f, 2);
        if (![push isKindOfClass:[NSData class]]) continue;
        NSDictionary *pf = pbDecode(push);
        NSData *topic = pbFirst(pf, 1);
        uint64_t mid = pbNum(pf, 2);
        NSData *payload = pbFirst(pf, 4);
        NSMutableData *ack = [NSMutableData data], *inner = [NSMutableData data];
        pbBytes(inner, 1, [topic isKindOfClass:[NSData class]] ? topic : [NSData data]);
        pbUint(inner, 2, mid);
        pbBytes(ack, 2, inner);
        [_ws sendBinary:ack];
        NSString *th = [topic isKindOfClass:[NSData class]] ? hexOf(topic) : @"";
        NSString *tn = [topic isKindOfClass:[NSData class]] ? [[NSString alloc] initWithData:topic encoding:NSUTF8StringEncoding] : nil;
        if (![th isEqualToString:_topicHash] && ![tn isEqualToString:_topic]) continue;
        NSDictionary *j = [payload isKindOfClass:[NSData class]] ? extractJSON(payload) : nil;
        if (!j) { if (err) *err = TR(@"notification illisible", @"unreadable push"); return nil; }
        NSString *sid = str(j[@"sessionUUID"]) ?: str(j[@"flowid"]);
        if (!sid.length) { if (err) *err = TR(@"notification sans session", @"push without session"); return nil; }
        return j;
    }
    if (err) *err = TR(@"délai dépassé en attendant Apple", @"timed out waiting for Apple");
    return nil;
}

+ (instancetype)startWithBridgeData:(NSDictionary *)bd userAgent:(NSString *)ua post:(BridgePost)post error:(NSString **)error {
    HSABridge *b = [HSABridge new];
    return [b start:bd ua:ua post:post error:error] ? b : nil;
}

- (BOOL)start:(NSDictionary *)bd ua:(NSString *)ua post:(BridgePost)post error:(NSString **)error {
    _post = post;
    _topic = str(bd[@"apnsTopic"]);
    NSString *host = nil, *wsu = str(bd[@"webSocketUrl"]);
    if (wsu.length) {
        NSURL *u = [wsu rangeOfString:@"://"].location != NSNotFound ? [NSURL URLWithString:wsu] : nil;
        host = u.host ?: [wsu componentsSeparatedByString:@"/"][0];
    } else if ([str(bd[@"apnsEnvironment"]) isEqualToString:@"prod"]) host = @"websocket.push.apple.com";
    else if ([str(bd[@"apnsEnvironment"]) isEqualToString:@"sandbox"]) host = @"websocket.sandbox.push.apple.com";
    if (!_topic.length || !host.length) { if (error) *error = TR(@"données du bridge incomplètes", @"incomplete bridge data"); return NO; }
    NSData *td = [_topic dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t th[20]; SHA1(td.bytes, td.length, th);
    _topicHash = hexOf([NSData dataWithBytes:th length:20]);

    // ephemeral P-256 key, signed nonce
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!key || EC_KEY_generate_key(key) != 1) { EC_KEY_free(key); if (error) *error = TR(@"clé EC", @"EC key"); return NO; }
    uint8_t pub[65];
    EC_POINT_point2oct(p256(), EC_KEY_get0_public_key(key), POINT_CONVERSION_UNCOMPRESSED, pub, 65, NULL);
    uint64_t ts = (uint64_t)([NSDate date].timeIntervalSince1970 * 1000);
    NSString *err = nil;
    BOOL ok = NO;
    for (int attempt = 0; attempt < 2 && !ok; attempt++) {
        uint8_t nonce[17]; nonce[0] = 0;
        for (int i = 0; i < 8; i++) nonce[1 + i] = (uint8_t)(ts >> (56 - 8 * i));
        RAND_bytes(nonce + 9, 8);
        uint8_t dg[32]; SHA256(nonce, 17, dg);
        uint8_t sig[80]; unsigned int sl = sizeof sig;
        ECDSA_sign(0, dg, 32, sig, &sl, key);
        NSMutableData *sigEnv = [NSMutableData dataWithBytes:"\x01\x03" length:2];
        [sigEnv appendBytes:sig length:sl];
        NSMutableData *conn = [NSMutableData data], *exp = [NSMutableData data], *outer = [NSMutableData data];
        pbBytes(conn, 1, [NSData dataWithBytes:pub length:65]);
        pbBytes(conn, 2, [NSData dataWithBytes:nonce length:17]);
        pbBytes(conn, 3, sigEnv);
        pbUint(exp, 1, 86400);
        pbBytes(conn, 5, exp);
        pbBytes(outer, 1, conn);
        _ws = [[BridgeSocket alloc] initWithURLPath:[@"/v2/" stringByAppendingString:hexOf(outer)] host:host
                                             origin:@"https://idmsa.apple.com" ua:ua error:&err];
        if (!_ws) break;
        // connection response: push token
        NSData *token = nil;
        for (int i = 0; i < 10 && !token; i++) {
            NSData *m = [_ws readMessage];
            if (!m) { err = TR(@"pas de jeton de notification", @"no push token"); break; }
            NSData *cr = pbFirst(pbDecode(m), 1);
            if (![cr isKindOfClass:[NSData class]]) continue;
            NSDictionary *cf = pbDecode(cr);
            uint64_t status = pbNum(cf, 2);
            NSData *tok = pbFirst(cf, 1);
            if (status == 0 && [tok isKindOfClass:[NSData class]]) {
                token = B64Dec([[NSString alloc] initWithData:tok encoding:NSASCIIStringEncoding]);
            } else if (status == 2 && pbFirst(cf, 3)) {   // INVALID_NONCE: retry with the server's clock
                ts = pbNum(cf, 3) * 1000;
                err = TR(@"horloge refusée", @"clock refused");
                break;
            } else { err = [NSString stringWithFormat:TR(@"service de notifications : statut %llu", @"push service: status %llu"), status]; break; }
        }
        if (!token) { [_ws close]; _ws = nil; continue; }
        _pushToken = hexOf(token);
        BLOG(@"connected, push token %lu bytes", (unsigned long)token.length);
        NSMutableData *filter = [NSMutableData data], *fp = [NSMutableData data];
        pbBytes(fp, 1, td);
        pbBytes(filter, 3, fp);
        [_ws sendBinary:filter];
        _session = [NSString stringWithFormat:@"%@-%lld", [[NSUUID UUID].UUIDString lowercaseString], (long long)[NSDate date].timeIntervalSince1970];
        HttpResponse *r = post(@"/bridge/step/0", @{@"sessionUUID": _session, @"ptkn": _pushToken});
        if (r.status != 200 && r.status != 204 && r.status != 409) {
            err = [NSString stringWithFormat:TR(@"étape 0 refusée (HTTP %ld)", @"step 0 refused (HTTP %ld)"), (long)r.status];
            [_ws close]; _ws = nil; break;
        }
        NSDictionary *push = [self waitPush:&err];
        if (!push) { [_ws close]; _ws = nil; break; }
        _last = push;
        _session = str(push[@"sessionUUID"]) ?: str(push[@"flowid"]);
        BLOG(@"prompt pushed, nextStep=%@", push[@"nextStep"]);
        ok = YES;
    }
    EC_KEY_free(key);
    if (!ok && error) *error = err ?: TR(@"échec du bridge", @"bridge failed");
    return ok;
}

- (NSDictionary *)stepBody:(int)step data:(NSString *)data {
    NSMutableDictionary *b = [@{@"sessionUUID": _session, @"data": data, @"ptkn": _pushToken, @"nextStep": @(step)} mutableCopy];
    if (str(_last[@"idmsdata"])) b[@"idmsdata"] = str(_last[@"idmsdata"]);
    id ak = _last[@"akdata"];
    if ([ak isKindOfClass:[NSDictionary class]]) {
        NSData *d = [NSJSONSerialization dataWithJSONObject:ak options:0 error:nil];
        b[@"akdata"] = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    } else if (ak && ![ak isKindOfClass:[NSNull class]]) b[@"akdata"] = ak;
    return b;
}

- (BOOL)postStep:(int)step data:(NSString *)data err:(NSString **)err {
    HttpResponse *r = _post([NSString stringWithFormat:@"/bridge/step/%d", step], [self stepBody:step data:data]);
    if (r.status == 200 || r.status == 204 || r.status == 409) return YES;
    if (err) *err = [NSString stringWithFormat:TR(@"étape %d refusée (HTTP %ld)", @"step %d refused (HTTP %ld)"), step, (long)r.status];
    return NO;
}

- (BOOL)applyPush:(NSDictionary *)p err:(NSString **)err {
    NSString *sid = str(p[@"sessionUUID"]) ?: str(p[@"flowid"]);
    if (![sid isEqualToString:_session]) { if (err) *err = TR(@"session différente", @"different session"); return NO; }
    id ec = p[@"ec"];
    if (ec && ![ec isKindOfClass:[NSNull class]] && [ec intValue] != 0) { if (err) *err = [NSString stringWithFormat:@"erreur Apple %@", ec]; return NO; }
    _last = p;
    return YES;
}

- (int)validateCode:(NSString *)code error:(NSString **)error {
    NSString *err = nil;
    int result = -1;
    @try {
        if (!_ws || ![str(_last[@"nextStep"]) isEqualToString:@"2"] || !str(_last[@"salt"])) { err = TR(@"bridge pas prêt", @"bridge not ready"); return -1; }
        HSAProver *pr = [[HSAProver alloc] initWithSalt:B64Dec(str(_last[@"salt"])) code:code];
        if (!pr) { err = @"scrypt"; return -1; }
        if (![self postStep:2 data:B64Enc(pr.message1) err:&err]) return -1;
        NSDictionary *p4 = [self waitPush:&err];
        if (!p4 || ![self applyPush:p4 err:&err]) return -1;
        if (![str(_last[@"nextStep"]) isEqualToString:@"4"] || !str(_last[@"data"])) { err = TR(@"réponse inattendue (étape 4)", @"unexpected answer (step 4)"); return -1; }
        NSString *pair = [[NSString alloc] initWithData:B64Dec(str(_last[@"data"])) encoding:NSUTF8StringEncoding];
        NSRange us = [pair rangeOfString:@"_"];
        if (us.location == NSNotFound) { err = TR(@"données de l'étape 4 illisibles", @"unreadable step 4 data"); return -1; }
        NSData *m1 = B64Dec([pair substringToIndex:us.location]), *m2 = B64Dec([pair substringFromIndex:us.location + 1]);
        NSData *conf = [pr processMessage1:m1];
        if (!conf) { err = @"point invalide"; return -1; }
        if (![pr processMessage2:m2]) { result = 0; err = TR(@"code refusé", @"wrong code"); return 0; }   // wrong code
        if (![self postStep:4 data:B64Enc(conf) err:&err]) return -1;
        NSDictionary *pf = [self waitPush:&err];
        if (!pf || ![self applyPush:pf err:&err]) return -1;
        NSString *ns = str(_last[@"nextStep"]), *enc = str(_last[@"encryptedCode"]);
        if (!([ns isEqualToString:@"4"] || [ns isEqualToString:@"6"]) || !enc) { err = TR(@"réponse finale inattendue", @"unexpected final answer"); return -1; }
        NSString *real = [pr decrypt:B64Dec(enc)];
        if (!real) { err = TR(@"déchiffrement du code impossible", @"cannot decrypt the code"); return -1; }
        HttpResponse *v = _post(@"/bridge/code/validate", @{@"sessionUUID": _session, @"code": real});
        if (!(v.status == 200 || v.status == 204 || v.status == 409 || v.status == 412)) {
            err = [NSString stringWithFormat:TR(@"validation refusée (HTTP %ld)", @"validation refused (HTTP %ld)"), (long)v.status]; return -1;
        }
        result = v.status != 412 ? 1 : 0;
        [self postStep:[ns isEqualToString:@"6"] ? 6 : 4 data:B64Enc([@"done" dataUsingEncoding:NSUTF8StringEncoding]) err:nil];
        if (!result) err = TR(@"code refusé", @"wrong code");
        return result;
    } @finally {
        if (error) *error = err;
        BLOG(@"validate -> %d %@", result, err ?: @"");
        [self close];
    }
}

- (void)close { [_ws close]; _ws = nil; }
- (void)dealloc { [_ws close]; }
@end
