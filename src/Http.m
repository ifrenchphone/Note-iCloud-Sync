// Small HTTPS/1.1 client on OpenSSL 1.1.1 + a cookie jar — leo vza (see Http.h)
#import "Http.h"
#import "Loc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#include <ctype.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "roots.h"

@implementation HttpResponse
- (id)json {
    if (!self.body.length) return nil;
    return [NSJSONSerialization JSONObjectWithData:self.body options:0 error:nil];
}
- (NSString *)header:(NSString *)name { return self.headers[name.lowercaseString]; }
@end

#pragma mark - base64

NSString *B64Enc(NSData *d) {
    if (!d.length) return @"";
    NSMutableData *o = [NSMutableData dataWithLength:4 * ((d.length + 2) / 3) + 1];
    int n = EVP_EncodeBlock(o.mutableBytes, d.bytes, (int)d.length);
    return [[NSString alloc] initWithBytes:o.bytes length:(NSUInteger)n encoding:NSASCIIStringEncoding];
}

NSData *B64Dec(NSString *s) {
    if (![s isKindOfClass:[NSString class]]) return nil;
    NSMutableString *c = [NSMutableString string];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar ch = [s characterAtIndex:i];
        if (ch == '-') ch = '+'; else if (ch == '_') ch = '/';  // base64url too
        if (isalnum(ch) || ch == '+' || ch == '/') [c appendFormat:@"%C", ch];
    }
    NSUInteger pad = (4 - c.length % 4) % 4;
    if (pad == 3) return nil;
    for (NSUInteger i = 0; i < pad; i++) [c appendString:@"="];
    NSData *in = [c dataUsingEncoding:NSASCIIStringEncoding];
    NSMutableData *o = [NSMutableData dataWithLength:in.length / 4 * 3 + 3];
    int n = EVP_DecodeBlock(o.mutableBytes, in.bytes, (int)in.length);
    if (n < 0) return nil;
    o.length = (NSUInteger)n - pad;
    return o;
}

#pragma mark - cookies

@implementation CookieJar {
    NSMutableArray *_c;  // {n, v, d, h (host only), p, e (expiry, 0 = session)}
}
- (instancetype)initWithArray:(NSArray *)saved {
    if ((self = [super init])) {
        _c = [NSMutableArray array];
        for (NSDictionary *d in saved) if ([d isKindOfClass:[NSDictionary class]]) [_c addObject:[d mutableCopy]];
    }
    return self;
}
- (NSArray *)arrayForSaving {
    @synchronized (self) {
        NSTimeInterval now = [NSDate date].timeIntervalSince1970;
        NSMutableArray *a = [NSMutableArray array];
        for (NSDictionary *d in _c) if ([d[@"e"] doubleValue] == 0 || [d[@"e"] doubleValue] > now) [a addObject:[d copy]];
        return a;
    }
}
- (void)clear { @synchronized (self) { [_c removeAllObjects]; } }
- (BOOL)has:(NSString *)name {
    @synchronized (self) { for (NSDictionary *d in _c) if ([d[@"n"] isEqualToString:name]) return YES; }
    return NO;
}
static BOOL domainMatch(NSString *host, NSString *domain, BOOL hostOnly) {
    if ([host isEqualToString:domain]) return YES;
    return !hostOnly && [host hasSuffix:[@"." stringByAppendingString:domain]];
}
- (NSString *)headerForHost:(NSString *)host path:(NSString *)path {
    host = host.lowercaseString;
    NSTimeInterval now = [NSDate date].timeIntervalSince1970;
    NSMutableArray *parts = [NSMutableArray array];
    @synchronized (self) {
        for (NSDictionary *d in _c) {
            double e = [d[@"e"] doubleValue];
            if (e && e < now) continue;
            if (!domainMatch(host, d[@"d"], [d[@"h"] boolValue])) continue;
            NSString *p = d[@"p"] ?: @"/";
            if (![path hasPrefix:p]) continue;
            [parts addObject:[NSString stringWithFormat:@"%@=%@", d[@"n"], d[@"v"]]];
        }
    }
    return parts.count ? [parts componentsJoinedByString:@"; "] : nil;
}
static NSDate *parseCookieDate(NSString *s) {
    static NSArray *fmts;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableArray *a = [NSMutableArray array];
        for (NSString *f in @[@"EEE, dd MMM yyyy HH:mm:ss zzz", @"EEE, dd-MMM-yyyy HH:mm:ss zzz", @"EEE, dd-MMM-yy HH:mm:ss zzz"]) {
            NSDateFormatter *df = [NSDateFormatter new];
            df.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
            df.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"GMT"];
            df.dateFormat = f;
            [a addObject:df];
        }
        fmts = a;
    });
    @synchronized (fmts) {
        for (NSDateFormatter *df in fmts) { NSDate *d = [df dateFromString:s]; if (d) return d; }
    }
    return nil;
}
- (void)addSetCookie:(NSString *)line host:(NSString *)host {
    NSArray *parts = [line componentsSeparatedByString:@";"];
    if (!parts.count) return;
    NSString *nv = parts[0];
    NSRange eq = [nv rangeOfString:@"="];
    if (eq.location == NSNotFound) return;
    NSCharacterSet *ws = [NSCharacterSet whitespaceCharacterSet];
    NSString *name = [[nv substringToIndex:eq.location] stringByTrimmingCharactersInSet:ws];
    NSString *value = [[nv substringFromIndex:eq.location + 1] stringByTrimmingCharactersInSet:ws];
    if (!name.length) return;
    NSString *domain = host.lowercaseString, *path = @"/";
    BOOL hostOnly = YES; double expiry = 0; BOOL hasMaxAge = NO;
    for (NSUInteger i = 1; i < parts.count; i++) {
        NSString *a = [parts[i] stringByTrimmingCharactersInSet:ws];
        NSRange r = [a rangeOfString:@"="];
        NSString *k = (r.location == NSNotFound ? a : [a substringToIndex:r.location]).lowercaseString;
        NSString *v = r.location == NSNotFound ? @"" : [[a substringFromIndex:r.location + 1] stringByTrimmingCharactersInSet:ws];
        if ([k isEqualToString:@"domain"] && v.length) {
            NSString *d = v.lowercaseString;
            while ([d hasPrefix:@"."]) d = [d substringFromIndex:1];
            if (domainMatch(host.lowercaseString, d, NO)) { domain = d; hostOnly = NO; }
            else return;  // foreign domain: ignore the cookie
        } else if ([k isEqualToString:@"path"] && [v hasPrefix:@"/"]) {
            path = v;
        } else if ([k isEqualToString:@"max-age"]) {
            hasMaxAge = YES;
            long long sec = v.longLongValue;
            expiry = sec <= 0 ? 1 : [NSDate date].timeIntervalSince1970 + sec;
        } else if ([k isEqualToString:@"expires"] && !hasMaxAge) {
            NSDate *d = parseCookieDate(v);
            if (d) expiry = MAX(1, d.timeIntervalSince1970);
        }
    }
    @synchronized (self) {
        for (NSUInteger i = 0; i < _c.count; i++) {
            NSDictionary *d = _c[i];
            if ([d[@"n"] isEqualToString:name] && [d[@"d"] isEqualToString:domain] && [d[@"p"] isEqualToString:path]) {
                [_c removeObjectAtIndex:i];
                break;
            }
        }
        BOOL expired = expiry && expiry < [NSDate date].timeIntervalSince1970;
        if (!expired && value.length)
            [_c addObject:[@{@"n": name, @"v": value, @"d": domain, @"h": @(hostOnly), @"p": path, @"e": @(expiry)} mutableCopy]];
    }
}
@end

#pragma mark - TLS

static SSL_CTX *sharedCtx(void) {
    static SSL_CTX *ctx;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        OPENSSL_init_ssl(0, NULL);
        ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        X509_STORE *store = SSL_CTX_get_cert_store(ctx);
        BIO *bio = BIO_new_mem_buf(kNSRootsPEM, -1);
        X509 *x;
        while ((x = PEM_read_bio_X509(bio, NULL, NULL, NULL))) { X509_STORE_add_cert(store, x); X509_free(x); }
        ERR_clear_error();
        BIO_free(bio);
    });
    return ctx;
}

static int connectTimeout(NSString *host, int port, int seconds, NSString **err) {
    struct addrinfo hints = {0}, *res = NULL, *ai;
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    char ps[8]; snprintf(ps, sizeof ps, "%d", port);
    int gai = getaddrinfo(host.UTF8String, ps, &hints, &res);
    if (gai) { *err = [NSString stringWithFormat:TR(@"DNS %@ : %s", @"DNS %@: %s"), host, gai_strerror(gai)]; return -1; }
    int fd = -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        int fl = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int r = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (r < 0 && errno == EINPROGRESS) {
            fd_set w; FD_ZERO(&w); FD_SET(fd, &w);
            struct timeval tv = {seconds, 0};
            r = select(fd + 1, NULL, &w, NULL, &tv) == 1 ? 0 : -1;
            if (r == 0) {
                int e = 0; socklen_t l = sizeof e;
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l);
                if (e) r = -1;
            }
        }
        if (r == 0) {
            fcntl(fd, F_SETFL, fl);
            struct timeval tv = {45, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            break;
        }
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) *err = [NSString stringWithFormat:TR(@"connexion impossible à %@", @"cannot connect to %@"), host];
    return fd;
}

// body complete? (for servers that keep the connection open despite "Connection: close")
static BOOL bodyComplete(NSData *all, NSUInteger hdrEnd, NSDictionary *h) {
    NSUInteger have = all.length - hdrEnd;
    NSString *cl = h[@"content-length"], *te = h[@"transfer-encoding"];
    if (te && [te.lowercaseString rangeOfString:@"chunked"].location != NSNotFound) {
        if (have < 5) return NO;
        const char *end = (const char *)all.bytes + all.length - 5;
        return memcmp(end, "0\r\n\r\n", 5) == 0;
    }
    if (cl) return have >= (NSUInteger)cl.longLongValue;
    return NO;
}

static NSData *dechunk(NSData *in) {
    const uint8_t *p = in.bytes; NSUInteger n = in.length, i = 0;
    NSMutableData *out = [NSMutableData data];
    while (i < n) {
        NSUInteger j = i;
        while (j + 1 < n && !(p[j] == '\r' && p[j + 1] == '\n')) j++;
        if (j + 1 >= n) break;
        char buf[32] = {0};
        memcpy(buf, p + i, MIN((NSUInteger)31, j - i));
        unsigned long sz = strtoul(buf, NULL, 16);
        i = j + 2;
        if (sz == 0) break;
        if (i + sz > n) { [out appendBytes:p + i length:n - i]; break; }
        [out appendBytes:p + i length:sz];
        i += sz + 2;
    }
    return out;
}

BOOL TLSOpen(NSString *host, int port, TLSConn *c, NSString **err) {
    c->fd = -1; c->ssl = NULL;
    int fd = connectTimeout(host, port, 15, err);
    if (fd < 0) return NO;
    SSL *ssl = SSL_new(sharedCtx());
    SSL_set_tlsext_host_name(ssl, host.UTF8String);
    SSL_set1_host(ssl, host.UTF8String);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        long vr = SSL_get_verify_result(ssl);
        if (err) *err = vr != X509_V_OK ? [NSString stringWithFormat:TR(@"certificat refusé (%s)", @"certificate refused (%s)"), X509_verify_cert_error_string(vr)]
                                        : [NSString stringWithFormat:TR(@"TLS : %s", @"TLS: %s"), ERR_reason_error_string(ERR_get_error()) ?: "échec"];
        ERR_clear_error();
        SSL_free(ssl); close(fd);
        return NO;
    }
    c->fd = fd; c->ssl = ssl;
    return YES;
}

BOOL TLSWriteAll(TLSConn *c, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len) {
        int w = SSL_write(c->ssl, p, (int)MIN(len, (size_t)65536));
        if (w <= 0) return NO;
        p += w; len -= (size_t)w;
    }
    return YES;
}

int TLSRead(TLSConn *c, void *buf, size_t len) { return c->ssl ? SSL_read(c->ssl, buf, (int)len) : -1; }

void TLSClose(TLSConn *c) {
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); }
    if (c->fd >= 0) close(c->fd);
    c->ssl = NULL; c->fd = -1;
    ERR_clear_error();
}

NSString *HttpQuery(NSDictionary *params) {
    NSMutableArray *a = [NSMutableArray array];
    for (NSString *k in params) {
        NSString *v = [params[k] description];
        NSString *ev = (__bridge_transfer NSString *)CFURLCreateStringByAddingPercentEscapes(NULL, (__bridge CFStringRef)v, NULL,
                                                                                             CFSTR(":/?#[]@!$&'()*+,;= "), kCFStringEncodingUTF8);
        [a addObject:[NSString stringWithFormat:@"%@=%@", k, ev]];
    }
    return [a componentsJoinedByString:@"&"];
}

HttpResponse *HttpRequest(NSString *method, NSURL *url, NSDictionary *headers, NSData *body, CookieJar *jar) {
    HttpResponse *resp = [HttpResponse new];
    NSString *host = url.host;
    int port = url.port ? url.port.intValue : 443;
    NSString *path = (__bridge_transfer NSString *)CFURLCopyPath((__bridge CFURLRef)url);
    if (!path.length) path = @"/";
    NSString *query = url.query;
    NSString *target = query.length ? [NSString stringWithFormat:@"%@?%@", path, query] : path;

    NSString *err = nil;
    TLSConn conn;
    if (!TLSOpen(host, port, &conn, &err)) { resp.error = err; return resp; }
    SSL *ssl = conn.ssl;
    int fd = conn.fd;
    NSMutableString *req = [NSMutableString stringWithFormat:@"%@ %@ HTTP/1.1\r\nHost: %@\r\n", method, target, host];
    for (NSString *k in headers) [req appendFormat:@"%@: %@\r\n", k, headers[k]];
    NSString *cookie = [jar headerForHost:host path:path];
    if (cookie) [req appendFormat:@"Cookie: %@\r\n", cookie];
    if (body || ![method isEqualToString:@"GET"]) [req appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
    [req appendString:@"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"];
    NSMutableData *out = [[req dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    if (body) [out appendData:body];
    const uint8_t *wp = out.bytes; NSUInteger left = out.length;
    while (left) {
        int w = SSL_write(ssl, wp, (int)MIN(left, (NSUInteger)65536));
        if (w <= 0) { resp.error = TR(@"envoi interrompu", @"send interrupted"); SSL_free(ssl); close(fd); return resp; }
        wp += w; left -= (NSUInteger)w;
    }
    NSMutableData *all = [NSMutableData data];
    uint8_t buf[16384];
    NSUInteger hdrEnd = 0; NSDictionary *hdrs = nil;
    for (;;) {
        int r = SSL_read(ssl, buf, sizeof buf);
        if (r <= 0) break;
        [all appendBytes:buf length:(NSUInteger)r];
        if (all.length > 64u * 1024 * 1024) break;
        if (!hdrEnd) {
            NSRange e = [all rangeOfData:[NSData dataWithBytes:"\r\n\r\n" length:4] options:0 range:NSMakeRange(0, all.length)];
            if (e.location != NSNotFound) {
                hdrEnd = e.location + 4;
                NSString *head = [[NSString alloc] initWithData:[all subdataWithRange:NSMakeRange(0, e.location)] encoding:NSISOLatin1StringEncoding];
                NSMutableDictionary *h = [NSMutableDictionary dictionary];
                NSMutableArray *sc = [NSMutableArray array];
                NSArray *lines = [head componentsSeparatedByString:@"\r\n"];
                NSArray *st = [lines[0] componentsSeparatedByString:@" "];
                resp.status = st.count > 1 ? [st[1] integerValue] : 0;
                for (NSUInteger i = 1; i < lines.count; i++) {
                    NSRange c = [lines[i] rangeOfString:@":"];
                    if (c.location == NSNotFound) continue;
                    NSString *k = [lines[i] substringToIndex:c.location].lowercaseString;
                    NSString *v = [[lines[i] substringFromIndex:c.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                    if ([k isEqualToString:@"set-cookie"]) [sc addObject:v];
                    else h[k] = h[k] ? [NSString stringWithFormat:@"%@, %@", h[k], v] : v;
                }
                hdrs = h; resp.headers = h; resp.setCookies = sc;
                // UTF-8 header values (rare) were read as Latin-1: good enough for tokens
            }
        }
        if (hdrEnd && bodyComplete(all, hdrEnd, hdrs)) break;
        if (hdrEnd && (resp.status == 204 || resp.status == 304)) break;
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    ERR_clear_error();
    if (!hdrEnd) { resp.status = 0; resp.error = TR(@"réponse incomplète", @"incomplete answer"); return resp; }
    NSData *b = [all subdataWithRange:NSMakeRange(hdrEnd, all.length - hdrEnd)];
    NSString *te = hdrs[@"transfer-encoding"];
    if (te && [te.lowercaseString rangeOfString:@"chunked"].location != NSNotFound) b = dechunk(b);
    else if (hdrs[@"content-length"] && b.length > (NSUInteger)[hdrs[@"content-length"] longLongValue])
        b = [b subdataWithRange:NSMakeRange(0, (NSUInteger)[hdrs[@"content-length"] longLongValue])];
    resp.body = b;
    for (NSString *line in resp.setCookies) [jar addSetCookie:line host:host];
    return resp;
}
