// Small HTTPS/1.1 client on OpenSSL 1.1.1 + a cookie jar — leo vza
// iOS 6's TLS stack does not know the DigiCert G2/G3 roots used by Apple's servers today, so requests go
// through OpenSSL with the roots of roots.h, certificate and host name checked. Blocking: call it off
// the main thread.
#import <Foundation/Foundation.h>

@interface HttpResponse : NSObject
@property (nonatomic) NSInteger status;                 // 0 = network error (see error)
@property (nonatomic, strong) NSDictionary *headers;    // lower-case names
@property (nonatomic, strong) NSArray *setCookies;
@property (nonatomic, strong) NSData *body;
@property (nonatomic, copy) NSString *error;
- (id)json;
- (NSString *)header:(NSString *)name;
@end

@interface CookieJar : NSObject
- (instancetype)initWithArray:(NSArray *)saved;
- (NSArray *)arrayForSaving;
- (NSString *)headerForHost:(NSString *)host path:(NSString *)path;
- (void)addSetCookie:(NSString *)line host:(NSString *)host;
- (BOOL)has:(NSString *)name;
- (void)clear;
@end

HttpResponse *HttpRequest(NSString *method, NSURL *url, NSDictionary *headers, NSData *body, CookieJar *jar);
// raw TLS connection (same roots and checks), used by the WebSocket of the 2FA bridge
typedef struct { int fd; void *ssl; } TLSConn;
BOOL TLSOpen(NSString *host, int port, TLSConn *c, NSString **err);
BOOL TLSWriteAll(TLSConn *c, const void *buf, size_t len);
int TLSRead(TLSConn *c, void *buf, size_t len);   // <= 0: closed / error / timeout
void TLSClose(TLSConn *c);

NSString *HttpQuery(NSDictionary *params);  // a=b&c=d, percent-encoded
// base64 (NSData's base64 methods are iOS 7+)
NSString *B64Enc(NSData *d);
NSData *B64Dec(NSString *s);
