// iCloud web session + CloudKit for Notes — leo vza (see ICloud.h)
#import "ICloud.h"
#import "Loc.h"
#import "Http.h"
#import "Bridge.h"
#include <dlfcn.h>
#include <sys/stat.h>
#include "srp.h"

static NSString *const kWidgetKey = @"d39ba9916b7251055b22c7f910e2ea796ee65e98b2ddecea8f5dde8d9d1a815d";
static NSString *const kUA = @"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3.1 Safari/605.1.15";
static NSString *const kIdmsa = @"https://idmsa.apple.com";
static NSString *const kAuth = @"https://idmsa.apple.com/appleauth/auth";
static NSString *const kHome = @"https://www.icloud.com";
static NSString *const kSetup = @"https://setup.icloud.com/setup/ws/1";
static NSString *const kKeychainService = @"fr.leovza.notessync";

#pragma mark - keychain (Security.framework looked up at run time)

static void *sec(const char *sym) {
    static void *h;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY); });
    return h ? dlsym(h, sym) : NULL;
}
#define SECK(name) (*(CFTypeRef *)sec(#name))

static BOOL keychainUsable(void) {
    return sec("SecItemAdd") && sec("SecItemCopyMatching") && sec("SecItemDelete") && sec("kSecClassGenericPassword");
}
static NSMutableDictionary *kcQuery(NSString *account) {
    return [@{(__bridge id)SECK(kSecClass): (__bridge id)SECK(kSecClassGenericPassword),
              (__bridge id)SECK(kSecAttrService): kKeychainService,
              (__bridge id)SECK(kSecAttrAccount): account ?: @""} mutableCopy];
}
static void kcDelete(NSString *account) {
    if (!keychainUsable()) return;
    OSStatus (*del)(CFDictionaryRef) = sec("SecItemDelete");
    del((__bridge CFDictionaryRef)kcQuery(account));
}
static BOOL kcStore(NSString *account, NSString *password) {
    if (!keychainUsable() || !account) return NO;
    kcDelete(account);
    NSMutableDictionary *q = kcQuery(account);
    q[(__bridge id)SECK(kSecValueData)] = [password dataUsingEncoding:NSUTF8StringEncoding];
    if (sec("kSecAttrAccessibleAfterFirstUnlock"))
        q[(__bridge id)SECK(kSecAttrAccessible)] = (__bridge id)SECK(kSecAttrAccessibleAfterFirstUnlock);
    OSStatus (*add)(CFDictionaryRef, CFTypeRef *) = sec("SecItemAdd");
    return add((__bridge CFDictionaryRef)q, NULL) == 0;
}
static NSString *kcLoad(NSString *account) {
    if (!keychainUsable() || !account) return nil;
    NSMutableDictionary *q = kcQuery(account);
    q[(__bridge id)SECK(kSecReturnData)] = @YES;
    q[(__bridge id)SECK(kSecMatchLimit)] = (__bridge id)SECK(kSecMatchLimitOne);
    OSStatus (*copy)(CFDictionaryRef, CFTypeRef *) = sec("SecItemCopyMatching");
    CFTypeRef out = NULL;
    if (copy((__bridge CFDictionaryRef)q, &out) != 0 || !out) return nil;
    NSData *d = (__bridge_transfer NSData *)out;
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

static NSString *b64(NSData *d) { return B64Enc(d); }
static NSData *unb64(NSString *s) { return B64Dec(s); }

@implementation ICloud {
    CookieJar *_jar;
    NSMutableDictionary *_sd;      // session data: scnt, session_id, auth_attributes, session_token, trust_token, account_country
    NSString *_clientId, *_appleId, *_dsid, *_ckURL, *_lastError, *_password;
    NSDictionary *_phone;          // trusted phone number for SMS
    BOOL _sms, _devicePrompt;
    HSABridge *_bridge;            // trusted-device prompt in progress (keeps its WebSocket open)
    NSRecursiveLock *_lock;
}

+ (instancetype)shared {
    static ICloud *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [ICloud new]; });
    return s;
}

- (instancetype)init {
    if ((self = [super init])) {
        _lock = [NSRecursiveLock new];
        _jar = [[CookieJar alloc] initWithArray:nil];
        _sd = [NSMutableDictionary dictionary];
        _sync = [NSMutableDictionary dictionary];
    }
    return self;
}

- (NSString *)appleId { return _appleId; }
- (NSString *)lastError { return _lastError; }
- (BOOL)devicePromptSent { return _devicePrompt; }
- (BOOL)hasSession { return _appleId.length && (_sd[@"session_token"] || [_jar has:@"X-APPLE-WEBAUTH-TOKEN"]); }
- (NSString *)statePath { return [self.stateDir stringByAppendingPathComponent:@"state.plist"]; }

- (void)load {
    [_lock lock];
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:[self statePath]];
    _appleId = d[@"appleId"];
    _clientId = d[@"clientId"] ?: [[NSUUID UUID].UUIDString lowercaseString];
    _jar = [[CookieJar alloc] initWithArray:d[@"cookies"]];
    _sd = [d[@"session"] mutableCopy] ?: [NSMutableDictionary dictionary];
    _dsid = d[@"dsid"]; _ckURL = d[@"ckURL"];
    _sync = [d[@"sync"] mutableCopy] ?: [NSMutableDictionary dictionary];
    if (_sync[@"map"]) _sync[@"map"] = [_sync[@"map"] mutableCopy];
    [_lock unlock];
}

- (void)save {
    [_lock lock];
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    if (_appleId) d[@"appleId"] = _appleId;
    if (_clientId) d[@"clientId"] = _clientId;
    d[@"cookies"] = [_jar arrayForSaving];
    d[@"session"] = _sd;
    if (_dsid) d[@"dsid"] = _dsid;
    if (_ckURL) d[@"ckURL"] = _ckURL;
    d[@"sync"] = _sync;
    [[NSFileManager defaultManager] createDirectoryAtPath:self.stateDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSData *pl = [NSPropertyListSerialization dataWithPropertyList:d format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    [pl writeToFile:[self statePath] options:NSDataWritingAtomic error:nil];
    chmod([self statePath].fileSystemRepresentation, 0600);
    [_lock unlock];
}

- (void)signOut {
    [_lock lock];
    if (_appleId) kcDelete(_appleId);
    _appleId = nil; _password = nil; _dsid = nil; _ckURL = nil; _phone = nil;
    [_bridge close]; _bridge = nil; _devicePrompt = NO;
    [_jar clear];
    [_sd removeAllObjects];
    [_sync removeAllObjects];
    _clientId = [[NSUUID UUID].UUIDString lowercaseString];
    [self save];
    [[NSFileManager defaultManager] removeItemAtPath:[self.stateDir stringByAppendingPathComponent:@"records"] error:nil];
    [_lock unlock];
}

#pragma mark - HTTP helpers

- (void)captureHeaders:(HttpResponse *)r {
    NSDictionary *map = @{@"x-apple-id-account-country": @"account_country", @"x-apple-id-session-id": @"session_id",
                          @"x-apple-auth-attributes": @"auth_attributes", @"x-apple-session-token": @"session_token",
                          @"x-apple-twosv-trust-token": @"trust_token", @"scnt": @"scnt"};
    for (NSString *h in map) { NSString *v = [r header:h]; if (v.length) _sd[map[h]] = v; }
}

- (NSMutableDictionary *)baseHeaders {
    return [@{@"User-Agent": kUA, @"Origin": kHome, @"Referer": [kHome stringByAppendingString:@"/"]} mutableCopy];
}

- (NSMutableDictionary *)authHeaders {
    NSMutableDictionary *h = [self baseHeaders];
    NSString *fd = [NSString stringWithFormat:@"{\"U\":\"%@\",\"L\":\"fr-FR\",\"Z\":\"GMT+01:00\",\"V\":\"1.1\",\"F\":\"\"}", kUA];
    [h addEntriesFromDictionary:@{
        @"Accept": @"application/json, text/javascript", @"Content-Type": @"application/json",
        @"X-Apple-OAuth-Client-Id": kWidgetKey, @"X-Apple-OAuth-Client-Type": @"firstPartyAuth",
        @"X-Apple-OAuth-Redirect-URI": kHome, @"X-Apple-OAuth-Require-Grant-Code": @"true",
        @"X-Apple-OAuth-Response-Mode": @"web_message", @"X-Apple-OAuth-Response-Type": @"code",
        @"X-Apple-OAuth-State": _clientId, @"X-Apple-Frame-Id": _clientId, @"X-Apple-Widget-Key": kWidgetKey,
        @"X-Apple-FD-Client-Info": fd, @"Referer": kIdmsa}];
    if (_sd[@"scnt"]) h[@"scnt"] = _sd[@"scnt"];
    if (_sd[@"session_id"]) h[@"X-Apple-ID-Session-Id"] = _sd[@"session_id"];
    if (_sd[@"auth_attributes"]) h[@"X-Apple-Auth-Attributes"] = _sd[@"auth_attributes"];
    return h;
}

- (HttpResponse *)req:(NSString *)method url:(NSString *)url headers:(NSDictionary *)h json:(id)json {
    NSData *body = nil;
    if (json) {
        NSMutableDictionary *hh = [h mutableCopy];
        if (!hh[@"Content-Type"]) hh[@"Content-Type"] = @"application/json";
        h = hh;
        body = [NSJSONSerialization dataWithJSONObject:json options:0 error:nil];
    }
    HttpResponse *r = HttpRequest(method, [NSURL URLWithString:url], h, body, _jar);
    [self captureHeaders:r];
    if (!r.status) _lastError = r.error ?: TR(@"réseau indisponible", @"network unavailable");
    return r;
}

- (NSDictionary *)params {
    NSMutableDictionary *p = [@{@"clientBuildNumber": @"2534Project66", @"clientMasteringNumber": @"2534B22",
                                @"clientId": _clientId} mutableCopy];
    if (_dsid) p[@"dsid"] = _dsid;
    return p;
}

static NSString *serverMessage(HttpResponse *r) {
    id j = [r json];
    if ([j isKindOfClass:[NSDictionary class]]) {
        NSArray *errs = j[@"serviceErrors"];
        if ([errs isKindOfClass:[NSArray class]] && errs.count && [errs[0] isKindOfClass:[NSDictionary class]] && errs[0][@"message"])
            return errs[0][@"message"];
        for (NSString *k in @[@"reason", @"error", @"errorMessage", @"message"])
            if ([j[k] isKindOfClass:[NSString class]]) return j[k];
    }
    return [NSString stringWithFormat:@"HTTP %ld", (long)r.status];
}

#pragma mark - sign-in

- (ICAuthResult)signInWithAppleId:(NSString *)appleId password:(NSString *)password {
    [_lock lock];
    @try {
        if (appleId.length && ![appleId isEqualToString:_appleId]) {
            // another account: start from scratch
            if (_appleId) kcDelete(_appleId);
            [_jar clear]; [_sd removeAllObjects]; [_sync removeAllObjects];
            _dsid = nil; _ckURL = nil;
            _appleId = appleId;
        }
        if (!_appleId.length) return ICAuthNeedsPassword;
        if (password.length) _password = password;
        if (!_password) _password = kcLoad(_appleId);
        if (!_password.length) return ICAuthNeedsPassword;
        ICAuthResult res = [self srp];
        if (res == ICAuthOK || res == ICAuthNeeds2FA) {
            if (password.length && !kcStore(_appleId, password)) NSLog(@"[NotesSync] password not kept (keychain unavailable)");
        }
        if (res == ICAuthNeedsPassword) { kcDelete(_appleId); _password = nil; }
        [self save];
        return res;
    } @finally { [_lock unlock]; }
}

- (ICAuthResult)srp {
    _lastError = nil;
    NSString *q = HttpQuery(@{@"frame_id": _clientId, @"skVersion": @"7", @"iframeid": _clientId, @"client_id": kWidgetKey,
                              @"response_type": @"code", @"redirect_uri": kHome, @"response_mode": @"web_message",
                              @"state": _clientId, @"authVersion": @"latest"});
    HttpResponse *r = [self req:@"GET" url:[NSString stringWithFormat:@"%@/authorize/signin?%@", kAuth, q] headers:[self baseHeaders] json:nil];
    if (!r.status) return ICAuthError;

    uint8_t A[256]; size_t alen = 0;
    ns_srp *s = ns_srp_new(NULL, 0, A, &alen);
    if (!s) { _lastError = @"SRP"; return ICAuthError; }
    @try {
        r = [self req:@"POST" url:[kAuth stringByAppendingString:@"/signin/init"] headers:[self authHeaders]
                 json:@{@"a": b64([NSData dataWithBytes:A length:alen]), @"accountName": _appleId, @"protocols": @[@"s2k", @"s2k_fo"]}];
        if (!r.status) return ICAuthError;
        NSDictionary *j = [r json];
        if (r.status != 200 || ![j isKindOfClass:[NSDictionary class]] || !j[@"salt"] || !j[@"b"]) {
            _lastError = [NSString stringWithFormat:TR(@"connexion refusée (%@)", @"sign-in refused (%@)"), serverMessage(r)];
            return r.status == 401 || r.status == 403 || r.status == 400 ? ICAuthNeedsPassword : ICAuthError;
        }
        NSData *salt = unb64(j[@"salt"]), *B = unb64(j[@"b"]);
        int iterations = [j[@"iteration"] intValue];
        BOOL fo = [j[@"protocol"] isEqual:@"s2k_fo"];
        uint8_t key[32], m1[32], m2[32];
        if (ns_srp_password_key(_password.UTF8String, fo, salt.bytes, salt.length, iterations, key) ||
            ns_srp_process(s, _appleId.UTF8String, key, salt.bytes, salt.length, B.bytes, B.length, m1, m2)) {
            _lastError = TR(@"calcul SRP impossible", @"SRP computation failed"); return ICAuthError;
        }
        NSMutableDictionary *body = [@{@"accountName": _appleId, @"c": j[@"c"] ?: @"",
                                       @"m1": b64([NSData dataWithBytes:m1 length:32]), @"m2": b64([NSData dataWithBytes:m2 length:32]),
                                       @"rememberMe": @YES, @"trustTokens": _sd[@"trust_token"] ? @[_sd[@"trust_token"]] : @[]} mutableCopy];
        r = [self req:@"POST" url:[kAuth stringByAppendingString:@"/signin/complete?isRememberMeEnabled=true"] headers:[self authHeaders] json:body];
        if (!r.status) return ICAuthError;
        if (r.status == 409) { _sms = NO; _phone = nil; [self startDevicePrompt]; return ICAuthNeeds2FA; }
        if (r.status == 200 || r.status == 204) return [self accountLogin:YES];
        if (r.status == 412) { _lastError = TR(@"Apple demande de valider des conditions : connectez-vous une fois sur icloud.com", @"Apple asks you to accept new terms: sign in once on icloud.com"); return ICAuthLocked; }
        id cj = [r json];
        if ([cj isKindOfClass:[NSDictionary class]] && [[cj description] rangeOfString:@"-20209"].location != NSNotFound) {
            _lastError = TR(@"compte verrouillé (iforgot.apple.com)", @"account locked (iforgot.apple.com)"); return ICAuthLocked;
        }
        _lastError = [NSString stringWithFormat:TR(@"identifiant ou mot de passe refusé (%@)", @"wrong Apple ID or password (%@)"), serverMessage(r)];
        return r.status == 401 || r.status == 403 ? ICAuthNeedsPassword : ICAuthError;
    } @finally { ns_srp_free(s); }
}

// Make Apple show the code on the trusted devices (what icloud.com does since 2025: HSA2 bridge).
- (void)startDevicePrompt {
    [_bridge close]; _bridge = nil; _devicePrompt = NO;
    NSMutableDictionary *h = [self authHeaders];
    h[@"Accept"] = @"text/html";
    HttpResponse *r = [self req:@"GET" url:kAuth headers:h json:nil];
    NSString *html = r.body ? [[NSString alloc] initWithData:r.body encoding:NSUTF8StringEncoding] : nil;
    NSDictionary *boot = nil;
    if (html) {
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"<script[^>]*boot_args[^>]*>(.*?)</script>"
                                                                            options:NSRegularExpressionDotMatchesLineSeparators error:nil];
        NSTextCheckingResult *m = [re firstMatchInString:html options:0 range:NSMakeRange(0, html.length)];
        if (m) boot = [NSJSONSerialization JSONObjectWithData:[[html substringWithRange:[m rangeAtIndex:1]] dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    }
    if (![boot isKindOfClass:[NSDictionary class]]) boot = [r json];   // JSON shape: same keys at the top level
    if (![boot isKindOfClass:[NSDictionary class]]) { NSLog(@"[NotesSync] no HSA2 boot data (HTTP %ld)", (long)r.status); return; }
    NSDictionary *direct = [boot[@"direct"] isKindOfClass:[NSDictionary class]] ? boot[@"direct"] : boot;
    NSDictionary *twoSV = [direct[@"twoSV"] isKindOfClass:[NSDictionary class]] ? direct[@"twoSV"] : direct;
    NSDictionary *bd = [twoSV[@"bridgeInitiateData"] isKindOfClass:[NSDictionary class]] ? twoSV[@"bridgeInitiateData"] : nil;
    NSDictionary *pv = [twoSV[@"phoneNumberVerification"] isKindOfClass:[NSDictionary class]] ? twoSV[@"phoneNumberVerification"]
                     : ([bd[@"phoneNumberVerification"] isKindOfClass:[NSDictionary class]] ? bd[@"phoneNumberVerification"] : nil);
    if ([pv[@"trustedPhoneNumber"] isKindOfClass:[NSDictionary class]]) _phone = pv[@"trustedPhoneNumber"];
    NSString *route = [direct[@"authInitialRoute"] description];
    BOOL trusted = [direct[@"hasTrustedDevices"] boolValue];
    NSLog(@"[NotesSync] 2FA route=%@ trustedDevices=%d bridge=%d", route, trusted, bd.count > 0);
    if (![route isEqualToString:@"auth/bridge/step"] || !trusted || !bd.count) {
        _devicePrompt = trusted;   // older flow: Apple pushes the code by itself
        return;
    }
    NSString *source = twoSV[@"sourceAppId"] ? [twoSV[@"sourceAppId"] description] : nil;
    __weak ICloud *ws = self;
    NSString *err = nil;
    _bridge = [HSABridge startWithBridgeData:bd userAgent:kUA post:^HttpResponse *(NSString *path, NSDictionary *json) {
        ICloud *s = ws;
        NSMutableDictionary *bh = [s authHeaders];
        bh[@"Accept"] = @"application/json";
        if (source) bh[@"X-Apple-App-Id"] = source;
        return [s req:@"POST" url:[kAuth stringByAppendingString:path] headers:bh json:json];
    } error:&err];
    _devicePrompt = _bridge != nil;
    if (!_bridge) NSLog(@"[NotesSync] trusted-device prompt failed: %@", err);
}

- (ICAuthResult)resendDeviceCode {
    [_lock lock];
    @try { [self startDevicePrompt]; return _devicePrompt ? ICAuthNeeds2FA : ICAuthError; }
    @finally { [_lock unlock]; }
}

- (BOOL)requestSMSCode {
    [_lock lock];
    @try {
        NSMutableDictionary *h = [self authHeaders];
        h[@"Accept"] = @"application/json";
        HttpResponse *r = [self req:@"GET" url:kAuth headers:h json:nil];
        NSDictionary *j = [r json];
        NSDictionary *phone = nil;
        if ([j isKindOfClass:[NSDictionary class]]) {
            if ([j[@"trustedPhoneNumber"] isKindOfClass:[NSDictionary class]]) phone = j[@"trustedPhoneNumber"];
            NSDictionary *pv = j[@"phoneNumberVerification"];
            if (!phone && [pv isKindOfClass:[NSDictionary class]] && [pv[@"trustedPhoneNumber"] isKindOfClass:[NSDictionary class]]) phone = pv[@"trustedPhoneNumber"];
            NSArray *all = j[@"trustedPhoneNumbers"] ?: ([pv isKindOfClass:[NSDictionary class]] ? pv[@"trustedPhoneNumbers"] : nil);
            if (!phone && [all isKindOfClass:[NSArray class]] && all.count) phone = all[0];
        }
        if (!phone[@"id"]) { _lastError = TR(@"aucun numéro de confiance sur ce compte", @"no trusted phone number on this account"); return NO; }
        _phone = phone;
        NSMutableDictionary *pn = [@{@"id": phone[@"id"]} mutableCopy];
        if (phone[@"nonFTEU"]) pn[@"nonFTEU"] = phone[@"nonFTEU"];
        r = [self req:@"PUT" url:[kAuth stringByAppendingString:@"/verify/phone"] headers:h json:@{@"phoneNumber": pn, @"mode": @"sms"}];
        if (r.status >= 200 && r.status < 300) { _sms = YES; return YES; }
        _lastError = [NSString stringWithFormat:TR(@"envoi du SMS refusé (%@)", @"SMS refused (%@)"), serverMessage(r)];
        return NO;
    } @finally { [_lock unlock]; }
}

static BOOL acceptedCode(HttpResponse *r) {
    if (r.status >= 200 && r.status < 300) return YES;
    id j = [r json];
    if (r.status == 409 && [j isKindOfClass:[NSDictionary class]] && [j[@"securityCode"] isKindOfClass:[NSDictionary class]]
        && [j[@"securityCode"][@"valid"] boolValue]) return YES;
    if (r.status == 412 && [r header:@"x-apple-repair-session-token"].length) return YES;
    return NO;
}

- (ICAuthResult)verifyCode:(NSString *)code sms:(BOOL)sms {
    [_lock lock];
    @try {
        NSMutableDictionary *h = [self authHeaders];
        h[@"Accept"] = @"application/json";
        HttpResponse *r;
        if (!sms && _bridge && !_bridge.usesLegacyVerifier) {
            NSString *berr = nil;
            int v = [_bridge validateCode:code error:&berr];
            _bridge = nil;
            if (v == 0) {
                [self startDevicePrompt];   // the bridge session is over: ask Apple for a new code
                _lastError = _devicePrompt ? TR(@"Code refusé. Un nouveau code a été envoyé à vos appareils.", @"Wrong code. A new code was sent to your devices.")
                                           : TR(@"Code refusé.", @"Wrong code.");
                return ICAuthNeeds2FA;
            }
            if (v == 1) {
                HttpResponse *t = [self req:@"GET" url:[kAuth stringByAppendingString:@"/2sv/trust"] headers:[self authHeaders] json:nil];
                if (!t.status) return ICAuthError;
                ICAuthResult res = [self accountLogin:YES];
                [self save];
                return res;
            }
            NSLog(@"[NotesSync] bridge validation failed (%@): legacy verifier", berr);
        }
        if (sms && _phone) {
            NSMutableDictionary *pn = [@{@"id": _phone[@"id"]} mutableCopy];
            if (_phone[@"nonFTEU"]) pn[@"nonFTEU"] = _phone[@"nonFTEU"];
            r = [self req:@"POST" url:[kAuth stringByAppendingString:@"/verify/phone/securitycode"] headers:h
                     json:@{@"phoneNumber": pn, @"securityCode": @{@"code": code}, @"mode": _phone[@"pushMode"] ?: @"sms"}];
        } else {
            r = [self req:@"POST" url:[kAuth stringByAppendingString:@"/verify/trusteddevice/securitycode"] headers:h
                     json:@{@"securityCode": @{@"code": code}}];
        }
        if (!r.status) return ICAuthError;
        if (!acceptedCode(r)) { _lastError = TR(@"code refusé", @"wrong code"); return ICAuthNeeds2FA; }
        r = [self req:@"GET" url:[kAuth stringByAppendingString:@"/2sv/trust"] headers:[self authHeaders] json:nil];
        if (!r.status) return ICAuthError;
        ICAuthResult res = [self accountLogin:YES];
        [self save];
        return res;
    } @finally { [_lock unlock]; }
}

- (ICAuthResult)accountLogin:(BOOL)requireTrust {
    if (!_sd[@"session_token"]) { _lastError = TR(@"pas de jeton de session", @"no session token"); return ICAuthNeedsPassword; }
    NSDictionary *body = @{@"accountCountryCode": _sd[@"account_country"] ?: @"", @"dsWebAuthToken": _sd[@"session_token"],
                           @"extended_login": @YES, @"trustToken": _sd[@"trust_token"] ?: @""};
    HttpResponse *r = [self req:@"POST" url:[kSetup stringByAppendingString:@"/accountLogin"] headers:[self baseHeaders] json:body];
    if (!r.status) return ICAuthError;
    NSDictionary *j = [r json];
    if (r.status != 200 || ![j isKindOfClass:[NSDictionary class]]) {
        _lastError = [NSString stringWithFormat:TR(@"session iCloud refusée (%@)", @"iCloud session refused (%@)"), serverMessage(r)];
        return r.status == 421 || r.status == 401 || r.status == 403 ? ICAuthNeedsPassword : ICAuthError;
    }
    if (requireTrust && ![j[@"hsaTrustedBrowser"] boolValue]) { _sms = NO; _phone = nil; return ICAuthNeeds2FA; }
    NSDictionary *ds = j[@"dsInfo"];
    if ([ds isKindOfClass:[NSDictionary class]] && ds[@"dsid"]) _dsid = [ds[@"dsid"] description];
    NSDictionary *ws = j[@"webservices"];
    NSDictionary *ckws = [ws isKindOfClass:[NSDictionary class]] ? ws[@"ckdatabasews"] : nil;
    NSString *ck = [ckws isKindOfClass:[NSDictionary class]] ? ckws[@"url"] : nil;
    if (![ck isKindOfClass:[NSString class]] || !ck.length) { _lastError = TR(@"iCloud ne propose pas CloudKit pour ce compte (accès web désactivé ?)", @"iCloud offers no CloudKit for this account (web access turned off?)"); return ICAuthError; }
    _ckURL = ck;
    [self requestPCS];
    [self save];
    return ICAuthOK;
}

// Advanced Data Protection: the web needs the devices' consent (pyicloud _request_pcs_for_service("notes3"))
- (void)requestPCS {
    NSString *q = HttpQuery([self params]);
    HttpResponse *r = [self req:@"POST" url:[NSString stringWithFormat:@"%@/requestWebAccessState?%@", kSetup, q] headers:[self baseHeaders] json:nil];
    NSDictionary *st = [r json];
    if (![st isKindOfClass:[NSDictionary class]] || ![st[@"isICDRSDisabled"] boolValue]) return;
    if (st[@"isDeviceConsentedForPCS"] && ![st[@"isDeviceConsentedForPCS"] boolValue]) {
        [self req:@"POST" url:[NSString stringWithFormat:@"%@/enableDeviceConsentForPCS?%@", kSetup, q] headers:[self baseHeaders] json:nil];
        for (int i = 0; i < 10; i++) {
            [NSThread sleepForTimeInterval:5];
            st = [[self req:@"POST" url:[NSString stringWithFormat:@"%@/requestWebAccessState?%@", kSetup, q] headers:[self baseHeaders] json:nil] json];
            if ([st isKindOfClass:[NSDictionary class]] && [st[@"isDeviceConsentedForPCS"] boolValue]) break;
        }
    }
    for (int i = 0; i < 10; i++) {
        NSDictionary *p = [[self req:@"POST" url:[NSString stringWithFormat:@"%@/requestPCS?%@", kSetup, q] headers:[self baseHeaders]
                                json:@{@"appName": @"notes3", @"derivedFromUserAction": @(i == 0)}] json];
        if ([p isKindOfClass:[NSDictionary class]] && [p[@"status"] isEqual:@"success"]) return;
        [NSThread sleepForTimeInterval:5];
    }
}

- (ICAuthResult)ensureSession {
    [_lock lock];
    @try {
        if (!_appleId.length) return ICAuthNeedsPassword;
        if (_ckURL && [_jar has:@"X-APPLE-WEBAUTH-TOKEN"]) return ICAuthOK;
        return [self relogin];
    } @finally { [_lock unlock]; }
}

- (ICAuthResult)relogin {
    if (_sd[@"session_token"]) {
        ICAuthResult r = [self accountLogin:YES];
        if (r == ICAuthOK || r == ICAuthError) return r;
    }
    if (!_password) _password = kcLoad(_appleId);
    if (!_password.length) { _lastError = TR(@"mot de passe à saisir à nouveau", @"please enter your password again"); return ICAuthNeedsPassword; }
    ICAuthResult r = [self srp];
    if (r == ICAuthNeedsPassword) { kcDelete(_appleId); _password = nil; }
    [self save];
    return r;
}

#pragma mark - CloudKit

- (NSDictionary *)ck:(NSString *)path body:(NSDictionary *)body authResult:(ICAuthResult *)auth {
    [_lock lock];
    @try {
        if (auth) *auth = ICAuthOK;
        for (int attempt = 0; attempt < 2; attempt++) {
            ICAuthResult a = attempt == 0 ? [self ensureSession] : [self relogin];
            if (a != ICAuthOK) { if (auth) *auth = a; return nil; }
            NSMutableDictionary *p = [[self params] mutableCopy];
            p[@"remapEnums"] = @"true"; p[@"getCurrentSyncToken"] = @"true";
            NSString *url = [NSString stringWithFormat:@"%@/database/1/com.apple.notes/production/private%@?%@", _ckURL, path, HttpQuery(p)];
            HttpResponse *r = [self req:@"POST" url:url headers:[self baseHeaders] json:body];
            if (!r.status) { if (auth) *auth = ICAuthError; return nil; }
            if (r.status == 401 || r.status == 421 || r.status == 403 || r.status == 450) {
                // session over: drop the web cookies and log in again once
                [_jar addSetCookie:@"X-APPLE-WEBAUTH-TOKEN=; Max-Age=0; Domain=.icloud.com; Path=/" host:@"setup.icloud.com"];
                _ckURL = nil;
                continue;
            }
            NSDictionary *j = [r json];
            if (r.status != 200 || ![j isKindOfClass:[NSDictionary class]]) {
                _lastError = [NSString stringWithFormat:@"CloudKit %@ : %@", path, serverMessage(r)];
                if (auth) *auth = ICAuthError;
                return nil;
            }
            [self save];
            return j;
        }
        if (auth) *auth = ICAuthNeedsPassword;
        _lastError = TR(@"session iCloud expirée", @"iCloud session expired");
        return nil;
    } @finally { [_lock unlock]; }
}

- (NSData *)download:(NSString *)url {
    url = [url stringByReplacingOccurrencesOfString:@"${f}" withString:@"file"];
    HttpResponse *r = HttpRequest(@"GET", [NSURL URLWithString:url], [self baseHeaders], nil, _jar);
    return r.status == 200 ? r.body : nil;
}
@end
