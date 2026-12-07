// iCloud web session (idmsa sign-in, 2FA, accountLogin) + CloudKit calls for the Notes container — leo vza
// Same flow as pyicloud (github.com/timlaing/pyicloud). All methods block: call them off the main thread.
#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, ICAuthResult) {
    ICAuthOK = 0,
    ICAuthNeedsPassword,   // no password stored / password refused
    ICAuthNeeds2FA,        // a verification code is needed
    ICAuthLocked,          // account locked / repair needed on apple.com
    ICAuthError,           // network or unexpected answer (see lastError)
};

@interface ICloud : NSObject
+ (instancetype)shared;
@property (nonatomic, readonly) NSString *appleId;
@property (nonatomic, readonly) NSString *lastError;
@property (nonatomic, readonly) BOOL hasSession;      // signed in once (cookies / tokens kept)
@property (nonatomic, copy) NSString *stateDir;       // where state.plist lives

- (void)load;
- (void)save;
- (void)signOut;

// password: nil = the one kept in the keychain
- (ICAuthResult)signInWithAppleId:(NSString *)appleId password:(NSString *)password;
- (BOOL)requestSMSCode;                              // after ICAuthNeeds2FA
@property (nonatomic, readonly) BOOL devicePromptSent;   // the code is shown on the trusted devices
- (ICAuthResult)resendDeviceCode;
- (ICAuthResult)verifyCode:(NSString *)code sms:(BOOL)sms;
- (ICAuthResult)ensureSession;                       // reuse tokens, else sign in again with the stored password

// CloudKit (com.apple.notes / production / private). Returns the JSON answer or nil (lastError set).
// Session expiry is handled once (re-login) before giving up.
- (NSDictionary *)ck:(NSString *)path body:(NSDictionary *)body authResult:(ICAuthResult *)auth;
- (NSData *)download:(NSString *)url;

// sync state kept with the session
@property (nonatomic, strong) NSMutableDictionary *sync;   // syncToken, map, defaultFolder… (saved by save)
@end
