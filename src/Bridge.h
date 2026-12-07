// Apple's HSA2 "trusted-device bridge" — leo vza
// What icloud.com does to make the 6-digit code appear on the user's Apple devices: a WebSocket to Apple's
// web push service (webcourier), bridge steps posted to idmsa, then a SPAKE2 exchange keyed by the typed code
// (scrypt) that yields the encrypted validation code. Protocol as reverse-engineered in pyicloud
// (hsa2_bridge.py / hsa2_bridge_prover.py); rewritten here in Objective-C / OpenSSL.
#import <Foundation/Foundation.h>
@class HttpResponse;

typedef HttpResponse *(^BridgePost)(NSString *path, NSDictionary *json);

@interface HSABridge : NSObject
// bridgeData = boot_args direct.twoSV.bridgeInitiateData. Blocks until Apple has pushed the prompt
// (the code is then shown on the devices). nil + error on failure.
+ (instancetype)startWithBridgeData:(NSDictionary *)bridgeData userAgent:(NSString *)ua post:(BridgePost)post error:(NSString **)error;
@property (nonatomic, readonly) BOOL usesLegacyVerifier;   // txnid "_W": validate with /verify/trusteddevice/securitycode
// 1 = accepted, 0 = wrong code, -1 = bridge failure (use the legacy verifier). Closes the bridge.
- (int)validateCode:(NSString *)code error:(NSString **)error;
- (void)close;
@end

// SPAKE2 prover (P-256, scrypt), public for the tests
@interface HSAProver : NSObject
- (instancetype)initWithSalt:(NSData *)salt code:(NSString *)code;
- (NSData *)message1;                          // 65-byte uncompressed point
- (NSData *)processMessage1:(NSData *)server;  // returns our confirmation (HMAC), nil if invalid
- (BOOL)processMessage2:(NSData *)serverConfirmation;
- (NSString *)decrypt:(NSData *)payload;       // version | iv(12) | tag(16) | ciphertext
@end
