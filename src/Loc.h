// French or English, from the device language — leo vza
#import <Foundation/Foundation.h>
static inline BOOL NSSIsFrench(void) {
    static BOOL fr; static dispatch_once_t once;
    dispatch_once(&once, ^{ NSArray *l = [NSLocale preferredLanguages]; fr = l.count && [l[0] hasPrefix:@"fr"]; });
    return fr;
}
static inline NSString *TR(NSString *fr, NSString *en) { return NSSIsFrench() ? fr : en; }
