// Notes iCloud Sync for iOS 6 — leo vza
// Loaded in MobileNotes. Syncs the iCloud notes (CloudKit, com.apple.notes) with the "On My iPhone" notes of the
// iOS 6 Notes app, both ways, and adds pull-to-refresh to the notes list.
//   - iCloud -> iPhone: new / changed / deleted notes (lists and checklists shown as text, attachments as labels)
//   - iPhone -> iCloud: new notes, edits (same CRDT update as pyicloud), deletions (moved to Recently Deleted)
//   - notes with attachments, lists or checklists are not overwritten from the iPhone: an edit made here is sent
//     as a new note and the original comes back unchanged (nothing is lost)
#import <UIKit/UIKit.h>
#import <CoreData/CoreData.h>  // headers only: CoreData is already loaded by Notes
#import <objc/runtime.h>
#import <objc/message.h>
#include <openssl/sha.h>
#import "ICloud.h"
#import "Loc.h"
#import "Http.h"
#import "NoteDoc.h"

#define LOG(fmt, ...) NSSLog([NSString stringWithFormat:fmt, ##__VA_ARGS__])
static NSString *const kTrash = @"TrashFolder-CloudKit";
static NSString *const kDefaultFolder = @"DefaultFolder-CloudKit";
static NSString *const kPrefsPath = @"/var/mobile/Library/Preferences/fr.leovza.notessync.plist";

static NSString *stateDir(void) { return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Notes/NotesSync"]; }

static void NSSLog(NSString *s) {
    NSLog(@"[NotesSync] %@", s);
    static dispatch_queue_t q;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ q = dispatch_queue_create("fr.leovza.notessync.log", 0); });
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], s];
    dispatch_async(q, ^{
        NSString *p = [stateDir() stringByAppendingPathComponent:@"sync.log"];
        [[NSFileManager defaultManager] createDirectoryAtPath:stateDir() withIntermediateDirectories:YES attributes:nil error:nil];
        NSDictionary *a = [[NSFileManager defaultManager] attributesOfItemAtPath:p error:nil];
        if ([a fileSize] > 256 * 1024) [[NSFileManager defaultManager] removeItemAtPath:p error:nil];
        NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:p];
        if (!h) { [line writeToFile:p atomically:NO encoding:NSUTF8StringEncoding error:nil]; return; }
        [h seekToEndOfFile];
        [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [h closeFile];
    });
}

static NSDictionary *prefs(void) { return [NSDictionary dictionaryWithContentsOfFile:kPrefsPath] ?: @{}; }
static BOOL prefBool(NSString *k, BOOL def) { id v = prefs()[k]; return v ? [v boolValue] : def; }

static NSString *sha1hex(NSString *s) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t h[20];
    SHA1(d.bytes, d.length, h);
    NSMutableString *o = [NSMutableString string];
    for (int i = 0; i < 20; i++) [o appendFormat:@"%02x", h[i]];
    return o;
}

static id msg(id o, NSString *sel) {
    SEL s = NSSelectorFromString(sel);
    return [o respondsToSelector:s] ? ((id (*)(id, SEL))objc_msgSend)(o, s) : nil;
}

#pragma mark - Notes.framework (iOS 6) access

static __weak id gAppNoteContext;   // the NoteContext created by the app (captured in -init)
static id gOwnNoteContext;
static BOOL gCreatingOwn;

static IMP origCtxInit, origCtxInitFull;
static id ctxInit(id self, SEL _cmd) {
    id r = ((id (*)(id, SEL))origCtxInit)(self, _cmd);
    if (r && !gAppNoteContext && !gCreatingOwn && [NSThread isMainThread]) gAppNoteContext = r;
    return r;
}
static id ctxInitFull(id self, SEL _cmd, id prefix, id path, BOOL migrator) {
    id r = ((id (*)(id, SEL, id, id, BOOL))origCtxInitFull)(self, _cmd, prefix, path, migrator);
    if (r && !migrator && !prefix && !gAppNoteContext && !gCreatingOwn && [NSThread isMainThread]) gAppNoteContext = r;
    return r;
}

static id findContextIn(id obj) {
    if (!obj) return nil;
    Class ctxClass = NSClassFromString(@"NoteContext");
    for (Class c = object_getClass(obj); c && c != [NSObject class]; c = class_getSuperclass(c)) {
        unsigned n = 0;
        Ivar *iv = class_copyIvarList(c, &n);
        for (unsigned i = 0; i < n; i++) {
            const char *t = ivar_getTypeEncoding(iv[i]);
            if (!t || t[0] != '@') continue;
            id v = object_getIvar(obj, iv[i]);
            if (v && [v isKindOfClass:ctxClass]) { free(iv); return v; }
        }
        free(iv);
    }
    return nil;
}

// YES if it is the app's own context (plain -save:), NO for ours (-saveOutsideApp: tells the app)
static id noteContext(BOOL *isApp) {
    id ctx = gAppNoteContext;
    if (!ctx) {
        UIApplication *app = [UIApplication sharedApplication];
        ctx = findContextIn(app) ?: findContextIn(app.delegate);
        if (!ctx) for (UIWindow *w in app.windows) {
            UIViewController *vc = w.rootViewController;
            ctx = findContextIn(vc);
            if (!ctx && [vc isKindOfClass:[UINavigationController class]])
                for (UIViewController *c in ((UINavigationController *)vc).viewControllers) if ((ctx = findContextIn(c))) break;
            if (ctx) break;
        }
        if (ctx) gAppNoteContext = ctx;
    }
    if (ctx) { if (isApp) *isApp = YES; return ctx; }
    if (!gOwnNoteContext) {
        gCreatingOwn = YES;
        gOwnNoteContext = [[NSClassFromString(@"NoteContext") alloc] init];
        gCreatingOwn = NO;
    }
    if (isApp) *isApp = NO;
    return gOwnNoteContext;
}

static NSString *noteURI(id note) {
    NSManagedObjectID *oid = [note objectID];
    return [[oid URIRepresentation] absoluteString];
}

static NSString *notePlain(id note) {
    id s = msg(note, @"contentAsPlainTextPreservingNewlines");
    if (![s isKindOfClass:[NSString class]]) s = msg(note, @"contentAsPlainText");
    return NSNormalizedNoteText(s);
}

static NSString *htmlEscape(NSString *s) {
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"&" withString:@"&amp;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"<" withString:@"&lt;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@">" withString:@"&gt;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"  " withString:@" &nbsp;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\t" withString:@"&nbsp;&nbsp;&nbsp;&nbsp;" options:0 range:NSMakeRange(0, m.length)];
    return m;
}

// iOS 6 note HTML: first line as is, then one <div> per line
static NSString *plainToHTML(NSString *plain) {
    NSArray *lines = [plain componentsSeparatedByString:@"\n"];
    NSMutableString *h = [NSMutableString stringWithString:htmlEscape(lines.count ? lines[0] : @"")];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *l = lines[i];
        [h appendFormat:@"<div>%@</div>", l.length ? htmlEscape(l) : @"<br>"];
    }
    return h;
}

static void fillNote(id note, id ctx, NSString *plain, NSDate *modified) {
    NSString *title = NSNoteTitle(plain);
    NSString *html = plainToHTML(plain);
    @try { [note setValue:@NO forKey:@"isPlainText"]; } @catch (NSException *e) {}
    [note setValue:html forKey:@"content"];
    id body = [note valueForKey:@"body"];
    if (!body) {
        // no body yet: create the NoteBody object ourselves
        id moc = [ctx valueForKey:@"managedObjectContext"];
        body = [NSClassFromString(@"NSEntityDescription") insertNewObjectForEntityForName:@"NoteBody" inManagedObjectContext:moc];
        [body setValue:html forKey:@"content"];
        [note setValue:body forKey:@"body"];
    }
    [note setValue:title forKey:@"title"];
    NSString *snippet = NSNoteSnippet(plain);
    [note setValue:[snippet isEqualToString:@"No additional text"] ? @"" : snippet forKey:@"summary"];
    [note setValue:modified ?: [NSDate date] forKey:@"modificationDate"];
}

#pragma mark - sync engine

@interface NSSyncEngine : NSObject <UIAlertViewDelegate>
+ (instancetype)shared;
- (void)syncInteractive:(BOOL)interactive completion:(void (^)(void))done;
@property (nonatomic, readonly) BOOL running;
@property (nonatomic, copy) NSString *status;
@property (nonatomic, strong) NSDate *lastSync;
@property (nonatomic, readonly) float progress;      // 0…1, < 0 = indeterminate
@property (nonatomic, readonly) BOOL busy;           // syncing or signing in
@property (nonatomic, readonly) int outcome;         // 0 working, 1 done, 2 error
@end

@implementation NSSyncEngine {
    dispatch_queue_t _q;
    NSMutableArray *_completions;
    BOOL _running, _sms, _interactive;
    UIAlertView *_alert;
    NSString *_alertKind;
    NSMutableArray *_warnings;
    BOOL _forceFull, _authBusy;
    float _progress;
    int _outcome;
}

+ (instancetype)shared {
    static NSSyncEngine *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [NSSyncEngine new]; });
    return s;
}

- (instancetype)init {
    if ((self = [super init])) {
        _q = dispatch_queue_create("fr.leovza.notessync", 0);
        _completions = [NSMutableArray array];
        ICloud *ic = [ICloud shared];
        ic.stateDir = stateDir();
        [ic load];
        NSNumber *last = ic.sync[@"lastSync"];
        if (last) _lastSync = [NSDate dateWithTimeIntervalSince1970:last.doubleValue];
    }
    return self;
}

- (BOOL)running { return _running; }
- (BOOL)busy { return _running || _authBusy; }
- (float)progress { return _progress; }
- (int)outcome { return _outcome; }

static void notifyStatus(void) {
    [[NSNotificationCenter defaultCenter] postNotificationName:@"NotesSyncStatusChanged" object:nil];
}

// from any thread
- (void)step:(float)p text:(NSString *)text {
    dispatch_block_t b = ^{
        self->_progress = p; self->_outcome = 0;
        if (text) self.status = text;
        notifyStatus();
    };
    if ([NSThread isMainThread]) b(); else dispatch_async(dispatch_get_main_queue(), b);
}

- (void)finishOK:(NSString *)status { [self finish:status ok:YES]; }
- (void)finish:(NSString *)status { [self finish:status ok:NO]; }
- (void)finish:(NSString *)status ok:(BOOL)ok {
    void (^fin)(void) = ^{
        self->_running = NO;
        self->_authBusy = NO;
        self->_outcome = status ? (ok ? 1 : 2) : 0;
        if (ok) self->_progress = 1;
        if (status) self.status = status;
        NSArray *c = [self->_completions copy];
        [self->_completions removeAllObjects];
        for (void (^b)(void) in c) b();
        [[NSNotificationCenter defaultCenter] postNotificationName:@"NotesSyncStatusChanged" object:nil];
    };
    if ([NSThread isMainThread]) fin(); else dispatch_async(dispatch_get_main_queue(), fin);
}

- (void)syncInteractive:(BOOL)interactive completion:(void (^)(void))done {
    if (done) [_completions addObject:[done copy]];
    if (_running) return;
    if (!prefBool(@"enabled", YES)) { [self finish:TR(@"Synchronisation désactivée (Réglages > Notes iCloud)", @"Sync is off (Settings > Notes iCloud)")]; return; }
    _running = YES;
    _interactive = interactive;
    ICloud *ic = [ICloud shared];
    if (!ic.appleId.length) {
        if (interactive) { [self promptLogin:nil]; [self finish:nil]; }
        else [self finish:TR(@"Tirez vers le bas pour vous connecter à iCloud", @"Pull down to sign in to iCloud")];
        return;
    }
    [self step:0.03f text:TR(@"Connexion à iCloud…", @"Connecting to iCloud…")];
    dispatch_async(_q, ^{ [self runSync]; });
}

#pragma mark auth UI

- (void)handleAuth:(ICAuthResult)a {
    ICloud *ic = [ICloud shared];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!self->_interactive) {
            [self finish:a == ICAuthError ? [NSString stringWithFormat:TR(@"Erreur : %@", @"Error: %@"), ic.lastError ?: TR(@"réseau", @"network")]
                                          : TR(@"Connexion iCloud requise : tirez vers le bas", @"iCloud sign-in needed: pull down")];
            return;
        }
        [self finish:a == ICAuthError ? [NSString stringWithFormat:TR(@"Erreur : %@", @"Error: %@"), ic.lastError ?: TR(@"réseau", @"network")] : nil];
        switch (a) {
            case ICAuthNeedsPassword: [self promptLogin:ic.lastError]; break;
            case ICAuthNeeds2FA: self->_sms = NO; [self prompt2FA:nil]; break;
            case ICAuthLocked: [self showMessage:ic.lastError ?: TR(@"Compte bloqué", @"Account locked")]; break;
            default: [self showMessage:[NSString stringWithFormat:TR(@"Synchronisation impossible : %@", @"Sync failed: %@"), ic.lastError ?: TR(@"réseau", @"network")]]; break;
        }
    });
}

- (void)showMessage:(NSString *)m {
    [[[UIAlertView alloc] initWithTitle:@"Notes iCloud" message:m delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil] show];
}

- (void)promptLogin:(NSString *)error {
    if (_alert) return;
    NSString *m = TR(@"Identifiant Apple et mot de passe du compte iCloud dont il faut synchroniser les notes.",
                     @"Apple ID and password of the iCloud account whose notes should be synced.");
    if (error.length) m = [NSString stringWithFormat:@"%@\n\n%@", error, m];
    _alert = [[UIAlertView alloc] initWithTitle:@"Notes iCloud" message:m delegate:self cancelButtonTitle:TR(@"Annuler", @"Cancel") otherButtonTitles:TR(@"Connexion", @"Sign In"), nil];
    _alert.alertViewStyle = UIAlertViewStyleLoginAndPasswordInput;
    UITextField *login = [_alert textFieldAtIndex:0];
    login.placeholder = TR(@"identifiant@icloud.com", @"name@icloud.com");
    login.keyboardType = UIKeyboardTypeEmailAddress;
    login.autocapitalizationType = UITextAutocapitalizationTypeNone;
    login.autocorrectionType = UITextAutocorrectionTypeNo;
    login.text = [ICloud shared].appleId;
    [_alert textFieldAtIndex:1].placeholder = TR(@"mot de passe", @"password");
    _alertKind = @"login";
    [_alert show];
}

- (void)prompt2FA:(NSString *)error {
    if (_alert) return;
    BOOL pushed = [ICloud shared].devicePromptSent;
    NSString *m = _sms ? TR(@"Entrez le code reçu par SMS.", @"Enter the code you received by SMS.")
        : pushed ? TR(@"Un code a été envoyé à vos appareils Apple : touchez « Autoriser » puis entrez les 6 chiffres.",
                      @"A code was sent to your Apple devices: tap \"Allow\", then enter the 6 digits.")
                 : TR(@"Entrez le code à 6 chiffres d'un de vos appareils Apple (Réglages > [votre nom] > Connexion et sécurité > Obtenir un code de validation).",
                      @"Enter the 6-digit code from one of your Apple devices (Settings > [your name] > Sign-In & Security > Get Verification Code).");
    if (error.length) m = [NSString stringWithFormat:@"%@\n\n%@", error, m];
    _alert = [[UIAlertView alloc] initWithTitle:TR(@"Code de validation", @"Verification Code") message:m delegate:self
                              cancelButtonTitle:TR(@"Annuler", @"Cancel")
                              otherButtonTitles:TR(@"Valider", @"Verify"), _sms ? nil : TR(@"Recevoir par SMS", @"Send by SMS"),
                                                _sms ? nil : TR(@"Renvoyer aux appareils", @"Resend to devices"), nil];
    _alert.alertViewStyle = UIAlertViewStylePlainTextInput;
    UITextField *f = [_alert textFieldAtIndex:0];
    f.keyboardType = UIKeyboardTypeNumberPad;
    f.placeholder = @"123456";
    _alertKind = @"2fa";
    [_alert show];
}

- (void)alertView:(UIAlertView *)av clickedButtonAtIndex:(NSInteger)idx {
    NSString *kind = _alertKind;
    _alert = nil; _alertKind = nil;
    if (idx == av.cancelButtonIndex) return;
    ICloud *ic = [ICloud shared];
    if ([kind isEqualToString:@"login"]) {
        NSString *user = [[av textFieldAtIndex:0].text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSString *pw = [av textFieldAtIndex:1].text;
        if (!user.length || !pw.length) { [self promptLogin:TR(@"Identifiant et mot de passe requis.", @"Apple ID and password required.")]; return; }
        _authBusy = YES;
        [self step:-1 text:TR(@"Connexion à iCloud…", @"Signing in to iCloud…")];
        dispatch_async(_q, ^{
            ICAuthResult r = [ic signInWithAppleId:user password:pw];
            LOG(@"sign-in: %ld %@", (long)r, ic.lastError ?: @"");
            dispatch_async(dispatch_get_main_queue(), ^{ [self finish:nil]; [self afterAuth:r]; });
        });
    } else if ([kind isEqualToString:@"2fa"]) {
        if (idx == 2 || idx == 3) {  // SMS / resend to the devices
            BOOL wantSMS = idx == 2;
            _authBusy = YES;
            [self step:-1 text:wantSMS ? TR(@"Envoi du SMS…", @"Sending SMS…") : TR(@"Envoi du code aux appareils…", @"Sending the code to your devices…")];
            dispatch_async(_q, ^{
                BOOL ok = wantSMS ? [ic requestSMSCode] : [ic resendDeviceCode] == ICAuthNeeds2FA;
                dispatch_async(dispatch_get_main_queue(), ^{
                    [self finish:nil];
                    if (wantSMS) self->_sms = ok;
                    [self prompt2FA:ok ? nil : (ic.lastError ?: TR(@"Envoi impossible.", @"Could not send the code."))];
                });
            });
            return;
        }
        NSString *code = [[av textFieldAtIndex:0].text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        BOOL sms = _sms;
        _authBusy = YES;
        [self step:-1 text:TR(@"Vérification du code…", @"Checking the code…")];
        dispatch_async(_q, ^{
            ICAuthResult r = [ic verifyCode:code sms:sms];
            LOG(@"2FA: %ld %@", (long)r, ic.lastError ?: @"");
            dispatch_async(dispatch_get_main_queue(), ^{
                [self finish:nil];
                if (r == ICAuthNeeds2FA) { [self prompt2FA:ic.lastError ?: TR(@"Code refusé.", @"Wrong code.")]; return; }
                [self afterAuth:r];
            });
        });
    }
}

- (void)afterAuth:(ICAuthResult)r {
    ICloud *ic = [ICloud shared];
    switch (r) {
        case ICAuthOK: [self syncInteractive:YES completion:nil]; break;
        case ICAuthNeeds2FA: _sms = NO; [self prompt2FA:nil]; break;
        case ICAuthNeedsPassword: [self promptLogin:ic.lastError]; break;
        default:
            [self finish:[NSString stringWithFormat:TR(@"Erreur : %@", @"Error: %@"), ic.lastError ?: TR(@"réseau", @"network")]];
            [self showMessage:ic.lastError ?: TR(@"Connexion impossible", @"Could not sign in")];
    }
}

#pragma mark records

- (NSString *)recordPath:(NSString *)rn {
    NSString *safe = [[rn componentsSeparatedByCharactersInSet:[[NSCharacterSet alphanumericCharacterSet] invertedSet]] componentsJoinedByString:@"_"];
    return [[stateDir() stringByAppendingPathComponent:@"records"] stringByAppendingPathComponent:[safe stringByAppendingString:@".json"]];
}
- (void)cacheRecord:(NSDictionary *)rec {
    NSString *rn = rec[@"recordName"];
    if (!rn) return;
    [[NSFileManager defaultManager] createDirectoryAtPath:[stateDir() stringByAppendingPathComponent:@"records"] withIntermediateDirectories:YES attributes:nil error:nil];
    [[NSJSONSerialization dataWithJSONObject:rec options:0 error:nil] writeToFile:[self recordPath:rn] atomically:YES];
}
- (NSDictionary *)cachedRecord:(NSString *)rn {
    NSData *d = [NSData dataWithContentsOfFile:[self recordPath:rn]];
    return d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
}
- (void)dropRecord:(NSString *)rn { [[NSFileManager defaultManager] removeItemAtPath:[self recordPath:rn] error:nil]; }

static id fieldValue(NSDictionary *rec, NSString *name) {
    NSDictionary *f = rec[@"fields"][name];
    return [f isKindOfClass:[NSDictionary class]] ? f[@"value"] : nil;
}
static NSString *folderOf(NSDictionary *rec) {
    id v = fieldValue(rec, @"Folder");
    if ([v isKindOfClass:[NSDictionary class]] && v[@"recordName"]) return v[@"recordName"];
    id p = rec[@"parent"];
    return [p isKindOfClass:[NSDictionary class]] ? p[@"recordName"] : nil;
}
static NSString *b64Text(id v) {
    NSData *d = B64Dec(v);
    return d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
}

- (NoteDoc *)docForRecord:(NSDictionary *)rec {
    NSData *z = B64Dec(fieldValue(rec, @"TextDataEncrypted"));
    if (!z.length) {
        id asset = fieldValue(rec, @"TextDataAsset");
        if ([asset isKindOfClass:[NSDictionary class]] && asset[@"downloadURL"]) z = [[ICloud shared] download:asset[@"downloadURL"]];
    }
    return z.length ? [NoteDoc docWithCompressedData:z] : nil;
}

// plain text of a remote note + whether it may be overwritten from the iPhone
- (NSString *)plainForRecord:(NSDictionary *)rec readOnly:(BOOL *)ro {
    NoteDoc *doc = [self docForRecord:rec];
    if (doc) {
        if (ro) *ro = doc.hasRichContent || !doc.editable;
        return doc.plainText.length ? doc.plainText : (b64Text(fieldValue(rec, @"TitleEncrypted")) ?: @"Note");
    }
    if (ro) *ro = YES;
    NSString *t = b64Text(fieldValue(rec, @"TitleEncrypted")) ?: @"Note";
    NSString *s = b64Text(fieldValue(rec, @"SnippetEncrypted"));
    return NSNormalizedNoteText(s.length ? [NSString stringWithFormat:@"%@\n\n%@", t, s] : t);
}

static NSDate *recDate(NSDictionary *rec, NSString *field) {
    id v = fieldValue(rec, field);
    return [v respondsToSelector:@selector(doubleValue)] && [v doubleValue] > 0 ? [NSDate dateWithTimeIntervalSince1970:[v doubleValue] / 1000.0] : nil;
}

static BOOL isGone(NSDictionary *rec) {
    if ([rec[@"deleted"] boolValue]) return YES;
    if (rec[@"serverErrorCode"]) return YES;
    if (![rec[@"recordType"] isEqual:@"Note"]) return YES;
    if ([fieldValue(rec, @"Deleted") intValue] == 1) return YES;
    return [folderOf(rec) isEqualToString:kTrash];
}

#pragma mark main sync

// nil + *abort: the sync is over (already reported). quiet: let the caller decide (no report).
- (NSDictionary *)ck:(NSString *)path body:(NSDictionary *)body abort:(BOOL *)abort {
    return [self ck:path body:body abort:abort quiet:NO];
}
- (NSDictionary *)ck:(NSString *)path body:(NSDictionary *)body abort:(BOOL *)abort quiet:(BOOL)quiet {
    ICAuthResult a = ICAuthOK;
    NSDictionary *r = [[ICloud shared] ck:path body:body authResult:&a];
    if (r) return r;
    *abort = YES;
    if (quiet && a == ICAuthError) return nil;
    if (a != ICAuthOK && a != ICAuthError) [self handleAuth:a];
    else [self failed];
    return nil;
}

- (void)runSync {
    ICloud *ic = [ICloud shared];
    _warnings = [NSMutableArray array];
    ICAuthResult a = [ic ensureSession];
    if (a != ICAuthOK) { LOG(@"session: %ld %@", (long)a, ic.lastError ?: @""); [self handleAuth:a]; return; }
    [self step:0.1f text:TR(@"Réception des notes iCloud…", @"Downloading iCloud notes…")];

    // 1. pull the changes of the Notes zone
    NSMutableDictionary *changed = [NSMutableDictionary dictionary];
    NSString *token = ic.sync[@"syncToken"];
    BOOL abort = NO, retriedFull = NO;
    for (int page = 0; page < 500; page++) {
        NSMutableDictionary *zone = [@{@"zoneID": @{@"zoneName": @"Notes"}, @"desiredRecordTypes": @[@"Note"]} mutableCopy];
        if (token) zone[@"syncToken"] = token;
        BOOL canRetry = token && !retriedFull;
        NSDictionary *r = [self ck:@"/changes/zone" body:@{@"zones": @[zone], @"resultsLimit": @200} abort:&abort quiet:canRetry];
        if (!r && canRetry && abort) {
            // HTTP error with a sync token (expired token?): one full pass
            LOG(@"changes with token failed (%@): full sync", [ICloud shared].lastError);
            abort = NO; retriedFull = YES; token = nil; [changed removeAllObjects];
            continue;
        }
        if (abort) return;
        NSDictionary *z = [r[@"zones"] isKindOfClass:[NSArray class]] && [r[@"zones"] count] ? r[@"zones"][0] : nil;
        if (!z) break;
        NSString *err = z[@"serverErrorCode"];
        if (err) {
            if ([err isEqualToString:@"ZONE_NOT_FOUND"]) { LOG(@"no Notes zone yet"); token = nil; break; }
            if (token) { LOG(@"sync token refused (%@): full sync", err); token = nil; [changed removeAllObjects]; continue; }
            [self finish:[NSString stringWithFormat:TR(@"Erreur iCloud : %@", @"iCloud error: %@"), err]];
            return;
        }
        for (NSDictionary *rec in z[@"records"]) if (rec[@"recordName"]) changed[rec[@"recordName"]] = rec;
        [self step:MIN(0.1f + 0.06f * (page + 1), 0.4f)
              text:[NSString stringWithFormat:TR(@"Réception des notes iCloud… (%lu)", @"Downloading iCloud notes… (%lu)"), (unsigned long)changed.count]];
        if (z[@"syncToken"]) token = z[@"syncToken"];
        if (![z[@"moreComing"] boolValue]) break;
    }
    LOG(@"pulled %lu change(s)", (unsigned long)changed.count);

    // 2. decode on this queue (may download big bodies), then apply on the main thread
    NSMutableDictionary *map = [ic.sync[@"map"] mutableCopy] ?: [NSMutableDictionary dictionary];
    NSMutableArray *upserts = [NSMutableArray array], *removals = [NSMutableArray array];
    NSUInteger done = 0, total = changed.count;
    for (NSString *rn in changed) {
        NSDictionary *rec = changed[rn];
        if (total > 5 && (++done % 5 == 0))
            [self step:0.4f + 0.18f * done / total text:[NSString stringWithFormat:TR(@"Lecture des notes (%lu/%lu)…", @"Reading notes (%lu/%lu)…"),
                                                         (unsigned long)done, (unsigned long)total]];
        if (isGone(rec)) { [removals addObject:rn]; continue; }
        NSString *folder = folderOf(rec);
        if (folder) ic.sync[@"lastFolder"] = folder;
        if ([map[rn][@"t"] isEqual:rec[@"recordChangeTag"]]) { [self cacheRecord:rec]; continue; }  // our own write
        BOOL ro = NO;
        NSString *plain = [self plainForRecord:rec readOnly:&ro];
        [self cacheRecord:rec];
        [upserts addObject:@{@"rn": rn, @"plain": plain, @"ro": @(ro), @"tag": rec[@"recordChangeTag"] ?: @"",
                             @"mod": recDate(rec, @"ModificationDate") ?: [NSDate date],
                             @"created": recDate(rec, @"CreationDate") ?: [NSDate date]}];
    }

    [self step:0.6f text:TR(@"Mise à jour de Notes…", @"Updating Notes…")];
    __block NSArray *ops = nil;
    __block NSString *applyError = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @try { ops = [self applyRemote:upserts removals:removals map:map]; }
        @catch (NSException *e) { applyError = e.reason ?: e.name; LOG(@"apply failed: %@", e); }
    });
    if (applyError) { [self finish:[NSString stringWithFormat:TR(@"Erreur Notes : %@", @"Notes error: %@"), applyError]]; return; }
    ic.sync[@"map"] = map;
    if (_forceFull) [ic.sync removeObjectForKey:@"syncToken"];
    else if (token) ic.sync[@"syncToken"] = token;
    _forceFull = NO;
    [ic save];

    // 3. push the changes made on the iPhone
    NSUInteger pushed = 0, failed = 0;
    NSUInteger opIndex = 0;
    for (NSDictionary *op in ops) {
        opIndex++;
        [self step:0.65f + 0.33f * (opIndex - 1) / ops.count
              text:[NSString stringWithFormat:TR(@"Envoi vers iCloud (%lu/%lu)…", @"Uploading to iCloud (%lu/%lu)…"), (unsigned long)opIndex, (unsigned long)ops.count]];
        BOOL ok = [self push:op map:map abort:&abort];
        if (abort) { ic.sync[@"map"] = map; [ic save]; return; }
        if (ok) pushed++; else failed++;
        ic.sync[@"map"] = map;
        [ic save];
    }
    LOG(@"applied %lu / %lu remote, pushed %lu, failed %lu", (unsigned long)upserts.count, (unsigned long)removals.count,
        (unsigned long)pushed, (unsigned long)failed);
    self.lastSync = [NSDate date];
    ic.sync[@"lastSync"] = @(self.lastSync.timeIntervalSince1970);
    [ic save];
    NSDateFormatter *df = [NSDateFormatter new];
    df.dateFormat = @"HH:mm";
    NSArray *warn = [_warnings copy];
    if (failed) [self finish:[NSString stringWithFormat:TR(@"%lu note(s) non envoyée(s) — %@", @"%lu note(s) not uploaded — %@"), (unsigned long)failed, ic.lastError ?: @""]];
    else [self finishOK:[NSString stringWithFormat:TR(TR(@"Synchronisé avec iCloud à %@", @"Synced with iCloud at %@"), @"Synced with iCloud at %@"), [df stringFromDate:self.lastSync]]];
    if (warn.count && _interactive)
        dispatch_async(dispatch_get_main_queue(), ^{ [self showMessage:[warn componentsJoinedByString:@"\n\n"]]; });
}

- (void)failed {
    ICloud *ic = [ICloud shared];
    [self finish:[NSString stringWithFormat:TR(@"Erreur : %@", @"Error: %@"), ic.lastError ?: TR(@"réseau", @"network")]];
}

// main thread: remote -> Core Data, then the list of local changes to send
- (NSArray *)applyRemote:(NSArray *)upserts removals:(NSArray *)removals map:(NSMutableDictionary *)map {
    BOOL isApp = NO;
    id ctx = noteContext(&isApp);
    id store = msg(ctx, @"localStore");
    if (!ctx || !store) [NSException raise:@"NotesSync" format:@"%@", TR(@"base de Notes introuvable", @"Notes database not found")];
    NSArray *notes = ((id (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"allVisibleNotesInCollection:"), store);
    NSMutableDictionary *byURI = [NSMutableDictionary dictionary];
    for (id n in notes) byURI[noteURI(n)] = n;
    NSMutableDictionary *uriToRn = [NSMutableDictionary dictionary];
    for (NSString *rn in map) if (map[rn][@"u"]) uriToRn[map[rn][@"u"]] = rn;
    BOOL firstSync = map.count == 0;
    BOOL dirty = NO;
    NSMutableArray *created = [NSMutableArray array];   // {note, rn, ro, tag} to map after the save (permanent ids)

    // first sync: same text on both sides = same note (no duplicates after a reinstall)
    NSMutableDictionary *unmappedByText = [NSMutableDictionary dictionary];
    if (firstSync) for (NSString *u in byURI) if (!uriToRn[u]) unmappedByText[notePlain(byURI[u])] = byURI[u];

    for (NSDictionary *up in upserts) {
        NSString *rn = up[@"rn"], *plain = up[@"plain"];
        NSDictionary *m = map[rn];
        id local = m ? byURI[m[@"u"]] : nil;
        if (!m && firstSync && unmappedByText[plain]) {
            local = unmappedByText[plain];
            [unmappedByText removeObjectForKey:plain];
            map[rn] = @{@"u": noteURI(local), @"t": up[@"tag"], @"h": sha1hex(notePlain(local)), @"ro": up[@"ro"]};
            uriToRn[noteURI(local)] = rn;
            continue;
        }
        if (local) {
            NSString *lp = notePlain(local);
            BOOL localChanged = ![sha1hex(lp) isEqualToString:m[@"h"]];
            if (localChanged && ![lp isEqualToString:plain]) {
                // edited on both sides: keep the iPhone version as a separate note (sent as new)
                id copy = msg(ctx, @"newlyAddedNote");
                [copy setValue:store forKey:@"store"];
                fillNote(copy, ctx, lp, [local valueForKey:@"modificationDate"]);
                [copy setValue:[NSDate date] forKey:@"creationDate"];
                [_warnings addObject:[NSString stringWithFormat:TR(@"« %@ » a été modifiée ici et sur iCloud : la version de l'iPhone est gardée en copie.", @"\"%@\" was edited here and on iCloud: the iPhone version is kept as a copy."), NSNoteTitle(lp)]];
            }
            if (![lp isEqualToString:plain]) fillNote(local, ctx, plain, up[@"mod"]);
            [created addObject:@{@"note": local, @"rn": rn, @"ro": up[@"ro"], @"tag": up[@"tag"]}];
        } else {
            id n = msg(ctx, @"newlyAddedNote");
            [n setValue:store forKey:@"store"];
            fillNote(n, ctx, plain, up[@"mod"]);
            [n setValue:up[@"created"] forKey:@"creationDate"];
            [created addObject:@{@"note": n, @"rn": rn, @"ro": up[@"ro"], @"tag": up[@"tag"]}];
        }
        dirty = YES;
    }
    for (NSString *rn in removals) {
        NSDictionary *m = map[rn];
        if (!m) { [self dropRecord:rn]; continue; }
        id local = byURI[m[@"u"]];
        if (local) {
            if ([sha1hex(notePlain(local)) isEqualToString:m[@"h"]]) {
                ((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"deleteNote:"), local);
                [byURI removeObjectForKey:m[@"u"]];
                dirty = YES;
            } else {
                [_warnings addObject:[NSString stringWithFormat:TR(@"« %@ » a été supprimée sur iCloud mais modifiée ici : elle sera renvoyée.", @"\"%@\" was deleted on iCloud but edited here: it will be uploaded again."), NSNoteTitle(notePlain(local))]];
            }
        }
        [uriToRn removeObjectForKey:m[@"u"]];
        [map removeObjectForKey:rn];
        [self dropRecord:rn];
    }
    if (dirty) [self saveContext:ctx isApp:isApp];
    for (NSDictionary *c in created) {
        id n = c[@"note"];
        NSString *u = noteURI(n);
        map[c[@"rn"]] = @{@"u": u, @"t": c[@"tag"], @"h": sha1hex(notePlain(n)), @"ro": c[@"ro"]};
        uriToRn[u] = c[@"rn"];
        byURI[u] = n;
    }

    // local changes
    notes = ((id (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"allVisibleNotesInCollection:"), store);
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableArray *ops = [NSMutableArray array];
    for (id n in notes) {
        NSString *u = noteURI(n);
        if ([[n objectID] isTemporaryID]) continue;
        [seen addObject:u];
        NSString *plain = notePlain(n);
        NSString *rn = uriToRn[u];
        if (!rn) {
            if (plain.length) [ops addObject:@{@"op": @"create", @"u": u, @"plain": plain}];
        } else if (![sha1hex(plain) isEqualToString:map[rn][@"h"]]) {
            [ops addObject:@{@"op": [map[rn][@"ro"] boolValue] ? @"fork" : @"update", @"u": u, @"rn": rn, @"plain": plain}];
        }
    }
    NSMutableArray *missing = [NSMutableArray array];
    for (NSString *rn in [map allKeys]) if (![seen containsObject:map[rn][@"u"]]) [missing addObject:rn];
    if (missing.count > 5 && missing.count * 2 > map.count) {
        // the local base lost most notes at once (reset, restore…): do not empty iCloud, download them again
        LOG(@"%lu linked notes missing locally: no deletion, full download next time", (unsigned long)missing.count);
        for (NSString *rn in missing) { [map removeObjectForKey:rn]; [self dropRecord:rn]; }
        _forceFull = YES;
        [_warnings addObject:TR(@"Beaucoup de notes ont disparu de l'iPhone d'un coup : rien n'est supprimé sur iCloud, elles seront retéléchargées à la prochaine synchronisation.", @"Many notes vanished from the iPhone at once: nothing is deleted on iCloud, they will be downloaded again on the next sync.")];
    } else {
        for (NSString *rn in missing) [ops addObject:@{@"op": @"trash", @"rn": rn}];
    }
    return ops;
}

- (void)saveContext:(id)ctx isApp:(BOOL)isApp {
    NSError *err = nil;
    BOOL ok = isApp ? ((BOOL (*)(id, SEL, NSError **))objc_msgSend)(ctx, @selector(save:), &err)
                    : ((BOOL (*)(id, SEL, NSError **))objc_msgSend)(ctx, NSSelectorFromString(@"saveOutsideApp:"), &err);
    if (!ok) [NSException raise:@"NotesSync" format:TR(@"enregistrement impossible (%@)", @"could not save (%@)"), err.localizedDescription ?: @"?"];
}

#pragma mark push

static NSDictionary *ref(NSString *rn) {
    return @{@"recordName": rn, @"action": @"VALIDATE", @"zoneID": @{@"zoneName": @"Notes"}};
}
static NSNumber *nowMs(void) { return @((long long)([NSDate date].timeIntervalSince1970 * 1000)); }

- (NSString *)folderForNewNotes:(BOOL *)abort {
    ICloud *ic = [ICloud shared];
    NSString *f = ic.sync[@"defaultFolder"];
    if (f) return f;
    NSDictionary *r = [self ck:@"/records/lookup" body:@{@"records": @[@{@"recordName": kDefaultFolder}], @"zoneID": @{@"zoneName": @"Notes"}} abort:abort];
    if (*abort) return nil;
    NSDictionary *rec = [r[@"records"] isKindOfClass:[NSArray class]] && [r[@"records"] count] ? r[@"records"][0] : nil;
    if (rec && !rec[@"serverErrorCode"] && ![rec[@"deleted"] boolValue] && [fieldValue(rec, @"Deleted") intValue] != 1) f = kDefaultFolder;
    else f = ic.sync[@"lastFolder"] ?: kDefaultFolder;
    ic.sync[@"defaultFolder"] = f;
    return f;
}

- (NSDictionary *)modify:(NSDictionary *)record type:(NSString *)type abort:(BOOL *)abort error:(NSString **)error {
    NSDictionary *r = [self ck:@"/records/modify" body:@{@"operations": @[@{@"operationType": type, @"record": record}],
                                                         @"zoneID": @{@"zoneName": @"Notes"}} abort:abort];
    if (!r) return nil;
    NSDictionary *ack = [r[@"records"] isKindOfClass:[NSArray class]] && [r[@"records"] count] ? r[@"records"][0] : nil;
    if (!ack || ack[@"serverErrorCode"]) {
        if (error) *error = ack[@"serverErrorCode"] ?: TR(@"réponse vide", @"empty answer");
        LOG(@"modify %@ refused: %@ %@", record[@"recordName"], ack[@"serverErrorCode"], ack[@"reason"] ?: @"");
        return nil;
    }
    return ack;
}

- (NSDictionary *)lookup:(NSString *)rn abort:(BOOL *)abort {
    NSDictionary *r = [self ck:@"/records/lookup" body:@{@"records": @[@{@"recordName": rn}], @"zoneID": @{@"zoneName": @"Notes"}} abort:abort];
    NSDictionary *rec = [r[@"records"] isKindOfClass:[NSArray class]] && [r[@"records"] count] ? r[@"records"][0] : nil;
    if (rec && !rec[@"serverErrorCode"]) [self cacheRecord:rec];
    return rec;
}

- (NSDictionary *)createRemote:(NSString *)plain abort:(BOOL *)abort {
    NSString *folder = [self folderForNewNotes:abort];
    if (*abort) return nil;
    NSData *doc = [NoteDoc compressedNewDocumentWithText:plain];
    NSString *norm = NSNormalizedNoteText(plain);
    NSNumber *now = nowMs();
    NSDictionary *fields = @{
        @"CreationDate": @{@"value": now}, @"ModificationDate": @{@"value": now},
        @"TitleEncrypted": @{@"value": B64Enc([NSNoteTitle(norm) dataUsingEncoding:NSUTF8StringEncoding])},
        @"SnippetEncrypted": @{@"value": B64Enc([NSNoteSnippet(norm) dataUsingEncoding:NSUTF8StringEncoding])},
        @"TextDataEncrypted": @{@"value": B64Enc(doc)},
        @"Folder": @{@"value": ref(folder)}, @"Folders": @{@"value": @[ref(folder)]},
        @"FirstAttachmentThumbnail": @{}, @"FirstAttachmentUTIEncrypted": @{}, @"TextDataAsset": @{}};
    NSDictionary *record = @{@"recordName": [NSUUID UUID].UUIDString, @"recordType": @"Note", @"fields": fields,
                             @"parent": @{@"recordName": folder}, @"createShortGUID": @YES};
    NSString *err = nil;
    NSDictionary *ack = [self modify:record type:@"create" abort:abort error:&err];
    if (ack) [self cacheRecord:ack];
    return ack;
}

- (BOOL)push:(NSDictionary *)op map:(NSMutableDictionary *)map abort:(BOOL *)abort {
    NSString *kind = op[@"op"], *rn = op[@"rn"], *plain = op[@"plain"];
    LOG(@"push %@ %@", kind, rn ?: @"(new)");
    if ([kind isEqualToString:@"create"]) {
        NSDictionary *ack = [self createRemote:plain abort:abort];
        if (!ack) return NO;
        map[ack[@"recordName"]] = @{@"u": op[@"u"], @"t": ack[@"recordChangeTag"] ?: @"", @"h": sha1hex(plain), @"ro": @NO};
        return YES;
    }
    if ([kind isEqualToString:@"fork"]) {
        // the iCloud note has content we cannot write back: the iPhone text becomes a new note,
        // the original comes back as it is
        NSDictionary *ack = [self createRemote:plain abort:abort];
        if (!ack) return NO;
        map[ack[@"recordName"]] = @{@"u": op[@"u"], @"t": ack[@"recordChangeTag"] ?: @"", @"h": sha1hex(plain), @"ro": @NO};
        NSDictionary *orig = [self cachedRecord:rn] ?: [self lookup:rn abort:abort];
        [map removeObjectForKey:rn];
        if (orig && !isGone(orig)) {
            BOOL ro = YES;
            NSString *op2 = [self plainForRecord:orig readOnly:&ro];
            __block NSDictionary *entry = nil;
            dispatch_sync(dispatch_get_main_queue(), ^{
                @try {
                    BOOL isApp = NO;
                    id ctx = noteContext(&isApp);
                    id n = msg(ctx, @"newlyAddedNote");
                    [n setValue:msg(ctx, @"localStore") forKey:@"store"];
                    fillNote(n, ctx, op2, recDate(orig, @"ModificationDate"));
                    [n setValue:recDate(orig, @"CreationDate") ?: [NSDate date] forKey:@"creationDate"];
                    [self saveContext:ctx isApp:isApp];
                    entry = @{@"u": noteURI(n), @"t": orig[@"recordChangeTag"] ?: @"", @"h": sha1hex(notePlain(n)), @"ro": @(ro)};
                } @catch (NSException *e) { LOG(@"restore failed: %@", e); }
            });
            if (entry) map[rn] = entry;
        }
        [_warnings addObject:[NSString stringWithFormat:TR(@"« %@ » contient des éléments que l'iPhone ne sait pas réécrire (liste, case à cocher, pièce jointe) : votre version est envoyée comme nouvelle note, l'originale est conservée.", @"\"%@\" has content the iPhone cannot write back (list, checklist, attachment): your version is uploaded as a new note and the original is kept."), NSNoteTitle(plain)]];
        return YES;
    }
    NSDictionary *rec = [self cachedRecord:rn] ?: [self lookup:rn abort:abort];
    if (*abort) return NO;
    if (!rec || isGone(rec)) {
        [map removeObjectForKey:rn];
        [self dropRecord:rn];
        if ([kind isEqualToString:@"update"]) {   // gone on iCloud meanwhile: send it again as a new note
            NSDictionary *ack = [self createRemote:plain abort:abort];
            if (!ack) return NO;
            map[ack[@"recordName"]] = @{@"u": op[@"u"], @"t": ack[@"recordChangeTag"] ?: @"", @"h": sha1hex(plain), @"ro": @NO};
        }
        return YES;
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        NSString *folder = folderOf(rec) ?: kDefaultFolder;
        NSMutableDictionary *fields = [NSMutableDictionary dictionary];
        NSMutableDictionary *record = [@{@"recordName": rn, @"recordType": @"Note", @"recordChangeTag": rec[@"recordChangeTag"] ?: @""} mutableCopy];
        if (rec[@"shortGUID"]) record[@"shortGUID"] = rec[@"shortGUID"];
        if ([kind isEqualToString:@"trash"]) {
            fields[@"Folder"] = @{@"value": ref(kTrash)};
            fields[@"Folders"] = @{@"value": @[ref(kTrash)]};
            fields[@"FoldersModificationDate"] = @{@"value": nowMs()};
            record[@"parent"] = @{@"recordName": kTrash};
        } else {
            NoteDoc *doc = [self docForRecord:rec];
            NSData *edited = [doc compressedEditWithText:plain];
            if (!edited || doc.hasRichContent) {
                NSMutableDictionary *fork = [op mutableCopy]; fork[@"op"] = @"fork";
                return [self push:fork map:map abort:abort];
            }
            for (NSString *k in @[@"TitleEncrypted", @"SnippetEncrypted", @"TextDataEncrypted", @"CreationDate", @"ModificationDate", @"FoldersModificationDate"]) {
                id v = fieldValue(rec, k);
                if (v) fields[k] = @{@"value": v};
            }
            for (NSString *k in @[@"FirstAttachmentThumbnail", @"FirstAttachmentUTIEncrypted", @"TextDataAsset"]) fields[k] = @{};
            NSString *norm = NSNormalizedNoteText(plain);
            fields[@"TitleEncrypted"] = @{@"value": B64Enc([NSNoteTitle(norm) dataUsingEncoding:NSUTF8StringEncoding])};
            fields[@"SnippetEncrypted"] = @{@"value": B64Enc([NSNoteSnippet(norm) dataUsingEncoding:NSUTF8StringEncoding])};
            fields[@"TextDataEncrypted"] = @{@"value": B64Enc(edited)};
            fields[@"ModificationDate"] = @{@"value": nowMs()};
            fields[@"Folder"] = @{@"value": ref(folder)};
            fields[@"Folders"] = @{@"value": @[ref(folder)]};
            record[@"parent"] = @{@"recordName": folder};
        }
        record[@"fields"] = fields;
        NSString *err = nil;
        NSDictionary *ack = [self modify:record type:@"update" abort:abort error:&err];
        if (*abort) return NO;
        if (ack) {
            if ([kind isEqualToString:@"trash"]) { [map removeObjectForKey:rn]; [self dropRecord:rn]; }
            else {
                [self cacheRecord:ack];
                map[rn] = @{@"u": op[@"u"], @"t": ack[@"recordChangeTag"] ?: @"", @"h": sha1hex(plain), @"ro": @NO};
            }
            return YES;
        }
        // changed on iCloud since our copy: fetch it and try once more
        rec = [self lookup:rn abort:abort];
        if (*abort || !rec) return NO;
        if (isGone(rec)) { [map removeObjectForKey:rn]; [self dropRecord:rn]; return YES; }
    }
    return NO;
}
@end

#pragma mark - progress bar (iOS 6 Notes look: stitched brown leather, yellow paper, Marker Felt)

static UIColor *rgb(int r, int g, int b) { return [UIColor colorWithRed:r / 255.0 green:g / 255.0 blue:b / 255.0 alpha:1]; }
static NSHashTable *gBars, *gControls;
static const void *kBarKey = &kBarKey, *kRefreshKey = &kRefreshKey;

@interface NSSyncBar : UIView
@property (nonatomic, weak) UINavigationBar *navBar;
- (void)refresh;
@end

@implementation NSSyncBar {
    UILabel *_label;
    float _progress;
    int _outcome;
    BOOL _shown;
    NSTimer *_anim;
    CGFloat _phase;
}
static const CGFloat kBarH = 36;

- (instancetype)initWithFrame:(CGRect)f {
    if ((self = [super initWithFrame:f])) {
        self.opaque = NO;
        self.userInteractionEnabled = NO;
        self.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        self.contentMode = UIViewContentModeRedraw;
        _label = [[UILabel alloc] initWithFrame:CGRectMake(12, 3, f.size.width - 24, 18)];
        _label.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        _label.backgroundColor = [UIColor clearColor];
        _label.textAlignment = NSTextAlignmentCenter;
        _label.font = [UIFont fontWithName:@"MarkerFelt-Thin" size:14] ?: [UIFont boldSystemFontOfSize:12];
        _label.textColor = rgb(255, 243, 214);
        _label.shadowColor = [UIColor colorWithWhite:0 alpha:0.55];
        _label.shadowOffset = CGSizeMake(0, -1);
        _label.adjustsFontSizeToFitWidth = YES;
        _label.minimumScaleFactor = 0.7;
        [self addSubview:_label];
        self.hidden = YES;
    }
    return self;
}

- (CGFloat)topY { return self.navBar ? CGRectGetMaxY(self.navBar.frame) : 0; }

- (void)drawRect:(CGRect)rect {
    CGContextRef c = UIGraphicsGetCurrentContext();
    CGRect r = self.bounds;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    // leather
    CGFloat leather[] = {0.52, 0.34, 0.19, 1, 0.33, 0.20, 0.10, 1};
    CGGradientRef g = CGGradientCreateWithColorComponents(cs, leather, NULL, 2);
    CGContextDrawLinearGradient(c, g, CGPointZero, CGPointMake(0, r.size.height), 0);
    CGGradientRelease(g);
    // grain
    srandom(7);
    for (int i = 0; i < (int)(r.size.width * r.size.height / 18); i++) {
        CGContextSetRGBFillColor(c, 0, 0, 0, (random() % 100) / 1400.0);
        CGContextFillRect(c, CGRectMake(random() % (int)MAX(1, r.size.width), random() % (int)r.size.height, 1, 1));
    }
    // stitches
    CGFloat dash[] = {4, 3};
    CGContextSetLineDash(c, 0, dash, 2);
    CGContextSetLineWidth(c, 1);
    CGContextSetRGBStrokeColor(c, 0.93, 0.85, 0.66, 0.75);
    CGContextMoveToPoint(c, 4, r.size.height - 3.5); CGContextAddLineToPoint(c, r.size.width - 4, r.size.height - 3.5);
    CGContextStrokePath(c);
    CGContextSetLineDash(c, 0, NULL, 0);
    // track
    CGRect track = CGRectMake(14, 23, r.size.width - 28, 7);
    UIBezierPath *tp = [UIBezierPath bezierPathWithRoundedRect:track cornerRadius:3.5];
    CGContextSetRGBFillColor(c, 0.17, 0.10, 0.04, 0.85);
    [tp fill];
    // fill: yellow note paper (red when it failed)
    CGRect fill = track;
    if (_progress < 0) {
        CGFloat w = track.size.width * 0.28;
        CGFloat x = fmod(_phase, track.size.width + w) - w;
        fill = CGRectIntersection(track, CGRectMake(track.origin.x + x, track.origin.y, w, track.size.height));
    } else fill.size.width = MAX(7, track.size.width * MIN(1, _progress));
    if (!CGRectIsEmpty(fill)) {
        CGContextSaveGState(c);
        [[UIBezierPath bezierPathWithRoundedRect:fill cornerRadius:3.5] addClip];
        CGFloat paper[] = {1.0, 0.94, 0.58, 1, 0.96, 0.78, 0.25, 1};
        CGFloat red[] = {0.95, 0.55, 0.45, 1, 0.78, 0.25, 0.18, 1};
        g = CGGradientCreateWithColorComponents(cs, _outcome == 2 ? red : paper, NULL, 2);
        CGContextDrawLinearGradient(c, g, CGPointMake(0, fill.origin.y), CGPointMake(0, CGRectGetMaxY(fill)), 0);
        CGGradientRelease(g);
        // ruled line of the paper
        CGContextSetRGBStrokeColor(c, 0.80, 0.62, 0.30, 0.6);
        CGContextMoveToPoint(c, fill.origin.x, fill.origin.y + 4.5); CGContextAddLineToPoint(c, CGRectGetMaxX(fill), fill.origin.y + 4.5);
        CGContextStrokePath(c);
        CGContextRestoreGState(c);
    }
    // inner highlight of the track
    CGContextSetRGBStrokeColor(c, 1, 1, 1, 0.12);
    [[UIBezierPath bezierPathWithRoundedRect:CGRectInset(track, -0.5, -0.5) cornerRadius:4] stroke];
    CGColorSpaceRelease(cs);
}

- (void)tick { _phase += 6; [self setNeedsDisplay]; }

- (void)setVisible:(BOOL)show {
    CGFloat y = [self topY];
    CGRect on = CGRectMake(0, y, self.superview.bounds.size.width, kBarH), off = on;
    off.origin.y = y - kBarH;
    if (show == _shown) { if (show) self.frame = on; return; }
    _shown = show;
    if (show) { self.frame = off; self.hidden = NO; }
    [UIView animateWithDuration:0.3 animations:^{ self.frame = show ? on : off; } completion:^(BOOL f) { if (!self->_shown) self.hidden = YES; }];
}

- (void)refresh {
    NSSyncEngine *e = [NSSyncEngine shared];
    _progress = e.busy ? e.progress : 1;
    _outcome = e.busy ? 0 : e.outcome;
    _label.text = e.status;
    if (_progress < 0 && !_anim) _anim = [NSTimer scheduledTimerWithTimeInterval:0.04 target:self selector:@selector(tick) userInfo:nil repeats:YES];
    if (_progress >= 0) { [_anim invalidate]; _anim = nil; }
    [self setNeedsDisplay];
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(hideLater) object:nil];
    if (e.busy) [self setVisible:YES];
    else if (_outcome) { [self setVisible:YES]; [self performSelector:@selector(hideLater) withObject:nil afterDelay:_outcome == 2 ? 4 : 1.8]; }
    else [self setVisible:NO];
}
- (void)hideLater { [_anim invalidate]; _anim = nil; [self setVisible:NO]; }
@end

@interface NSRefreshTarget : NSObject
+ (void)refresh:(UIRefreshControl *)rc;
+ (void)updateTitles;
@end
@implementation NSRefreshTarget
+ (void)updateTitles {
    NSSyncEngine *e = [NSSyncEngine shared];
    for (UIRefreshControl *rc in [gControls allObjects]) {
        if (rc.refreshing && e.busy) [rc endRefreshing];   // the bar takes over
    }
    for (NSSyncBar *b in [gBars allObjects]) [b refresh];
}
+ (void)refresh:(UIRefreshControl *)rc {
    [[NSSyncEngine shared] syncInteractive:YES completion:^{ [NSRefreshTarget updateTitles]; }];
    [rc endRefreshing];
    [self updateTitles];
}
@end

static UITableView *findTable(UIViewController *vc) {
    if ([vc isKindOfClass:[UITableViewController class]]) return ((UITableViewController *)vc).tableView;
    UIView *v = vc.isViewLoaded ? vc.view : nil;
    if ([v isKindOfClass:[UITableView class]]) return (UITableView *)v;
    for (UIView *s in v.subviews) {
        if ([s isKindOfClass:[UITableView class]] && s.bounds.size.height > v.bounds.size.height / 2) return (UITableView *)s;
        for (UIView *s2 in s.subviews)
            if ([s2 isKindOfClass:[UITableView class]] && s2.bounds.size.height > v.bounds.size.height / 2) return (UITableView *)s2;
    }
    return nil;
}

static void installBar(UIViewController *vc) {
    UINavigationController *nav = vc.navigationController;
    UIView *host = nav ? nav.view : vc.view;
    if (!host || objc_getAssociatedObject(host, kBarKey)) return;
    NSSyncBar *bar = [[NSSyncBar alloc] initWithFrame:CGRectMake(0, 0, host.bounds.size.width, kBarH)];
    if (nav) { bar.navBar = nav.navigationBar; [host insertSubview:bar belowSubview:nav.navigationBar]; }
    else [host addSubview:bar];
    objc_setAssociatedObject(host, kBarKey, bar, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (!gBars) gBars = [NSHashTable weakObjectsHashTable];
    [gBars addObject:bar];
    [bar refresh];
}

static void installRefresh(UIViewController *vc) {
    NSString *cls = NSStringFromClass([vc class]);
    if ([cls rangeOfString:@"Search"].location != NSNotFound || [cls rangeOfString:@"Display"].location != NSNotFound) return;
    UITableView *t = findTable(vc);
    if (!t || objc_getAssociatedObject(t, kRefreshKey)) return;
    if (vc.searchDisplayController && t == vc.searchDisplayController.searchResultsTableView) return;
    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    rc.tintColor = rgb(122, 82, 46);
    rc.attributedTitle = [[NSAttributedString alloc] initWithString:TR(@"Tirer pour synchroniser avec iCloud", @"Pull to sync with iCloud")
        attributes:@{NSFontAttributeName: [UIFont fontWithName:@"MarkerFelt-Thin" size:13] ?: [UIFont systemFontOfSize:12],
                     NSForegroundColorAttributeName: rgb(122, 82, 46)}];
    [rc addTarget:[NSRefreshTarget class] action:@selector(refresh:) forControlEvents:UIControlEventValueChanged];
    if ([vc isKindOfClass:[UITableViewController class]]) ((UITableViewController *)vc).refreshControl = rc;
    else [t addSubview:rc];
    objc_setAssociatedObject(t, kRefreshKey, rc, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (!gControls) gControls = [NSHashTable weakObjectsHashTable];
    [gControls addObject:rc];
    installBar(vc);
    LOG(@"pull-to-refresh added to %@", cls);
}

static IMP origViewDidAppear;
static void hookedViewDidAppear(UIViewController *self, SEL _cmd, BOOL animated) {
    ((void (*)(id, SEL, BOOL))origViewDidAppear)(self, _cmd, animated);
    @try { installRefresh(self); } @catch (NSException *e) { LOG(@"refresh control: %@", e); }
}

#pragma mark - entry point

static void autoSync(void) {
    NSDictionary *p = prefs();
    if ([p[@"signOut"] boolValue]) {
        LOG(@"sign-out requested in Settings");
        [[ICloud shared] signOut];
        NSMutableDictionary *m = [p mutableCopy];
        m[@"signOut"] = @NO;
        [m writeToFile:kPrefsPath atomically:YES];
        [NSSyncEngine shared].status = TR(@"Déconnecté d'iCloud", @"Signed out of iCloud");
        [NSRefreshTarget updateTitles];
        return;
    }
    NSSyncEngine *e = [NSSyncEngine shared];
    if (!prefBool(@"enabled", YES) || !prefBool(@"autoSync", YES) || ![ICloud shared].appleId.length) return;
    if (e.lastSync && [[NSDate date] timeIntervalSinceDate:e.lastSync] < 60) return;
    [e syncInteractive:NO completion:^{ [NSRefreshTarget updateTitles]; }];
}

__attribute__((constructor)) static void init(void) {
    @autoreleasepool {
        if (![[NSBundle mainBundle].bundleIdentifier isEqualToString:@"com.apple.mobilenotes"]) return;
        Class ctx = NSClassFromString(@"NoteContext");
        Method m;
        if (ctx && (m = class_getInstanceMethod(ctx, @selector(init)))) origCtxInit = method_setImplementation(m, (IMP)ctxInit);
        if (ctx && (m = class_getInstanceMethod(ctx, NSSelectorFromString(@"initWithTestingFilePrefix:atPath:inMigrator:"))))
            origCtxInitFull = method_setImplementation(m, (IMP)ctxInitFull);
        m = class_getInstanceMethod([UIViewController class], @selector(viewDidAppear:));
        origViewDidAppear = method_setImplementation(m, (IMP)hookedViewDidAppear);
        [[NSNotificationCenter defaultCenter] addObserverForName:@"UIApplicationDidBecomeActiveNotification" object:nil queue:nil
                                                      usingBlock:^(NSNotification *n) { autoSync(); }];
        [[NSNotificationCenter defaultCenter] addObserverForName:@"NotesSyncStatusChanged" object:nil queue:nil
                                                      usingBlock:^(NSNotification *n) { [NSRefreshTarget updateTitles]; }];
        LOG(@"loaded");
    }
}
