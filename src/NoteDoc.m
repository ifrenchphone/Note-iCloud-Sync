// Apple Notes (CloudKit) document codec — leo vza (see NoteDoc.h)
#import "NoteDoc.h"
#import "Loc.h"
#include <zlib.h>
#include <stdlib.h>
#include <string.h>

#pragma mark - generic protobuf (keeps unknown fields and order)

@interface PBF : NSObject { @public int num, wt; uint64_t v; NSData *d; }
@end
@implementation PBF
@end

static PBF *pbV(int num, uint64_t v) { PBF *f = [PBF new]; f->num = num; f->wt = 0; f->v = v; return f; }
static PBF *pbD(int num, NSData *d) { PBF *f = [PBF new]; f->num = num; f->wt = 2; f->d = d; return f; }

static BOOL rdVarint(const uint8_t *p, size_t n, size_t *i, uint64_t *out) {
    uint64_t r = 0; int sh = 0;
    while (*i < n && sh < 70) {
        uint8_t b = p[(*i)++];
        r |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) { *out = r; return YES; }
        sh += 7;
    }
    return NO;
}

static NSMutableArray *pbParse(NSData *data) {
    if (!data) return nil;
    const uint8_t *p = data.bytes; size_t n = data.length, i = 0;
    NSMutableArray *a = [NSMutableArray array];
    while (i < n) {
        uint64_t key;
        if (!rdVarint(p, n, &i, &key)) return nil;
        PBF *f = [PBF new]; f->num = (int)(key >> 3); f->wt = (int)(key & 7);
        if (f->num <= 0) return nil;
        switch (f->wt) {
            case 0: if (!rdVarint(p, n, &i, &f->v)) return nil; break;
            case 1: if (i + 8 > n) return nil; memcpy(&f->v, p + i, 8); i += 8; break;
            case 5: { if (i + 4 > n) return nil; uint32_t x; memcpy(&x, p + i, 4); f->v = x; i += 4; break; }
            case 2: {
                uint64_t len;
                if (!rdVarint(p, n, &i, &len) || len > n - i) return nil;
                f->d = [data subdataWithRange:NSMakeRange(i, (NSUInteger)len)]; i += (size_t)len; break;
            }
            default: return nil;
        }
        [a addObject:f];
    }
    return a;
}

static void wrVarint(NSMutableData *o, uint64_t v) {
    uint8_t b[10]; int k = 0;
    do { uint8_t c = v & 0x7f; v >>= 7; if (v) c |= 0x80; b[k++] = c; } while (v);
    [o appendBytes:b length:k];
}

static NSData *pbSer(NSArray *msg) {
    NSMutableData *o = [NSMutableData data];
    for (PBF *f in msg) {
        wrVarint(o, ((uint64_t)f->num << 3) | (uint64_t)f->wt);
        switch (f->wt) {
            case 0: wrVarint(o, f->v); break;
            case 1: [o appendBytes:&f->v length:8]; break;
            case 5: { uint32_t x = (uint32_t)f->v; [o appendBytes:&x length:4]; break; }
            case 2: wrVarint(o, f->d.length); [o appendData:f->d]; break;
        }
    }
    return o;
}

static PBF *pbGet(NSArray *m, int num) { for (PBF *f in m) if (f->num == num) return f; return nil; }
static NSMutableArray *pbAll(NSArray *m, int num) {
    NSMutableArray *a = [NSMutableArray array];
    for (PBF *f in m) if (f->num == num) [a addObject:f];
    return a;
}
static NSMutableArray *pbSub(NSArray *m, int num) { PBF *f = pbGet(m, num); return f && f->wt == 2 ? pbParse(f->d) : nil; }
static uint64_t pbU(NSArray *m, int num, uint64_t def) { PBF *f = pbGet(m, num); return f && f->wt == 0 ? f->v : def; }
static void pbSetU(NSMutableArray *m, int num, uint64_t v) {
    PBF *f = pbGet(m, num);
    if (f) { f->wt = 0; f->v = v; f->d = nil; } else [m addObject:pbV(num, v)];
}
static void pbSetD(NSMutableArray *m, int num, NSData *d) {
    PBF *f = pbGet(m, num);
    if (f) { f->wt = 2; f->d = d; } else [m addObject:pbD(num, d)];
}

static NSData *textId(uint32_t replica, uint32_t clock) { return pbSer(@[pbV(1, replica), pbV(2, clock)]); }

#pragma mark - compression

static NSData *inflateAny(NSData *in) {
    if (!in.length) return nil;
    for (int pass = 0; pass < 2; pass++) {
        z_stream z; memset(&z, 0, sizeof z);
        // 15+32: zlib or gzip header (auto); second pass: raw deflate
        if (inflateInit2(&z, pass == 0 ? 15 + 32 : -15) != Z_OK) return nil;
        z.next_in = (Bytef *)in.bytes; z.avail_in = (uInt)in.length;
        NSMutableData *out = [NSMutableData dataWithLength:in.length * 4 + 1024];
        int r;
        do {
            if (z.total_out >= out.length) {
                if (out.length > 32u * 1024 * 1024) { r = Z_MEM_ERROR; break; }
                out.length *= 2;
            }
            z.next_out = (Bytef *)out.mutableBytes + z.total_out;
            z.avail_out = (uInt)(out.length - z.total_out);
            r = inflate(&z, Z_NO_FLUSH);
        } while (r == Z_OK);
        uLong total = z.total_out;
        inflateEnd(&z);
        if (r == Z_STREAM_END) { out.length = total; return out; }
    }
    return nil;
}

static NSData *deflateZlib(NSData *in) {
    uLongf len = compressBound((uLong)in.length);
    NSMutableData *out = [NSMutableData dataWithLength:len];
    if (compress2(out.mutableBytes, &len, in.bytes, (uLong)in.length, 6) != Z_OK) return nil;
    out.length = len;
    return out;
}

#pragma mark - text helpers

NSString *NSNormalizedNoteText(NSString *s) {
    if (!s) return @"";
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"\r\n" withString:@"\n" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\r" withString:@"\n" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@" " withString:@" " options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@" " withString:@"\n" options:0 range:NSMakeRange(0, m.length)];
    // drop control characters (except tab / newline) and object replacement characters
    for (NSInteger i = (NSInteger)m.length - 1; i >= 0; i--) {
        unichar c = [m characterAtIndex:(NSUInteger)i];
        if ((c < 32 && c != '\t' && c != '\n') || c == 0x7f || c == 0xfffc)
            [m deleteCharactersInRange:NSMakeRange((NSUInteger)i, 1)];
    }
    // trailing spaces of each line, then trailing blank lines
    NSMutableArray *lines = [[m componentsSeparatedByString:@"\n"] mutableCopy];
    for (NSUInteger i = 0; i < lines.count; i++) {
        NSString *l = lines[i];
        NSUInteger e = l.length;
        while (e > 0 && ([l characterAtIndex:e - 1] == ' ' || [l characterAtIndex:e - 1] == '\t')) e--;
        lines[i] = [l substringToIndex:e];
    }
    while (lines.count && [lines.lastObject length] == 0) [lines removeLastObject];
    while (lines.count && [lines[0] length] == 0) [lines removeObjectAtIndex:0];
    return [lines componentsJoinedByString:@"\n"];
}

NSString *NSNoteTitle(NSString *plain) {
    for (NSString *l in [plain componentsSeparatedByString:@"\n"]) {
        NSString *t = [l stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (t.length) return t.length > 200 ? [t substringToIndex:200] : t;
    }
    return @"Note";
}

NSString *NSNoteSnippet(NSString *plain) {
    NSRange r = [plain rangeOfString:@"\n"];
    NSString *body = r.location == NSNotFound ? @"" : [plain substringFromIndex:r.location + 1];
    NSArray *words = [body componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSMutableArray *w = [NSMutableArray array];
    for (NSString *x in words) if (x.length) [w addObject:x];
    NSString *s = [w componentsJoinedByString:@" "];
    if (s.length > 200) s = [s substringToIndex:200];
    return s.length ? s : @"No additional text";
}

// Visible document and its runs: first line TITLE, the others BODY (pyicloud's _plain_text)
static NSString *documentText(NSString *plain, NSMutableArray *runsOut) {
    NSString *norm = NSNormalizedNoteText(plain);
    if (!norm.length) norm = @"Note";
    NSArray *lines = [norm componentsSeparatedByString:@"\n"];
    NSMutableString *content = [NSMutableString string];
    for (NSUInteger i = 0; i < lines.count; i++) {
        NSString *line = [lines[i] stringByAppendingString:@"\n"];
        [content appendString:line];
        NSData *style = pbSer(@[pbV(1, i == 0 ? 0 : 3), pbV(2, 4)]);  // style_type, alignment NATURAL
        [runsOut addObject:pbD(5, pbSer(@[pbV(1, line.length), pbD(2, style)]))];
    }
    return content;
}

static NSData *utf8(NSString *s) { return [s dataUsingEncoding:NSUTF8StringEncoding]; }

#pragma mark - NoteDoc

@implementation NoteDoc {
    NSMutableArray *_top, *_doc, *_note;
    NSString *_text, *_plain;
    BOOL _rich, _editable;
}

+ (instancetype)docWithCompressedData:(NSData *)data {
    NoteDoc *d = [NoteDoc new];
    return [d load:inflateAny(data)] ? d : nil;
}

- (NSString *)text { return _text; }
- (NSString *)plainText { return _plain; }
- (BOOL)hasRichContent { return _rich; }
- (BOOL)editable { return _editable; }

- (BOOL)load:(NSData *)raw {
    _top = pbParse(raw); if (!_top) return NO;
    _doc = pbSub(_top, 2); if (!_doc) return NO;
    _note = pbSub(_doc, 3); if (!_note) return NO;
    PBF *t = pbGet(_note, 2);
    _text = t ? [[NSString alloc] initWithData:t->d encoding:NSUTF8StringEncoding] : @"";
    if (!_text) return NO;
    [self render];
    _editable = [self historyLooksLinear];
    return YES;
}

// note_text -> lines with simple prefixes for lists / checklists, labels for attachments
- (void)render {
    NSUInteger pos = 0, len = _text.length;
    NSMutableArray *lines = [NSMutableArray array];      // @[text, style, done, indent]
    NSMutableString *cur = [NSMutableString string];
    long curStyle = -1, curDone = 0, curIndent = 0; BOOL lineStarted = NO;
    for (PBF *rf in pbAll(_note, 5)) {
        NSArray *run = pbParse(rf->d);
        NSUInteger rl = (NSUInteger)pbU(run, 1, 0);
        if (pos + rl > len) rl = len - pos;
        NSArray *ps = pbSub(run, 2);
        long style = ps && pbGet(ps, 1) ? (long)pbU(ps, 1, 3) : 3;
        NSArray *cl = ps ? pbSub(ps, 5) : nil;
        long done = cl ? (long)pbU(cl, 2, 0) : 0;
        long indent = ps ? (long)pbU(ps, 4, 0) : 0;
        NSArray *att = pbSub(run, 12);
        if (att || cl || style >= 100) _rich = YES;
        NSString *label = nil;
        if (att) {
            PBF *uti = pbGet(att, 2);
            NSString *u = uti ? [[NSString alloc] initWithData:uti->d encoding:NSUTF8StringEncoding] : @"";
            if ([u hasPrefix:@"com.apple.notes.inlinetextattachment.hashtag"]) label = @"#";
            else if ([u isEqualToString:@"com.apple.notes.table"]) label = TR(@"[tableau]", @"[table]");
            else if ([u hasPrefix:@"public.url"]) label = TR(@"[lien]", @"[link]");
            else if ([u hasPrefix:@"com.apple.drawing"] || [u hasPrefix:@"com.apple.paper"]) label = TR(@"[dessin]", @"[drawing]");
            else if ([u hasPrefix:@"public.jpeg"] || [u hasPrefix:@"public.png"] || [u hasPrefix:@"public.heic"]
                     || [u hasPrefix:@"public.image"]) label = @"[image]";
            else if ([u hasPrefix:@"com.apple.notes.inlinetextattachment"]) label = @"";
            else label = TR(@"[pièce jointe]", @"[attachment]");
        }
        for (NSUInteger i = 0; i < rl; i++) {
            unichar c = [_text characterAtIndex:pos + i];
            if (!lineStarted) { curStyle = style; curDone = done; curIndent = indent; lineStarted = YES; }
            if (c == '\n') {
                [lines addObject:@[[cur copy], @(curStyle), @(curDone), @(curIndent)]];
                [cur setString:@""]; lineStarted = NO;
            } else if (c == 0xfffc) {
                [cur appendString:label ?: TR(@"[pièce jointe]", @"[attachment]")];
            } else {
                [cur appendFormat:@"%C", c];
            }
        }
        pos += rl;
    }
    // text not covered by runs
    for (NSUInteger i = pos; i < len; i++) {
        unichar c = [_text characterAtIndex:i];
        if (!lineStarted) { curStyle = 3; curDone = 0; curIndent = 0; lineStarted = YES; }
        if (c == '\n') { [lines addObject:@[[cur copy], @(curStyle), @0, @0]]; [cur setString:@""]; lineStarted = NO; }
        else if (c != 0xfffc) [cur appendFormat:@"%C", c];
    }
    if (lineStarted || cur.length) [lines addObject:@[[cur copy], @(curStyle), @(curDone), @(curIndent)]];
    NSMutableArray *outLines = [NSMutableArray array];
    long number = 0;
    for (NSArray *l in lines) {
        long st = [l[1] longValue];
        NSMutableString *s = [NSMutableString string];
        for (long k = 0; k < [l[3] longValue] && k < 8; k++) [s appendString:@"    "];
        if (st == 102) number++; else number = 0;
        if (st == 100) [s appendString:@"• "];
        else if (st == 101) [s appendString:@"– "];
        else if (st == 102) [s appendFormat:@"%ld. ", number];
        else if (st == 103) [s appendString:[l[2] longValue] ? @"☑ " : @"☐ "];
        [s appendString:l[0]];
        [outLines addObject:s];
    }
    _plain = NSNormalizedNoteText([outLines componentsJoinedByString:@"\n"]);
}

// Same checks as pyicloud's _validate_history, so edits only touch documents of the observed shape.
- (BOOL)historyLooksLinear {
    NSArray *ts = pbSub(_note, 4); if (!ts) return NO;
    NSArray *replicas = pbAll(ts, 1);
    if (replicas.count == 0 || replicas.count >= 256) return NO;
    NSData *prev = nil;
    NSMutableArray *clocks = [NSMutableArray array];
    for (PBF *rf in replicas) {
        NSArray *r = pbParse(rf->d);
        PBF *u = pbGet(r, 1);
        if (!u || u->d.length != 16) return NO;
        if (prev) {
            int c = memcmp(prev.bytes, u->d.bytes, 16);
            if (c >= 0) return NO;  // sorted, unique
        }
        prev = u->d;
        NSArray *cl = pbAll(r, 2);
        if (cl.count != 2) return NO;
        NSArray *c0 = pbParse(((PBF *)cl[0])->d), *c1 = pbParse(((PBF *)cl[1])->d);
        if (pbU(c0, 2, 0) || pbU(c1, 2, 0)) return NO;
        [clocks addObject:@[@(pbU(c0, 1, 0)), @(pbU(c1, 1, 0))]];
    }
    NSArray *spans = pbAll(_note, 3);
    if (spans.count < 3) return NO;
    uint64_t visible = 0;
    for (NSUInteger i = 0; i < spans.count; i++) {
        NSArray *sp = pbParse(((PBF *)spans[i])->d);
        NSArray *cid = pbSub(sp, 1), *tsid = pbSub(sp, 3);
        uint64_t rep = pbU(cid, 1, 0), clk = pbU(cid, 2, 0), trep = pbU(tsid, 1, 0), tclk = pbU(tsid, 2, 0);
        uint64_t length = pbU(sp, 2, 0);
        NSArray *children = pbAll(sp, 5);
        if (i == 0) {
            if (rep || clk || length || children.count != 1 || ((PBF *)children[0])->v != 1) return NO;
        } else if (i == spans.count - 1) {
            if (rep || clk != 0xFFFFFFFFull || length || children.count) return NO;
        } else {
            if (children.count != 1 || ((PBF *)children[0])->v != i + 1) return NO;
            if (rep < 1 || rep > clocks.count || trep < 1 || trep > clocks.count || length == 0) return NO;
            if (clk + length > [clocks[rep - 1][0] unsignedLongLongValue]) return NO;
            if (tclk >= [clocks[trep - 1][1] unsignedLongLongValue]) return NO;
            if (!pbU(sp, 4, 0)) visible += length;
        }
    }
    return visible == _text.length;
}

+ (NSData *)compressedNewDocumentWithText:(NSString *)plain {
    NSMutableArray *runs = [NSMutableArray array];
    NSString *content = documentText(plain, runs);
    uint32_t length = (uint32_t)content.length;
    NSMutableArray *note = [NSMutableArray arrayWithObject:pbD(2, utf8(content))];
    [note addObject:pbD(3, pbSer(@[pbD(1, textId(0, 0)), pbV(2, 0), pbD(3, textId(0, 0)), pbV(5, 1)]))];
    [note addObject:pbD(3, pbSer(@[pbD(1, textId(1, 0)), pbV(2, length), pbD(3, textId(1, 0)), pbV(5, 2)]))];
    [note addObject:pbD(3, pbSer(@[pbD(1, textId(0, 0xFFFFFFFFu)), pbV(2, 0), pbD(3, textId(0, 0xFFFFFFFFu))]))];
    uint8_t uuid[16]; arc4random_buf(uuid, 16);
    NSData *replica = pbSer(@[pbD(1, [NSData dataWithBytes:uuid length:16]),
                              pbD(2, pbSer(@[pbV(1, length)])), pbD(2, pbSer(@[pbV(1, 1)]))]);
    [note addObject:pbD(4, pbSer(@[pbD(1, replica)]))];
    [note addObjectsFromArray:runs];
    NSData *doc = pbSer(@[pbV(1, 0), pbV(2, 0), pbD(3, pbSer(note))]);
    return deflateZlib(pbSer(@[pbV(1, 0), pbD(2, doc)]));
}

- (NSData *)compressedEditWithText:(NSString *)plain {
    if (!_editable) return nil;
    NSMutableArray *runs = [NSMutableArray array];
    NSString *content = documentText(plain, runs);
    uint32_t length = (uint32_t)content.length;

    NSMutableArray *ts = pbSub(_note, 4);
    NSMutableArray *replicaFields = pbAll(ts, 1);
    uint8_t nu[16];
    NSUInteger insertAt = 0;
    uint64_t nextClock = 0;
    for (int attempt = 0; ; attempt++) {
        arc4random_buf(nu, 16);
        BOOL clash = NO; insertAt = 0; nextClock = 0;
        for (PBF *rf in replicaFields) {
            NSArray *r = pbParse(rf->d);
            NSData *u = pbGet(r, 1)->d;
            int c = memcmp(u.bytes, nu, 16);
            if (c == 0) clash = YES;
            if (c < 0) insertAt++;
            NSArray *c0 = pbParse(((PBF *)pbAll(r, 2)[0])->d);
            uint64_t k = pbU(c0, 1, 0);
            if (k > nextClock) nextClock = k;
        }
        if (!clash) break;
        if (attempt > 4) return nil;
    }
    if (nextClock + length >= 0xFFFFFFFFull) return nil;
    uint32_t rid = (uint32_t)insertAt + 1;

    // shift replica ids >= rid, tombstone the visible spans, move children by one
    NSMutableArray *spanFields = pbAll(_note, 3);
    NSUInteger nspans = spanFields.count;
    for (NSUInteger i = 1; i + 1 < nspans; i++) {
        PBF *sf = spanFields[i];
        NSMutableArray *sp = pbParse(sf->d);
        for (int idf = 1; idf <= 3; idf += 2) {
            NSMutableArray *ident = pbSub(sp, idf);
            uint64_t r = pbU(ident, 1, 0);
            if (r >= rid) { pbSetU(ident, 1, r + 1); pbSetD(sp, idf, pbSer(ident)); }
        }
        if (!pbU(sp, 4, 0)) {
            pbSetU(sp, 4, 1);
            pbSetD(sp, 3, textId(rid, 1));
        }
        PBF *child = pbGet(sp, 5);
        child->v += 1;
        sf->d = pbSer(sp);
    }
    // new replica in the vector timestamp, sorted by uuid
    NSData *replica = pbSer(@[pbD(1, [NSData dataWithBytes:nu length:16]),
                              pbD(2, pbSer(@[pbV(1, nextClock + length)])), pbD(2, pbSer(@[pbV(1, 2)]))]);
    PBF *newRep = pbD(1, replica);
    if (insertAt < replicaFields.count) [ts insertObject:newRep atIndex:[ts indexOfObjectIdenticalTo:replicaFields[insertAt]]];
    else {
        NSUInteger last = [ts indexOfObjectIdenticalTo:replicaFields.lastObject];
        [ts insertObject:newRep atIndex:last + 1];
    }
    // rebuild the note: text, spans (new one right after the start span), timestamp, runs, unknown fields
    PBF *newSpan = pbD(3, pbSer(@[pbD(1, textId(rid, (uint32_t)nextClock)), pbV(2, length), pbD(3, textId(rid, 0)), pbV(5, 2)]));
    NSMutableArray *note = [NSMutableArray arrayWithObject:pbD(2, utf8(content))];
    [note addObject:spanFields[0]];
    [note addObject:newSpan];
    for (NSUInteger i = 1; i < nspans; i++) [note addObject:spanFields[i]];
    [note addObject:pbD(4, pbSer(ts))];
    [note addObjectsFromArray:runs];
    for (PBF *f in _note) if (f->num != 2 && f->num != 3 && f->num != 4 && f->num != 5) [note addObject:f];

    NSMutableArray *doc = [NSMutableArray array];
    for (PBF *f in _doc) [doc addObject:f->num == 3 ? pbD(3, pbSer(note)) : f];
    NSMutableArray *top = [NSMutableArray array];
    for (PBF *f in _top) [top addObject:f->num == 2 ? pbD(2, pbSer(doc)) : f];
    NSData *out = pbSer(top);
    if (out.length > 2 * 1024 * 1024) return nil;
    return deflateZlib(out);
}
@end
