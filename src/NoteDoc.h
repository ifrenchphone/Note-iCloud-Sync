// Apple Notes (CloudKit) document codec — leo vza
// TextDataEncrypted = zlib/gzip of NoteStoreProto { document { note { note_text, substrings (CRDT),
// vector timestamp, attribute runs } } }. Field numbers from pyicloud's notes.proto.
#import <Foundation/Foundation.h>

@interface NoteDoc : NSObject
// nil if the data is not a readable note document
+ (instancetype)docWithCompressedData:(NSData *)data;
@property (nonatomic, readonly) NSString *text;        // raw note_text (U+FFFC for attachments)
@property (nonatomic, readonly) NSString *plainText;   // lines with list/checklist prefixes, attachments as labels
@property (nonatomic, readonly) BOOL hasRichContent;   // attachments, checklists or lists: not sent back as plain text
@property (nonatomic, readonly) BOOL editable;         // CRDT history in the shape we know how to extend

// New document for plain text (first line = title). Returns zlib-compressed bytes.
+ (NSData *)compressedNewDocumentWithText:(NSString *)plain;
// Replace all visible text, keeping the history (tombstones), like pyicloud's encode_note_edit.
- (NSData *)compressedEditWithText:(NSString *)plain;
@end

// helpers shared with the sync code
NSString *NSNormalizedNoteText(NSString *s);   // \r\n -> \n, strip control chars, trim trailing blank lines
NSString *NSNoteTitle(NSString *plain);        // first non-empty line
NSString *NSNoteSnippet(NSString *plain);      // body after the title, collapsed, <= 200 chars
