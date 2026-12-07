#import "NoteDoc.h"
// usage: doctest new TEXTFILE OUT | doctest edit INFILE TEXTFILE OUT | doctest read INFILE
int main(int c, char **v) { @autoreleasepool {
  NSString *mode = @(v[1]);
  if ([mode isEqual:@"new"]) {
    NSString *t = [NSString stringWithContentsOfFile:@(v[2]) encoding:NSUTF8StringEncoding error:nil];
    [[NoteDoc compressedNewDocumentWithText:t] writeToFile:@(v[3]) atomically:YES];
  } else if ([mode isEqual:@"edit"]) {
    NoteDoc *d = [NoteDoc docWithCompressedData:[NSData dataWithContentsOfFile:@(v[2])]];
    if (!d) { puts("PARSEFAIL"); return 1; }
    NSString *t = [NSString stringWithContentsOfFile:@(v[3]) encoding:NSUTF8StringEncoding error:nil];
    NSData *o = [d compressedEditWithText:t];
    if (!o) { printf("EDITFAIL editable=%d\n", d.editable); return 1; }
    [o writeToFile:@(v[4]) atomically:YES];
  } else {
    NoteDoc *d = [NoteDoc docWithCompressedData:[NSData dataWithContentsOfFile:@(v[2])]];
    if (!d) { puts("PARSEFAIL"); return 1; }
    printf("editable=%d rich=%d\n---\n%s\n---\n", d.editable, d.hasRichContent, d.plainText.UTF8String);
  }
  return 0; } }
