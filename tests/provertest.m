#import "Bridge.h"
#import "Http.h"
static NSData *unhex(NSString *h){NSMutableData*d=[NSMutableData data];for(NSUInteger i=0;i+1<h.length;i+=2){unsigned v;sscanf([[h substringWithRange:NSMakeRange(i,2)] UTF8String],"%2x",&v);uint8_t b=v;[d appendBytes:&b length:1];}return d;}
static NSString *hex(NSData*d){NSMutableString*s=[NSMutableString string];const uint8_t*p=d.bytes;for(NSUInteger i=0;i<d.length;i++)[s appendFormat:@"%02x",p[i]];return s;}
static NSString *line(void){char b[4096]; if(!fgets(b,sizeof b,stdin))return @""; return [[NSString stringWithUTF8String:b] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];}
int main(void){@autoreleasepool{
  NSString *salt=line(), *code=line();
  HSAProver *p=[[HSAProver alloc] initWithSalt:B64Dec(salt) code:code];
  printf("%s\n",hex(p.message1).UTF8String); fflush(stdout);
  NSData *conf=[p processMessage1:unhex(line())];
  printf("%s\n",conf?hex(conf).UTF8String:"NIL"); fflush(stdout);
  BOOL ok=[p processMessage2:unhex(line())];
  printf("%d\n",ok); fflush(stdout);
  NSString *c=[p decrypt:B64Dec(line())];
  printf("%s\n",c?c.UTF8String:"NIL"); fflush(stdout);
}return 0;}
