#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreText/CoreText.h>
#import <ImageIO/ImageIO.h>
static void bar(CGContextRef c, CGFloat oy, CGFloat W, float progress, int outcome, NSString *text) {
  CGFloat H = 36; CGContextSaveGState(c); CGContextTranslateCTM(c, 0, oy);
  CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
  CGFloat leather[] = {0.52,0.34,0.19,1, 0.33,0.20,0.10,1};
  CGGradientRef g = CGGradientCreateWithColorComponents(cs, leather, NULL, 2);
  CGContextDrawLinearGradient(c, g, CGPointZero, CGPointMake(0,H), 0); CGGradientRelease(g);
  srandom(7); for (int i=0;i<(int)(W*H/18);i++){CGContextSetRGBFillColor(c,0,0,0,(random()%100)/1400.0);CGContextFillRect(c,CGRectMake(random()%(int)W,random()%(int)H,1,1));}
  CGFloat dash[]={4,3}; CGContextSetLineDash(c,0,dash,2); CGContextSetLineWidth(c,1); CGContextSetRGBStrokeColor(c,0.93,0.85,0.66,0.75);
  CGContextMoveToPoint(c,4,H-3.5); CGContextAddLineToPoint(c,W-4,H-3.5); CGContextStrokePath(c); CGContextSetLineDash(c,0,NULL,0);
  CGRect track=CGRectMake(14,23,W-28,7);
  CGPathRef tp=CGPathCreateWithRoundedRect(track,3.5,3.5,NULL); CGContextSetRGBFillColor(c,0.17,0.10,0.04,0.85); CGContextAddPath(c,tp); CGContextFillPath(c);
  CGRect fill=track; fill.size.width=MAX(7,track.size.width*progress);
  CGContextSaveGState(c); CGPathRef fp=CGPathCreateWithRoundedRect(fill,3.5,3.5,NULL); CGContextAddPath(c,fp); CGContextClip(c);
  CGFloat paper[]={1.0,0.94,0.58,1, 0.96,0.78,0.25,1}, red[]={0.95,0.55,0.45,1, 0.78,0.25,0.18,1};
  g=CGGradientCreateWithColorComponents(cs,outcome==2?red:paper,NULL,2); CGContextDrawLinearGradient(c,g,CGPointMake(0,fill.origin.y),CGPointMake(0,CGRectGetMaxY(fill)),0); CGGradientRelease(g);
  CGContextSetRGBStrokeColor(c,0.80,0.62,0.30,0.6); CGContextMoveToPoint(c,fill.origin.x,fill.origin.y+4.5); CGContextAddLineToPoint(c,CGRectGetMaxX(fill),fill.origin.y+4.5); CGContextStrokePath(c);
  CGContextRestoreGState(c);
  // text (flip for CoreText)
  CTFontRef f=CTFontCreateWithName(CFSTR("MarkerFelt-Thin"),14,NULL);
  CGFloat cream[]={1,0.953,0.839,1}; CGColorRef col=CGColorCreate(cs,cream);
  NSAttributedString *as=[[NSAttributedString alloc] initWithString:text attributes:@{(id)kCTFontAttributeName:(__bridge id)f,(id)kCTForegroundColorAttributeName:(__bridge id)col}];
  CTLineRef line=CTLineCreateWithAttributedString((__bridge CFAttributedStringRef)as);
  double w=CTLineGetTypographicBounds(line,NULL,NULL,NULL);
  CGContextSaveGState(c); CGContextTranslateCTM(c,0,18); CGContextScaleCTM(c,1,-1);
  CGContextSetShadowWithColor(c,CGSizeMake(0,1),0,CGColorCreateGenericGray(0,0.55));
  CGContextSetTextPosition(c,(W-w)/2,4); CTLineDraw(line,c); CGContextRestoreGState(c);
  CGContextRestoreGState(c);
}
int main(void){@autoreleasepool{
  CGFloat W=320, S=2, H=44+3*(36+14)+10;
  CGColorSpaceRef cs=CGColorSpaceCreateDeviceRGB();
  CGContextRef c=CGBitmapContextCreate(NULL,W*S,H*S,8,0,cs,kCGImageAlphaPremultipliedLast);
  CGContextScaleCTM(c,S,S); CGContextTranslateCTM(c,0,H); CGContextScaleCTM(c,1,-1);
  CGContextSetRGBFillColor(c,0.99,0.93,0.62,1); CGContextFillRect(c,CGRectMake(0,0,W,H)); // note paper
  CGContextSetRGBStrokeColor(c,0.80,0.68,0.45,0.6); for(int y=60;y<H;y+=22){CGContextMoveToPoint(c,0,y);CGContextAddLineToPoint(c,W,y);} CGContextStrokePath(c);
  CGContextSetRGBFillColor(c,0.45,0.29,0.15,1); CGContextFillRect(c,CGRectMake(0,0,W,44)); // nav bar stand-in
  bar(c,48,W,0.42,0,@"Downloading iCloud notes… (37)");
  bar(c,48+50,W,1,1,@"Synced with iCloud at 23:22");
  bar(c,48+100,W,1,2,@"Error: network unavailable");
  CGImageRef img=CGBitmapContextCreateImage(c);
  CGImageDestinationRef d=CGImageDestinationCreateWithURL((__bridge CFURLRef)[NSURL fileURLWithPath:@"bar.png"],CFSTR("public.png"),1,NULL);
  CGImageDestinationAddImage(d,img,NULL); CGImageDestinationFinalize(d);
}return 0;}
