// A tiny Objective-C library with regular methods and a category.
// Its imported Objective-C runtime is intentionally left unresolved.
@protocol ZWRotating
- (unsigned)turn:(unsigned)heading;
@end

__attribute__((objc_root_class))
@interface ZWCompass <ZWRotating> {
    unsigned _offset;
}
+ (unsigned)quarter;
- (unsigned)turn:(unsigned)heading;
@end

@implementation ZWCompass
+ (unsigned)quarter { return 90; }
- (unsigned)turn:(unsigned)heading { return heading + _offset; }
@end

@interface ZWCompass (Reverse)
- (unsigned)reverse:(unsigned)heading;
@end

@implementation ZWCompass (Reverse)
- (unsigned)reverse:(unsigned)heading { return [self turn:heading + 180]; }
@end

extern unsigned gauge(unsigned);

unsigned rotated(ZWCompass *compass, unsigned heading) {
    return [compass turn:gauge(heading)];
}
