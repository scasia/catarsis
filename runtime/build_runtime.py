#!/usr/bin/env python3
"""
Build the Catarsis zero-patch runtime under runtime/:
  - missing_frameworks/<Name>.framework/Versions/A/<Name>
      Frameworks that do not exist on macOS 10.15 Catalina (loaded via
      DYLD_FALLBACK_FRAMEWORK_PATH — zero circular dependencies).
  - libcatarsis_symbols.dylib
      Single unified dylib exporting missing macOS 11-15 symbols from
      existing Catalina frameworks/libraries (no re-exports).
"""
import os
import subprocess

RUNTIME_DIR = os.path.dirname(os.path.realpath(__file__))
SRC_DIR = os.path.join(RUNTIME_DIR, "src")
MISSING_FW_DIR = os.path.join(RUNTIME_DIR, "missing_frameworks")

os.makedirs(SRC_DIR, exist_ok=True)
os.makedirs(MISSING_FW_DIR, exist_ok=True)

# ---------------------------------------------------------------------------
# 1. Frameworks absent on Catalina (loaded via DYLD_FALLBACK_FRAMEWORK_PATH)
# ---------------------------------------------------------------------------
MISSING_FRAMEWORKS = {
    "AVFAudio": {
        "reexport": "/System/Library/Frameworks/AVFoundation.framework/Versions/A/Frameworks/AVFAudio.framework/Versions/A/AVFAudio",
        "frameworks": ["Foundation"],
        "ext": "m",
        "code": r'''
#import <Foundation/Foundation.h>
const float AVSpeechUtteranceDefaultSpeechRate = 0.5f;
const float AVSpeechUtteranceMaximumSpeechRate = 1.0f;
'''
    },
    "Accessibility": {
        "reexport": None,
        "frameworks": ["Foundation"],
        "ext": "m",
        "code": r'''
#import <Foundation/Foundation.h>
NSString *const AXPrefersNonBlinkingTextInsertionIndicatorDidChangeNotification =
    @"AXPrefersNonBlinkingTextInsertionIndicatorDidChangeNotification";
BOOL AXPrefersNonBlinkingTextInsertionIndicator(void) { return NO; }
BOOL AXAnimatedImagesEnabled(void) { return YES; }
BOOL AXPrefersHorizontalTextLayout(void) { return NO; }

@interface AXCustomContent : NSObject <NSCopying>
@property (nonatomic, copy) NSString *label;
@property (nonatomic, copy) NSString *value;
@property (nonatomic) NSUInteger importance;
+ (instancetype)customContentWithLabel:(NSString *)label value:(NSString *)value;
@end
@implementation AXCustomContent
+ (instancetype)customContentWithLabel:(NSString *)label value:(NSString *)value {
    AXCustomContent *c = [[self alloc] init];
    c.label = label;
    c.value = value;
    return c;
}
- (id)copyWithZone:(NSZone *)zone {
    AXCustomContent *c = [[AXCustomContent allocWithZone:zone] init];
    c.label = self.label;
    c.value = self.value;
    c.importance = self.importance;
    return c;
}
@end
'''
    },
    "UniformTypeIdentifiers": {
        "reexport": None,
        "frameworks": ["Foundation", "CoreServices"],
        "ext": "m",
        "code": r'''
#import <Foundation/Foundation.h>
#import <CoreServices/CoreServices.h>

NSString *const UTTagClassFilenameExtension = @"public.filename-extension";
NSString *const UTTagClassMIMEType = @"public.mime-type";

@interface UTType : NSObject <NSCopying, NSSecureCoding>
@property (nonatomic, readonly, copy) NSString *identifier;
@property (nonatomic, readonly, copy) NSString *preferredFilenameExtension;
@property (nonatomic, readonly, copy) NSString *preferredMIMEType;
@property (nonatomic, readonly, copy) NSString *localizedDescription;
@property (nonatomic, readonly) BOOL isDeclared;
@property (nonatomic, readonly) BOOL isDynamic;
@property (nonatomic, readonly) BOOL isPublicType;
+ (instancetype)typeWithIdentifier:(NSString *)identifier;
+ (instancetype)typeWithFilenameExtension:(NSString *)ext;
+ (instancetype)typeWithFilenameExtension:(NSString *)ext conformingToType:(UTType *)supertype;
+ (instancetype)typeWithMIMEType:(NSString *)mimeType;
+ (instancetype)typeWithMIMEType:(NSString *)mimeType conformingToType:(UTType *)supertype;
+ (instancetype)typeWithTag:(NSString *)tag tagClass:(NSString *)tagClass conformingToType:(UTType *)supertype;
+ (NSArray<UTType *> *)typesWithTag:(NSString *)tag tagClass:(NSString *)tagClass conformingToType:(UTType *)supertype;
- (BOOL)conformsToType:(UTType *)type;
- (BOOL)isSubtypeOfType:(UTType *)type;
- (BOOL)isSupertypeOfType:(UTType *)type;
@end

@implementation UTType {
    NSString *_identifier;
}
+ (BOOL)supportsSecureCoding { return YES; }
- (instancetype)initWithIdentifier:(NSString *)ident {
    if ((self = [super init])) {
        _identifier = [ident copy];
    }
    return self;
}
- (instancetype)initWithCoder:(NSCoder *)coder {
    NSString *ident = [coder decodeObjectOfClass:[NSString class] forKey:@"identifier"];
    return [self initWithIdentifier:ident ?: @"public.data"];
}
- (void)encodeWithCoder:(NSCoder *)coder {
    [coder encodeObject:_identifier forKey:@"identifier"];
}
- (NSString *)identifier { return _identifier; }
- (NSString *)preferredFilenameExtension {
    CFStringRef ext = UTTypeCopyPreferredTagWithClass((__bridge CFStringRef)_identifier, kUTTagClassFilenameExtension);
    return ext ? (__bridge_transfer NSString *)ext : nil;
}
- (NSString *)preferredMIMEType {
    CFStringRef mime = UTTypeCopyPreferredTagWithClass((__bridge CFStringRef)_identifier, kUTTagClassMIMEType);
    return mime ? (__bridge_transfer NSString *)mime : nil;
}
- (NSString *)localizedDescription {
    CFStringRef desc = UTTypeCopyDescription((__bridge CFStringRef)_identifier);
    return desc ? (__bridge_transfer NSString *)desc : _identifier;
}
- (BOOL)isDeclared { return UTTypeIsDeclared((__bridge CFStringRef)_identifier); }
- (BOOL)isDynamic { return UTTypeIsDynamic((__bridge CFStringRef)_identifier); }
- (BOOL)isPublicType { return [_identifier hasPrefix:@"public."]; }
- (BOOL)conformsToType:(UTType *)type {
    if (!type || !type.identifier) return NO;
    return UTTypeConformsTo((__bridge CFStringRef)_identifier, (__bridge CFStringRef)type.identifier);
}
- (BOOL)isSubtypeOfType:(UTType *)type {
    return ![self isEqual:type] && [self conformsToType:type];
}
- (BOOL)isSupertypeOfType:(UTType *)type {
    return ![self isEqual:type] && [type conformsToType:self];
}
- (id)copyWithZone:(NSZone *)zone { return self; }
- (BOOL)isEqual:(id)other {
    if (other == self) return YES;
    if (![other isKindOfClass:[UTType class]]) return NO;
    return [_identifier isEqualToString:((UTType *)other).identifier];
}
- (NSUInteger)hash { return [_identifier hash]; }

+ (instancetype)typeWithIdentifier:(NSString *)identifier {
    if (!identifier) return nil;
    return [[self alloc] initWithIdentifier:identifier];
}
+ (instancetype)typeWithTag:(NSString *)tag tagClass:(NSString *)tagClass conformingToType:(UTType *)supertype {
    if (!tag || !tagClass) return nil;
    CFStringRef uti = UTTypeCreatePreferredIdentifierForTag(
        (__bridge CFStringRef)tagClass,
        (__bridge CFStringRef)tag,
        supertype ? (__bridge CFStringRef)supertype.identifier : NULL);
    if (!uti) return nil;
    NSString *s = (__bridge_transfer NSString *)uti;
    return [[self alloc] initWithIdentifier:s];
}
+ (NSArray<UTType *> *)typesWithTag:(NSString *)tag tagClass:(NSString *)tagClass conformingToType:(UTType *)supertype {
    UTType *t = [self typeWithTag:tag tagClass:tagClass conformingToType:supertype];
    return t ? @[t] : @[];
}
+ (instancetype)typeWithFilenameExtension:(NSString *)ext {
    return [self typeWithTag:ext tagClass:UTTagClassFilenameExtension conformingToType:nil];
}
+ (instancetype)typeWithFilenameExtension:(NSString *)ext conformingToType:(UTType *)supertype {
    return [self typeWithTag:ext tagClass:UTTagClassFilenameExtension conformingToType:supertype];
}
+ (instancetype)typeWithMIMEType:(NSString *)mimeType {
    return [self typeWithTag:mimeType tagClass:UTTagClassMIMEType conformingToType:nil];
}
+ (instancetype)typeWithMIMEType:(NSString *)mimeType conformingToType:(UTType *)supertype {
    return [self typeWithTag:mimeType tagClass:UTTagClassMIMEType conformingToType:supertype];
}
@end

#define DEF_UTTYPE(name) UTType *name = nil;
DEF_UTTYPE(UTTypeItem)
DEF_UTTYPE(UTTypeContent)
DEF_UTTYPE(UTTypeCompositeContent)
DEF_UTTYPE(UTTypeDiskImage)
DEF_UTTYPE(UTTypeData)
DEF_UTTYPE(UTTypeDirectory)
DEF_UTTYPE(UTTypeFolder)
DEF_UTTYPE(UTTypeSymLink)
DEF_UTTYPE(UTTypeExecutable)
DEF_UTTYPE(UTTypePackage)
DEF_UTTYPE(UTTypeBundle)
DEF_UTTYPE(UTTypeApplication)
DEF_UTTYPE(UTTypeApplicationBundle)
DEF_UTTYPE(UTTypeUnixExecutable)
DEF_UTTYPE(UTTypeURL)
DEF_UTTYPE(UTTypeFileURL)
DEF_UTTYPE(UTTypeText)
DEF_UTTYPE(UTTypePlainText)
DEF_UTTYPE(UTTypeUTF8PlainText)
DEF_UTTYPE(UTTypeUTF16PlainText)
DEF_UTTYPE(UTTypeRTF)
DEF_UTTYPE(UTTypeHTML)
DEF_UTTYPE(UTTypeXML)
DEF_UTTYPE(UTTypeJSON)
DEF_UTTYPE(UTTypeYAML)
DEF_UTTYPE(UTTypeSourceCode)
DEF_UTTYPE(UTTypePDF)
DEF_UTTYPE(UTTypeImage)
DEF_UTTYPE(UTTypeJPEG)
DEF_UTTYPE(UTTypePNG)
DEF_UTTYPE(UTTypeGIF)
DEF_UTTYPE(UTTypeTIFF)
DEF_UTTYPE(UTTypeBMP)
DEF_UTTYPE(UTTypeICO)
DEF_UTTYPE(UTTypeSVG)
DEF_UTTYPE(UTTypeWebP)
DEF_UTTYPE(UTTypeHEIC)
DEF_UTTYPE(UTTypeAudiovisualContent)
DEF_UTTYPE(UTTypeMovie)
DEF_UTTYPE(UTTypeVideo)
DEF_UTTYPE(UTTypeAudio)
DEF_UTTYPE(UTTypeMP3)
DEF_UTTYPE(UTTypeMPEG4Movie)
DEF_UTTYPE(UTTypeMPEG4Audio)
DEF_UTTYPE(UTTypeWAV)
DEF_UTTYPE(UTTypeArchive)
DEF_UTTYPE(UTTypeZIP)
DEF_UTTYPE(UTTypeGZIP)
DEF_UTTYPE(UTTypeBZIP2)
DEF_UTTYPE(UTTypeInternetLocation)
DEF_UTTYPE(UTTypeInternetShortcut)
DEF_UTTYPE(UTTypePropertyList)
DEF_UTTYPE(UTTypeFont)

__attribute__((constructor))
static void init_uttypes(void) {
    UTTypeItem = [UTType typeWithIdentifier:@"public.item"];
    UTTypeContent = [UTType typeWithIdentifier:@"public.content"];
    UTTypeCompositeContent = [UTType typeWithIdentifier:@"public.composite-content"];
    UTTypeDiskImage = [UTType typeWithIdentifier:@"public.disk-image"];
    UTTypeData = [UTType typeWithIdentifier:@"public.data"];
    UTTypeDirectory = [UTType typeWithIdentifier:@"public.directory"];
    UTTypeFolder = [UTType typeWithIdentifier:@"public.folder"];
    UTTypeSymLink = [UTType typeWithIdentifier:@"public.symlink"];
    UTTypeExecutable = [UTType typeWithIdentifier:@"public.executable"];
    UTTypePackage = [UTType typeWithIdentifier:@"com.apple.package"];
    UTTypeBundle = [UTType typeWithIdentifier:@"com.apple.bundle"];
    UTTypeApplication = [UTType typeWithIdentifier:@"com.apple.application"];
    UTTypeApplicationBundle = [UTType typeWithIdentifier:@"com.apple.application-bundle"];
    UTTypeUnixExecutable = [UTType typeWithIdentifier:@"public.unix-executable"];
    UTTypeURL = [UTType typeWithIdentifier:@"public.url"];
    UTTypeFileURL = [UTType typeWithIdentifier:@"public.file-url"];
    UTTypeText = [UTType typeWithIdentifier:@"public.text"];
    UTTypePlainText = [UTType typeWithIdentifier:@"public.plain-text"];
    UTTypeUTF8PlainText = [UTType typeWithIdentifier:@"public.utf8-plain-text"];
    UTTypeUTF16PlainText = [UTType typeWithIdentifier:@"public.utf16-plain-text"];
    UTTypeRTF = [UTType typeWithIdentifier:@"public.rtf"];
    UTTypeHTML = [UTType typeWithIdentifier:@"public.html"];
    UTTypeXML = [UTType typeWithIdentifier:@"public.xml"];
    UTTypeJSON = [UTType typeWithIdentifier:@"public.json"];
    UTTypeYAML = [UTType typeWithIdentifier:@"public.yaml"];
    UTTypeSourceCode = [UTType typeWithIdentifier:@"public.source-code"];
    UTTypePDF = [UTType typeWithIdentifier:@"com.adobe.pdf"];
    UTTypeImage = [UTType typeWithIdentifier:@"public.image"];
    UTTypeJPEG = [UTType typeWithIdentifier:@"public.jpeg"];
    UTTypePNG = [UTType typeWithIdentifier:@"public.png"];
    UTTypeGIF = [UTType typeWithIdentifier:@"com.compuserve.gif"];
    UTTypeTIFF = [UTType typeWithIdentifier:@"public.tiff"];
    UTTypeBMP = [UTType typeWithIdentifier:@"com.microsoft.bmp"];
    UTTypeICO = [UTType typeWithIdentifier:@"com.microsoft.ico"];
    UTTypeSVG = [UTType typeWithIdentifier:@"public.svg-image"];
    UTTypeWebP = [UTType typeWithIdentifier:@"org.webmproject.webp"];
    UTTypeHEIC = [UTType typeWithIdentifier:@"public.heic"];
    UTTypeAudiovisualContent = [UTType typeWithIdentifier:@"public.audiovisual-content"];
    UTTypeMovie = [UTType typeWithIdentifier:@"public.movie"];
    UTTypeVideo = [UTType typeWithIdentifier:@"public.video"];
    UTTypeAudio = [UTType typeWithIdentifier:@"public.audio"];
    UTTypeMP3 = [UTType typeWithIdentifier:@"public.mp3"];
    UTTypeMPEG4Movie = [UTType typeWithIdentifier:@"public.mpeg-4"];
    UTTypeMPEG4Audio = [UTType typeWithIdentifier:@"public.mpeg-4-audio"];
    UTTypeWAV = [UTType typeWithIdentifier:@"com.microsoft.waveform-audio"];
    UTTypeArchive = [UTType typeWithIdentifier:@"public.archive"];
    UTTypeZIP = [UTType typeWithIdentifier:@"public.zip-archive"];
    UTTypeGZIP = [UTType typeWithIdentifier:@"org.gnu.gnu-zip-archive"];
    UTTypeBZIP2 = [UTType typeWithIdentifier:@"public.bzip2-archive"];
    UTTypeInternetLocation = [UTType typeWithIdentifier:@"com.apple.internet-location"];
    UTTypeInternetShortcut = [UTType typeWithIdentifier:@"com.microsoft.internet-shortcut"];
    UTTypePropertyList = [UTType typeWithIdentifier:@"com.apple.property-list"];
    UTTypeFont = [UTType typeWithIdentifier:@"public.font"];
}
'''
    },
    "ScreenCaptureKit": {
        "reexport": None,
        "frameworks": ["Foundation"],
        "ext": "m",
        "code": r'''
#import <Foundation/Foundation.h>
@interface SCShareableContent : NSObject
+ (void)getShareableContentWithCompletionHandler:(void (^)(id content, NSError *error))completionHandler;
@end
@implementation SCShareableContent
+ (void)getShareableContentWithCompletionHandler:(void (^)(id content, NSError *error))completionHandler {
    if (completionHandler) {
        NSError *err = [NSError errorWithDomain:@"com.apple.ScreenCaptureKit" code:-3801 userInfo:nil];
        completionHandler(nil, err);
    }
}
@end
@interface SCStreamConfiguration : NSObject @end
@implementation SCStreamConfiguration @end
@interface SCContentFilter : NSObject @end
@implementation SCContentFilter @end
@interface SCStream : NSObject @end
@implementation SCStream @end
@interface SCContentSharingPicker : NSObject
+ (instancetype)sharedPicker;
@end
@implementation SCContentSharingPicker
+ (instancetype)sharedPicker { return [[self alloc] init]; }
@end
'''
    },
    "OSLog": {
        "reexport": None,
        "frameworks": ["Foundation"],
        "ext": "m",
        "code": r'''
#import <Foundation/Foundation.h>
@interface OSLogStore : NSObject
+ (instancetype)storeWithScope:(NSInteger)scope error:(NSError **)error;
+ (instancetype)localStoreAndReturnError:(NSError **)error;
@end
@implementation OSLogStore
+ (instancetype)storeWithScope:(NSInteger)scope error:(NSError **)error { return nil; }
+ (instancetype)localStoreAndReturnError:(NSError **)error { return nil; }
@end
@interface OSLogPosition : NSObject @end
@implementation OSLogPosition @end
@interface OSLogEntry : NSObject @end
@implementation OSLogEntry @end
'''
    },
    "DeveloperToolsSupport": {
        "reexport": None,
        "frameworks": ["Foundation"],
        "ext": "m",
        "code": r'''
#import <Foundation/Foundation.h>
void _catarsis_developer_tools_support_stub(void) {}
'''
    },
}

# Build missing frameworks into missing_frameworks/<Name>.framework/Versions/A/<Name>
for name, spec in MISSING_FRAMEWORKS.items():
    src = os.path.join(SRC_DIR, f"fw_{name}.{spec['ext']}")
    fw_ver_dir = os.path.join(MISSING_FW_DIR, f"{name}.framework", "Versions", "A")
    os.makedirs(fw_ver_dir, exist_ok=True)
    out = os.path.join(fw_ver_dir, name)
    with open(src, "w") as f:
        f.write(spec["code"])
    cmd = [
        "clang", "-dynamiclib", "-O2", "-arch", "x86_64",
        "-mmacosx-version-min=10.15",
        "-install_name", f"/System/Library/Frameworks/{name}.framework/Versions/A/{name}",
        "-compatibility_version", "1.0.0",
        "-current_version", "65535.0.0",
        src, "-o", out
    ]
    if spec["ext"] == "m":
        cmd.append("-fobjc-arc")
    for fw in spec["frameworks"]:
        cmd.extend(["-framework", fw])
    if spec["reexport"]:
        cmd.extend(["-Wl,-reexport_library," + spec["reexport"]])
    print(f"Building missing framework {name}...")
    subprocess.check_call(cmd)
    subprocess.check_call(["codesign", "--force", "--sign", "-", out])
    # Top-level symlink <Name>.framework/<Name> -> Versions/A/<Name>
    top = os.path.join(MISSING_FW_DIR, f"{name}.framework", name)
    if os.path.lexists(top):
        os.unlink(top)
    os.symlink(f"Versions/A/{name}", top)

# QuickLookUI symlink -> Catalina's Quartz subframework
ql_ver_dir = os.path.join(MISSING_FW_DIR, "QuickLookUI.framework", "Versions", "A")
os.makedirs(ql_ver_dir, exist_ok=True)
ql_dst = os.path.join(ql_ver_dir, "QuickLookUI")
if os.path.lexists(ql_dst):
    os.unlink(ql_dst)
os.symlink(
    "/System/Library/Frameworks/Quartz.framework/Versions/A/Frameworks/QuickLookUI.framework/Versions/A/QuickLookUI",
    ql_dst,
)
ql_top = os.path.join(MISSING_FW_DIR, "QuickLookUI.framework", "QuickLookUI")
if os.path.lexists(ql_top):
    os.unlink(ql_top)
os.symlink("Versions/A/QuickLookUI", ql_top)

# ---------------------------------------------------------------------------
# 2. Unified missing-symbols dylib (no re-exports -> zero circular deps!)
# ---------------------------------------------------------------------------
UNIFIED_SYMBOLS_SRC = os.path.join(SRC_DIR, "catarsis_symbols.m")
UNIFIED_SYMBOLS_OUT = os.path.join(RUNTIME_DIR, "libcatarsis_symbols.dylib")

UNIFIED_SYMBOLS_CODE = r'''
// catarsis_symbols.m - Unified macOS 11-15 missing symbols for Catalina (no re-exports)
#import <AppKit/AppKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreText/CoreText.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <Security/Security.h>
#import <VideoToolbox/VideoToolbox.h>
#include <dispatch/dispatch.h>
#include <mach/kern_return.h>
#include <os/lock.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// ---- AppKit (macOS 11+) ----
@interface NSImageSymbolConfiguration : NSObject <NSCopying>
+ (instancetype)configurationWithPointSize:(CGFloat)pointSize weight:(NSFontWeight)weight scale:(NSInteger)scale;
+ (instancetype)configurationWithPointSize:(CGFloat)pointSize weight:(NSFontWeight)weight;
+ (instancetype)configurationWithTextStyle:(NSString *)style scale:(NSInteger)scale;
+ (instancetype)configurationWithTextStyle:(NSString *)style;
+ (instancetype)configurationWithScale:(NSInteger)scale;
+ (instancetype)configurationPreferringMulticolor;
+ (instancetype)configurationPreferringHierarchical;
+ (instancetype)configurationPreferringMonochrome;
+ (instancetype)configurationWithHierarchicalColor:(NSColor *)hierarchicalColor;
+ (instancetype)configurationWithPaletteColors:(NSArray<NSColor *> *)paletteColors;
- (instancetype)configurationByApplyingConfiguration:(NSImageSymbolConfiguration *)configuration;
@end
@implementation NSImageSymbolConfiguration
+ (instancetype)configurationWithPointSize:(CGFloat)pointSize weight:(NSFontWeight)weight scale:(NSInteger)scale { return [[self alloc] init]; }
+ (instancetype)configurationWithPointSize:(CGFloat)pointSize weight:(NSFontWeight)weight { return [[self alloc] init]; }
+ (instancetype)configurationWithTextStyle:(NSString *)style scale:(NSInteger)scale { return [[self alloc] init]; }
+ (instancetype)configurationWithTextStyle:(NSString *)style { return [[self alloc] init]; }
+ (instancetype)configurationWithScale:(NSInteger)scale { return [[self alloc] init]; }
+ (instancetype)configurationPreferringMulticolor { return [[self alloc] init]; }
+ (instancetype)configurationPreferringHierarchical { return [[self alloc] init]; }
+ (instancetype)configurationPreferringMonochrome { return [[self alloc] init]; }
+ (instancetype)configurationWithHierarchicalColor:(NSColor *)hierarchicalColor { return [[self alloc] init]; }
+ (instancetype)configurationWithPaletteColors:(NSArray<NSColor *> *)paletteColors { return [[self alloc] init]; }
- (instancetype)configurationByApplyingConfiguration:(NSImageSymbolConfiguration *)configuration { return self; }
- (id)copyWithZone:(NSZone *)zone { return self; }
@end

@interface NSPreviewRepresentingActivityItem : NSObject
- (instancetype)initWithItem:(id)item title:(NSString *)title image:(NSImage *)image icon:(NSImage *)icon;
- (instancetype)initWithItem:(id)item title:(NSString *)title imageProvider:(NSItemProvider *)imageProvider iconProvider:(NSItemProvider *)iconProvider;
@end
@implementation NSPreviewRepresentingActivityItem
- (instancetype)initWithItem:(id)item title:(NSString *)title image:(NSImage *)image icon:(NSImage *)icon { return [super init]; }
- (instancetype)initWithItem:(id)item title:(NSString *)title imageProvider:(NSItemProvider *)imageProvider iconProvider:(NSItemProvider *)iconProvider { return [super init]; }
@end

// ---- AuthenticationServices (macOS 12+) ----
NSString *const ASAuthorizationPublicKeyCredentialAttestationKindNone = @"none";
NSString *const ASAuthorizationPublicKeyCredentialUserVerificationPreferenceDiscouraged = @"discouraged";
NSString *const ASAuthorizationPublicKeyCredentialUserVerificationPreferencePreferred = @"preferred";
NSString *const ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired = @"required";

@interface ASAuthorizationPlatformPublicKeyCredentialProvider : NSObject @end
@implementation ASAuthorizationPlatformPublicKeyCredentialProvider @end
@interface ASAuthorizationPlatformPublicKeyCredentialDescriptor : NSObject @end
@implementation ASAuthorizationPlatformPublicKeyCredentialDescriptor @end
@interface ASAuthorizationPlatformPublicKeyCredentialRegistration : NSObject @end
@implementation ASAuthorizationPlatformPublicKeyCredentialRegistration @end
@interface ASAuthorizationPlatformPublicKeyCredentialAssertion : NSObject @end
@implementation ASAuthorizationPlatformPublicKeyCredentialAssertion @end

// ---- CoreAudio (macOS 14+) ----
@interface CATapDescription : NSObject @end
@implementation CATapDescription @end

// ---- CoreFoundation (macOS 11+) ----
const CFStringRef NSURLContentTypeKey = CFSTR("NSURLContentTypeKey");

// ---- CoreGraphics (macOS 11+) ----
const CFStringRef kCGColorSpaceITUR_2100_PQ = CFSTR("kCGColorSpaceITUR_2100_PQ");
const CFStringRef kCGColorSpaceITUR_2100_HLG = CFSTR("kCGColorSpaceITUR_2100_HLG");
bool CGPreflightScreenCaptureAccess(void) { return true; }
bool CGRequestScreenCaptureAccess(void) { return true; }

// ---- CoreMIDI (macOS 11+) ----
OSStatus MIDIInputPortCreateWithProtocol(uint32_t client, const void *portName, int32_t protocol, uint32_t *outPort, void *block) {
    (void)client; (void)portName; (void)protocol; (void)outPort; (void)block;
    return -50;
}
void *MIDIEventListInit(void *evtlist, int32_t protocol) { (void)evtlist; (void)protocol; return NULL; }
OSStatus MIDISendEventList(uint32_t port, uint32_t dest, const void *evtlist) { (void)port; (void)dest; (void)evtlist; return -50; }
void *MIDIEventListAdd(void *evtlist, size_t listSize, void *curPacket, uint64_t time, size_t wordCount, const uint32_t *words) {
    (void)evtlist; (void)listSize; (void)curPacket; (void)time; (void)wordCount; (void)words;
    return NULL;
}

// ---- CoreText (macOS 11+) ----
CFArrayRef CTFontCopyVariationAxesInternal(CTFontRef font) {
    return CTFontCopyVariationAxes(font);
}

// ---- CoreVideo (macOS 11-12+) ----
const CFStringRef kCVImageBufferAmbientViewingEnvironmentKey = CFSTR("AmbientViewingEnvironment");
CFTypeRef CVBufferCopyAttachment(CVBufferRef buffer, CFStringRef key, CVAttachmentMode *attachmentMode) {
    CFTypeRef val = CVBufferGetAttachment(buffer, key, attachmentMode);
    if (val) CFRetain(val);
    return val;
}
Boolean CVBufferHasAttachment(CVBufferRef buffer, CFStringRef key) {
    return CVBufferGetAttachment(buffer, key, NULL) != NULL;
}
Boolean CVIsCompressedPixelFormatAvailable(OSType pixelFormatType) {
    (void)pixelFormatType;
    return false;
}

// ---- GameController (macOS 11+) ----
NSString *const GCHapticsLocalityRightTrigger = @"RightTrigger";
NSString *const GCHapticsLocalityDefault = @"Default";
NSString *const GCHapticsLocalityRightHandle = @"RightHandle";
NSString *const GCHapticsLocalityLeftHandle = @"LeftHandle";
NSString *const GCHapticsLocalityLeftTrigger = @"LeftTrigger";
const float GCHapticDurationInfinite = 3.40282347e+38f;

@interface GCDualSenseGamepad : NSObject @end
@implementation GCDualSenseGamepad @end
@interface GCDualShockGamepad : NSObject @end
@implementation GCDualShockGamepad @end
@interface GCXboxGamepad : NSObject @end
@implementation GCXboxGamepad @end

// ---- IOKit (macOS 12+) ----
const mach_port_t kIOMainPortDefault = 0;

// ---- Metal (macOS 11+) ----
@interface MTLBlitPassDescriptor : NSObject <NSCopying>
+ (instancetype)blitPassDescriptor;
@end
@implementation MTLBlitPassDescriptor
+ (instancetype)blitPassDescriptor { return [[self alloc] init]; }
- (id)copyWithZone:(NSZone *)zone { return [[MTLBlitPassDescriptor allocWithZone:zone] init]; }
@end

@interface MTLComputePassDescriptor : NSObject <NSCopying>
+ (instancetype)computePassDescriptor;
@end
@implementation MTLComputePassDescriptor
+ (instancetype)computePassDescriptor { return [[self alloc] init]; }
- (id)copyWithZone:(NSZone *)zone { return [[MTLComputePassDescriptor allocWithZone:zone] init]; }
@end

// ---- Security (macOS 12+) ----
CFArrayRef SecTrustCopyCertificateChain(SecTrustRef trust) {
    if (!trust) return NULL;
    CFIndex count = SecTrustGetCertificateCount(trust);
    CFMutableArrayRef arr = CFArrayCreateMutable(kCFAllocatorDefault, count, &kCFTypeArrayCallBacks);
    if (!arr) return NULL;
    for (CFIndex i = 0; i < count; i++) {
        SecCertificateRef cert = SecTrustGetCertificateAtIndex(trust, i);
        if (cert) CFArrayAppendValue(arr, cert);
    }
    return arr;
}

// ---- ServiceManagement (macOS 13+) ----
@interface SMAppService : NSObject
@property (class, readonly, strong) SMAppService *mainAppService;
@property (readonly) NSInteger status;
@end
@implementation SMAppService
+ (SMAppService *)mainAppService { return [[self alloc] init]; }
- (NSInteger)status { return 0; }
@end

// ---- VideoToolbox (macOS 11-12+) ----
const CFStringRef kVTEncodeFrameOptionKey_BaseFrameQP = CFSTR("BaseFrameQP");
const CFStringRef kVTVideoEncoderSpecification_EnableLowLatencyRateControl = CFSTR("EnableLowLatencyRateControl");
const CFStringRef kVTCompressionPropertyKey_ReferenceBufferCount = CFSTR("ReferenceBufferCount");
const CFStringRef kVTCompressionPropertyKey_BaseLayerFrameRateFraction = CFSTR("BaseLayerFrameRateFraction");
void VTRegisterSupplementalVideoDecoderIfAvailable(uint32_t codecType) { (void)codecType; }

// ---- libSystem additions (macOS 11-14+) ----
int posix_spawnattr_set_csm_np(void *attr, uint32_t flags) {
    (void)attr; (void)flags;
    return 0;
}
int posix_spawnattr_set_qos_clamp_np(void *attr, uint64_t qos_clamp) {
    (void)attr; (void)qos_clamp;
    return 0;
}
kern_return_t task_create_identity_token(uint32_t task, uint32_t *token) {
    (void)task;
    if (token) *token = 0;
    return KERN_NOT_SUPPORTED;
}
kern_return_t task_identity_token_get_task_port(uint32_t token, int flavor, uint32_t *port) {
    (void)token; (void)flavor;
    if (port) *port = 0;
    return KERN_NOT_SUPPORTED;
}
void os_unfair_lock_lock_with_flags(os_unfair_lock_t lock, uint32_t flags) {
    (void)flags;
    os_unfair_lock_lock(lock);
}
void dispatch_async_and_wait(dispatch_queue_t queue, dispatch_block_t block) {
    dispatch_sync(queue, block);
}
void dispatch_async_and_wait_f(dispatch_queue_t queue, void *context, dispatch_function_t work) {
    dispatch_sync_f(queue, context, work);
}
'''

with open(UNIFIED_SYMBOLS_SRC, "w") as f:
    f.write(UNIFIED_SYMBOLS_CODE)

print("Building libcatarsis_symbols.dylib...")
subprocess.check_call([
    "clang", "-dynamiclib", "-O2", "-arch", "x86_64",
    "-mmacosx-version-min=10.15",
    "-fobjc-arc",
    "-install_name", UNIFIED_SYMBOLS_OUT,
    "-compatibility_version", "1.0.0",
    "-current_version", "65535.0.0",
    "-framework", "Foundation",
    "-framework", "AppKit",
    "-framework", "CoreFoundation",
    "-framework", "CoreGraphics",
    "-framework", "CoreText",
    "-framework", "CoreVideo",
    "-framework", "IOKit",
    "-framework", "Security",
    "-framework", "VideoToolbox",
    UNIFIED_SYMBOLS_SRC, "-o", UNIFIED_SYMBOLS_OUT,
])
subprocess.check_call(["codesign", "--force", "--sign", "-", UNIFIED_SYMBOLS_OUT])
print("Built unified zero-patch runtime successfully!")

# ---------------------------------------------------------------------------
# 3. Runtime inject dylib (LSMinimumSystemVersion, sysctl, OS spoof, AppKit/Metal)
# ---------------------------------------------------------------------------
INJECT_SRC = os.path.join(SRC_DIR, "catarsis_inject.m")
INJECT_OUT = os.path.join(RUNTIME_DIR, "libcatarsis_inject.dylib")
print("Building libcatarsis_inject.dylib...")
subprocess.check_call([
    "clang", "-dynamiclib", "-O2", "-arch", "x86_64",
    "-mmacosx-version-min=10.15",
    "-fobjc-arc",
    "-install_name", INJECT_OUT,
    "-framework", "Foundation",
    "-framework", "AppKit",
    "-framework", "CoreFoundation",
    "-framework", "Security",
    INJECT_SRC, "-o", INJECT_OUT,
])
subprocess.check_call(["codesign", "--force", "--sign", "-", INJECT_OUT])

# ---------------------------------------------------------------------------
# 4. LaunchServices & IconServices auto-interposer dylib
# ---------------------------------------------------------------------------
AUTO_SRC = os.path.join(SRC_DIR, "catarsis_auto.m")
AUTO_OUT = os.path.join(RUNTIME_DIR, "libcatarsis_auto.dylib")
print("Building libcatarsis_auto.dylib...")
subprocess.check_call([
    "clang", "-dynamiclib", "-O2", "-arch", "x86_64",
    "-mmacosx-version-min=10.15",
    "-fobjc-arc",
    "-Wno-deprecated-declarations",
    "-install_name", AUTO_OUT,
    "-framework", "Foundation",
    "-framework", "CoreFoundation",
    "-framework", "CoreServices",
    AUTO_SRC, "-o", AUTO_OUT,
])
subprocess.check_call(["codesign", "--force", "--sign", "-", AUTO_OUT])
print("All Catarsis runtime libraries built successfully!")
