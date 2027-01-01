// catarsis_inject.m - Zero-patch runtime compatibility layer for macOS Catalina
#import <AppKit/AppKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int g_debug = 0;

// ---------------------------------------------------------------------------
// 1. Bypass LSMinimumSystemVersion in HIServices/_RegisterApplication
//    so untouched modern .app bundles launch without Info.plist patching!
// ---------------------------------------------------------------------------
static os_unfair_lock g_info_dict_lock = OS_UNFAIR_LOCK_INIT;
static CFMutableDictionaryRef g_patched_info_dicts = NULL;

static CFDictionaryRef catarsis_CFBundleGetInfoDictionary(CFBundleRef bundle) {
    CFDictionaryRef orig = CFBundleGetInfoDictionary(bundle);
    if (!orig || !bundle) return orig;

    // Only patch if the bundle actually declares LSMinimumSystemVersion
    // or LSMinimumSystemVersionByArchitecture.
    CFTypeRef minVer = CFDictionaryGetValue(orig, CFSTR("LSMinimumSystemVersion"));
    CFTypeRef minVerArch = CFDictionaryGetValue(orig, CFSTR("LSMinimumSystemVersionByArchitecture"));
    if (!minVer && !minVerArch) return orig;

    os_unfair_lock_lock(&g_info_dict_lock);
    if (!g_patched_info_dicts) {
        g_patched_info_dicts = CFDictionaryCreateMutable(
            kCFAllocatorDefault, 0, NULL, &kCFTypeDictionaryValueCallBacks);
    }
    CFDictionaryRef cached = (CFDictionaryRef)CFDictionaryGetValue(g_patched_info_dicts, bundle);
    if (!cached) {
        CFMutableDictionaryRef mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, orig);
        if (mut) {
            if (minVer) {
                CFDictionarySetValue(mut, CFSTR("LSMinimumSystemVersion"), CFSTR("10.15.0"));
            }
            if (minVerArch) {
                CFDictionaryRemoveValue(mut, CFSTR("LSMinimumSystemVersionByArchitecture"));
            }
            CFDictionarySetValue(g_patched_info_dicts, bundle, mut);
            cached = mut;
            CFRelease(mut);
            if (g_debug) {
                fprintf(stderr, "[Catarsis] Bypassed LSMinimumSystemVersion in CFBundleGetInfoDictionary\n");
            }
        }
    }
    os_unfair_lock_unlock(&g_info_dict_lock);
    return cached ? cached : orig;
}

static CFTypeRef catarsis_CFBundleGetValueForInfoDictionaryKey(CFBundleRef bundle, CFStringRef key) {
    if (key) {
        if (CFEqual(key, CFSTR("LSMinimumSystemVersion"))) {
            CFTypeRef orig = CFBundleGetValueForInfoDictionaryKey(bundle, key);
            if (orig) {
                if (g_debug) {
                    fprintf(stderr, "[Catarsis] Bypassed LSMinimumSystemVersion in CFBundleGetValueForInfoDictionaryKey\n");
                }
                return CFSTR("10.15.0");
            }
            return NULL;
        }
        if (CFEqual(key, CFSTR("LSMinimumSystemVersionByArchitecture"))) {
            return NULL;
        }
    }
    return CFBundleGetValueForInfoDictionaryKey(bundle, key);
}

// ---------------------------------------------------------------------------
// 2. Interpose sysctlbyname for macOS 11+ sysctl keys absent on Catalina
// ---------------------------------------------------------------------------
static int catarsis_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                void *newp, size_t newlen) {
    if (name && (strcmp(name, "kern.hv_vmm_present") == 0 ||
                 strcmp(name, "sysctl.proc_translated") == 0)) {
        if (oldlenp) {
            if (oldp && *oldlenp >= sizeof(int)) {
                *(int *)oldp = 0;
            }
            *oldlenp = sizeof(int);
        }
        return 0;
    }
    return sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

// ---------------------------------------------------------------------------
// 2b. Interpose _dyld_is_memory_immutable for macOS 11+ small ObjC method lists
//     in dlopen()'d bundles/plugins (e.g. Electron .node addons like GitHub Desktop's
//     desktop-notifications.node). Catalina's libobjc already supports small method
//     lists, but aborts if _dyld_is_memory_immutable returns false on dlopen'd images.
//     We track non-DSC Mach-O segment ranges via _dyld_register_func_for_add_image
//     so lookups are 100% lock-free (calling dladdr() here deadlocks with libobjc)
//     and never return true for stack/heap buffers (which breaks __sel_registerName).
// ---------------------------------------------------------------------------
#define CATARSIS_MAX_IMG_RANGES 4096
static struct {
    uintptr_t start;
    uintptr_t end;
} g_img_ranges[CATARSIS_MAX_IMG_RANGES];
static _Atomic uint32_t g_img_range_count = 0;

static void catarsis_on_add_image(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    // Skip dyld shared cache images (Catalina's _dyld_is_memory_immutable already handles them)
    if ((uintptr_t)mh >= 0x7fff00000000ULL) return;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    const uint8_t *cmd = (const uint8_t *)(mh64 + 1);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmd;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (seg->vmsize > 0 &&
                strcmp(seg->segname, "__PAGEZERO") != 0 &&
                strcmp(seg->segname, "__LINKEDIT") != 0) {
                uintptr_t start = (uintptr_t)seg->vmaddr + (uintptr_t)vmaddr_slide;
                uintptr_t end = start + (uintptr_t)seg->vmsize;
                uint32_t idx = atomic_load_explicit(&g_img_range_count, memory_order_relaxed);
                if (idx < CATARSIS_MAX_IMG_RANGES) {
                    g_img_ranges[idx].start = start;
                    g_img_ranges[idx].end = end;
                    atomic_store_explicit(&g_img_range_count, idx + 1, memory_order_release);
                }
            }
        }
        cmd += lc->cmdsize;
    }
}

extern bool _dyld_is_memory_immutable(const void *addr, size_t length);
static bool catarsis_dyld_is_memory_immutable(const void *addr, size_t length) {
    if (_dyld_is_memory_immutable(addr, length)) return true;
    if (!addr) return false;
    uintptr_t a = (uintptr_t)addr;
    uintptr_t a_end = a + length;
    if (a_end < a) return false;
    uint32_t count = atomic_load_explicit(&g_img_range_count, memory_order_acquire);
    for (uint32_t i = 0; i < count; i++) {
        if (a >= g_img_ranges[i].start && a_end <= g_img_ranges[i].end) {
            return true;
        }
    }
    return false;
}

__attribute__((used, section("__DATA,__interpose")))
static struct {
    const void *replacement;
    const void *original;
} catarsis_interposes[] = {
    { (const void *)catarsis_sysctlbyname, (const void *)sysctlbyname },
    { (const void *)catarsis_CFBundleGetInfoDictionary, (const void *)CFBundleGetInfoDictionary },
    { (const void *)catarsis_CFBundleGetValueForInfoDictionaryKey, (const void *)CFBundleGetValueForInfoDictionaryKey },
    { (const void *)catarsis_dyld_is_memory_immutable, (const void *)_dyld_is_memory_immutable },
};

// ---------------------------------------------------------------------------
// 3. Optional caller-aware OS version spoofing (CATARSIS_SPOOF_OS=14.5.0)
//    Returns spoofed version ONLY to non-/System callers.
// ---------------------------------------------------------------------------
static NSOperatingSystemVersion g_spoof_ver = {0, 0, 0};
static BOOL g_spoof_enabled = NO;

static BOOL caller_is_system_framework(void *retaddr) {
    Dl_info info;
    if (dladdr(retaddr, &info) && info.dli_fname) {
        if (strncmp(info.dli_fname, "/System/", 8) == 0 ||
            strncmp(info.dli_fname, "/usr/lib/", 9) == 0) {
            return YES;
        }
    }
    return NO;
}

static NSOperatingSystemVersion (*orig_operatingSystemVersion)(id, SEL) = NULL;
static BOOL (*orig_isOperatingSystemAtLeastVersion)(id, SEL, NSOperatingSystemVersion) = NULL;

static NSOperatingSystemVersion catarsis_operatingSystemVersion(id self, SEL _cmd) {
    if (g_spoof_enabled && !caller_is_system_framework(__builtin_return_address(0))) {
        return g_spoof_ver;
    }
    return orig_operatingSystemVersion(self, _cmd);
}

static BOOL catarsis_isOperatingSystemAtLeastVersion(id self, SEL _cmd, NSOperatingSystemVersion ver) {
    if (g_spoof_enabled && !caller_is_system_framework(__builtin_return_address(0))) {
        if (g_spoof_ver.majorVersion != ver.majorVersion)
            return g_spoof_ver.majorVersion > ver.majorVersion;
        if (g_spoof_ver.minorVersion != ver.minorVersion)
            return g_spoof_ver.minorVersion > ver.minorVersion;
        return g_spoof_ver.patchVersion >= ver.patchVersion;
    }
    return orig_isOperatingSystemAtLeastVersion(self, _cmd, ver);
}

static void setup_os_spoof(void) {
    const char *env = getenv("CATARSIS_SPOOF_OS");
    if (!env || !env[0]) return;
    long maj = 0, min = 0, pat = 0;
    if (sscanf(env, "%ld.%ld.%ld", &maj, &min, &pat) >= 1 && maj >= 11) {
        g_spoof_ver.majorVersion = maj;
        g_spoof_ver.minorVersion = min;
        g_spoof_ver.patchVersion = pat;
        g_spoof_enabled = YES;
        Class cls = objc_getClass("NSProcessInfo");
        if (cls) {
            Method m1 = class_getInstanceMethod(cls, @selector(operatingSystemVersion));
            if (m1) {
                orig_operatingSystemVersion = (void *)method_setImplementation(m1, (IMP)catarsis_operatingSystemVersion);
            }
            Method m2 = class_getInstanceMethod(cls, @selector(isOperatingSystemAtLeastVersion:));
            if (m2) {
                orig_isOperatingSystemAtLeastVersion = (void *)method_setImplementation(m2, (IMP)catarsis_isOperatingSystemAtLeastVersion);
            }
        }
        if (g_debug) {
            fprintf(stderr, "[Catarsis] Caller-aware OS spoof enabled: %ld.%ld.%ld\n", maj, min, pat);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. AppKit / NSScreen / NSAppearance macOS 11-14 categories
// ---------------------------------------------------------------------------
@interface NSImage (CatarsisCompat)
+ (nullable NSImage *)imageWithSystemSymbolName:(NSString *)symbolName accessibilityDescription:(nullable NSString *)description;
- (nullable NSImage *)imageWithSymbolConfiguration:(id)configuration;
@end

@implementation NSImage (CatarsisCompat)
+ (nullable NSImage *)imageWithSystemSymbolName:(NSString *)symbolName accessibilityDescription:(nullable NSString *)description {
    (void)symbolName; (void)description;
    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(16, 16)];
    [img setTemplate:YES];
    return img;
}
- (nullable NSImage *)imageWithSymbolConfiguration:(id)configuration {
    (void)configuration;
    return self;
}
@end

@interface NSWindow (CatarsisCompat)
- (void)setToolbarStyle:(NSInteger)style;
- (NSInteger)toolbarStyle;
@end

@implementation NSWindow (CatarsisCompat)
- (void)setToolbarStyle:(NSInteger)style { (void)style; }
- (NSInteger)toolbarStyle { return 0; }
@end

@interface NSView (CatarsisCompat)
- (NSEdgeInsets)safeAreaInsets;
@end

@implementation NSView (CatarsisCompat)
- (NSEdgeInsets)safeAreaInsets { return NSEdgeInsetsZero; }
@end

@interface NSColor (CatarsisCompat)
+ (NSColor *)systemCyanColor;
+ (NSColor *)systemMintColor;
@end

@implementation NSColor (CatarsisCompat)
+ (NSColor *)systemCyanColor { return [NSColor systemTealColor]; }
+ (NSColor *)systemMintColor { return [NSColor systemGreenColor]; }
@end

@interface NSScreen (CatarsisCompat)
- (NSTimeInterval)minimumRefreshInterval;
- (NSTimeInterval)maximumRefreshInterval;
- (NSInteger)maximumFramesPerSecond;
- (NSTimeInterval)displayUpdateGranularity;
- (NSTimeInterval)lastDisplayUpdateTimestamp;
- (NSEdgeInsets)safeAreaInsets;
- (NSRect)auxiliaryTopLeftArea;
- (NSRect)auxiliaryTopRightArea;
- (CGFloat)maximumPotentialExtendedDynamicRangeColorComponentValue;
- (CGFloat)maximumReferenceExtendedDynamicRangeColorComponentValue;
@end

@implementation NSScreen (CatarsisCompat)
- (NSTimeInterval)minimumRefreshInterval { return 1.0 / 60.0; }
- (NSTimeInterval)maximumRefreshInterval { return 1.0 / 60.0; }
- (NSInteger)maximumFramesPerSecond { return 60; }
- (NSTimeInterval)displayUpdateGranularity { return 1.0 / 60.0; }
- (NSTimeInterval)lastDisplayUpdateTimestamp { return 0.0; }
- (NSEdgeInsets)safeAreaInsets { return NSEdgeInsetsZero; }
- (NSRect)auxiliaryTopLeftArea { return NSZeroRect; }
- (NSRect)auxiliaryTopRightArea { return NSZeroRect; }
- (CGFloat)maximumPotentialExtendedDynamicRangeColorComponentValue { return 1.0; }
- (CGFloat)maximumReferenceExtendedDynamicRangeColorComponentValue { return 0.0; }
@end

@interface NSAppearance (CatarsisCompat)
- (void)performAsCurrentDrawingAppearance:(void (^)(void))block;
+ (NSAppearance *)currentDrawingAppearance;
@end

@implementation NSAppearance (CatarsisCompat)
- (void)performAsCurrentDrawingAppearance:(void (^)(void))block {
    NSAppearance *prev = [NSAppearance currentAppearance];
    [NSAppearance setCurrentAppearance:self];
    if (block) block();
    [NSAppearance setCurrentAppearance:prev];
}
+ (NSAppearance *)currentDrawingAppearance {
    return [NSAppearance currentAppearance];
}
@end

// ---------------------------------------------------------------------------
// 5. Dynamic Metal MTLDevice / MTLCompileOptions macOS 11-13 capability shims
// ---------------------------------------------------------------------------
static BOOL ret_NO(id self, SEL _cmd) { (void)self; (void)_cmd; return NO; }
static BOOL ret_YES(id self, SEL _cmd) { (void)self; (void)_cmd; return YES; }
static BOOL ret_NO_1(id self, SEL _cmd, NSUInteger a) { (void)self; (void)_cmd; (void)a; return NO; }
static uint64_t ret_zero64(id self, SEL _cmd) { (void)self; (void)_cmd; return 0; }
static id ret_nil(id self, SEL _cmd) { (void)self; (void)_cmd; return nil; }
static void ret_void_bool(id self, SEL _cmd, BOOL v) { (void)self; (void)_cmd; (void)v; }
static void ret_void_u64(id self, SEL _cmd, uint64_t v) { (void)self; (void)_cmd; (void)v; }
static void ret_void_id(id self, SEL _cmd, id v) { (void)self; (void)_cmd; (void)v; }

static void patch_metal_class(const char *cls_name) {
    Class cls = objc_getClass(cls_name);
    if (!cls) return;
    const char *bool_no[] = {
        "supports32BitFloatFiltering",
        "supportsQueryTextureLOD",
        "supportsPullModelInterpolation",
        "supportsShaderBarycentricCoordinates",
        "supportsDynamicLibraries",
        "supportsRenderDynamicLibraries",
        "supportsRaytracing",
        "supportsRaytracingFromRender",
        "supportsPrimitiveMotionBlur",
        "supportsFunctionPointers",
        "supportsFunctionPointersFromRender",
        "supports32BitMSAA",
        "supportsFloat16BCFormat",
        NULL
    };
    for (int i = 0; bool_no[i]; i++) {
        SEL s = sel_registerName(bool_no[i]);
        if (!class_respondsToSelector(cls, s)) {
            class_addMethod(cls, s, (IMP)ret_NO, "B@:");
        }
    }
    SEL s_bc = sel_registerName("supportsBCTextureCompression");
    if (!class_respondsToSelector(cls, s_bc)) {
        class_addMethod(cls, s_bc, (IMP)ret_YES, "B@:");
    }
    SEL s_cs = sel_registerName("supportsCounterSampling:");
    if (!class_respondsToSelector(cls, s_cs)) {
        class_addMethod(cls, s_cs, (IMP)ret_NO_1, "B@:Q");
    }
    const char *zero_sels[] = { "maxTransferRate", "location", "locationNumber", NULL };
    for (int i = 0; zero_sels[i]; i++) {
        SEL s = sel_registerName(zero_sels[i]);
        if (!class_respondsToSelector(cls, s)) {
            class_addMethod(cls, s, (IMP)ret_zero64, "Q@:");
        }
    }
    SEL s_arch = sel_registerName("architecture");
    if (!class_respondsToSelector(cls, s_arch)) {
        class_addMethod(cls, s_arch, (IMP)ret_nil, "@@:");
    }
}

static void patch_mtl_compile_options(void) {
    Class cls = objc_getClass("MTLCompileOptionsInternal");
    if (!cls) cls = objc_getClass("MTLCompileOptions");
    if (!cls) return;
    if (!class_respondsToSelector(cls, sel_registerName("setPreserveInvariance:")))
        class_addMethod(cls, sel_registerName("setPreserveInvariance:"), (IMP)ret_void_bool, "v@:B");
    if (!class_respondsToSelector(cls, sel_registerName("preserveInvariance")))
        class_addMethod(cls, sel_registerName("preserveInvariance"), (IMP)ret_NO, "B@:");
    if (!class_respondsToSelector(cls, sel_registerName("setLibraryType:")))
        class_addMethod(cls, sel_registerName("setLibraryType:"), (IMP)ret_void_u64, "v@:Q");
    if (!class_respondsToSelector(cls, sel_registerName("libraryType")))
        class_addMethod(cls, sel_registerName("libraryType"), (IMP)ret_zero64, "Q@:");
    if (!class_respondsToSelector(cls, sel_registerName("setInstallName:")))
        class_addMethod(cls, sel_registerName("setInstallName:"), (IMP)ret_void_id, "v@:@");
    if (!class_respondsToSelector(cls, sel_registerName("setLibraries:")))
        class_addMethod(cls, sel_registerName("setLibraries:"), (IMP)ret_void_id, "v@:@");
    if (!class_respondsToSelector(cls, sel_registerName("setOptimizationLevel:")))
        class_addMethod(cls, sel_registerName("setOptimizationLevel:"), (IMP)ret_void_u64, "v@:Q");
    if (!class_respondsToSelector(cls, sel_registerName("setAllowReferencingUndefinedSymbols:")))
        class_addMethod(cls, sel_registerName("setAllowReferencingUndefinedSymbols:"), (IMP)ret_void_bool, "v@:B");
}

__attribute__((constructor))
static void catarsis_init(void) {
    const char *dbg = getenv("CATARSIS_DEBUG");
    if (dbg && dbg[0] && strcmp(dbg, "0") != 0) {
        g_debug = 1;
    }
    _dyld_register_func_for_add_image(catarsis_on_add_image);
    setup_os_spoof();
    patch_metal_class("_MTLDevice");
    patch_metal_class("MTLIOAccelDevice");
    patch_mtl_compile_options();
    if (g_debug) {
        fprintf(stderr, "[Catarsis] Zero-patch runtime loaded (pid=%d)\n", getpid());
    }
}
