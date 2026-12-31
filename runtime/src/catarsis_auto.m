// catarsis_auto.m - Automatic LaunchServices & IconServices interposer for Catarsis
//
// 1. Intercepts LSOpenCFURLRef, LSOpenFromURLSpec, and LSOpenURLsWithRole:
//    - Apps requiring macOS > 10.15.7 automatically launch through ~/catarsis/bin/catarsis.
//    - Stock Catalina apps (<= 10.15.7) pass straight through untouched.
// 2. Removes the crossed-out "unsupported" icon badge in Finder/Dock/Spotlight/IconServices
//    while Catarsis auto-launch is enabled (restored immediately when disabled).

#import <CoreFoundation/CoreFoundation.h>
#import <CoreServices/CoreServices.h>
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static bool parse_version_gt_catalina(const char *ver_str) {
    if (!ver_str || !ver_str[0]) return false;
    int maj = 0, min = 0, pat = 0;
    int n = sscanf(ver_str, "%d.%d.%d", &maj, &min, &pat);
    if (n < 1) return false;
    if (maj > 10) return true;
    if (maj < 10) return false;
    if (min > 15) return true;
    if (min < 15) return false;
    return pat > 7;
}

static bool macho_slice_minos_gt_catalina(int fd, off_t base_off) {
    struct mach_header_64 mh;
    if (pread(fd, &mh, sizeof(mh), base_off) != sizeof(mh)) return false;
    if (mh.magic != MH_MAGIC_64 || mh.cputype != CPU_TYPE_X86_64) return false;
    if (mh.sizeofcmds > 1024 * 1024) return false;

    uint8_t *buf = (uint8_t *)malloc(mh.sizeofcmds);
    if (!buf) return false;
    bool gt = false;
    if (pread(fd, buf, mh.sizeofcmds, base_off + (off_t)sizeof(mh)) == (ssize_t)mh.sizeofcmds) {
        uint32_t off = 0;
        for (uint32_t i = 0; i < mh.ncmds && off + sizeof(struct load_command) <= mh.sizeofcmds; i++) {
            struct load_command *lc = (struct load_command *)(buf + off);
            if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > mh.sizeofcmds) break;
            if (lc->cmd == LC_BUILD_VERSION && lc->cmdsize >= sizeof(struct build_version_command)) {
                struct build_version_command *bvc = (struct build_version_command *)lc;
                uint32_t maj = (bvc->minos >> 16) & 0xFFFF;
                uint32_t min = (bvc->minos >> 8) & 0xFF;
                uint32_t pat = bvc->minos & 0xFF;
                if (maj > 10 || (maj == 10 && min > 15) || (maj == 10 && min == 15 && pat > 7)) {
                    gt = true;
                }
                break;
            } else if (lc->cmd == LC_VERSION_MIN_MACOSX && lc->cmdsize >= sizeof(struct version_min_command)) {
                struct version_min_command *vmc = (struct version_min_command *)lc;
                uint32_t maj = (vmc->version >> 16) & 0xFFFF;
                uint32_t min = (vmc->version >> 8) & 0xFF;
                uint32_t pat = vmc->version & 0xFF;
                if (maj > 10 || (maj == 10 && min > 15) || (maj == 10 && min == 15 && pat > 7)) {
                    gt = true;
                }
                break;
            }
            off += lc->cmdsize;
        }
    }
    free(buf);
    return gt;
}

static bool binary_needs_catarsis(const char *exe_path) {
    int fd = open(exe_path, O_RDONLY);
    if (fd < 0) return false;
    uint32_t magic = 0;
    bool res = false;
    if (pread(fd, &magic, sizeof(magic), 0) == sizeof(magic)) {
        if (magic == MH_MAGIC_64) {
            res = macho_slice_minos_gt_catalina(fd, 0);
        } else if (ntohl(magic) == FAT_MAGIC) {
            struct fat_header fh;
            if (pread(fd, &fh, sizeof(fh), 0) == sizeof(fh)) {
                uint32_t nfat = ntohl(fh.nfat_arch);
                if (nfat > 16) nfat = 16;
                for (uint32_t i = 0; i < nfat; i++) {
                    struct fat_arch fa;
                    if (pread(fd, &fa, sizeof(fa), sizeof(fh) + i * sizeof(fa)) == sizeof(fa)) {
                        if ((cpu_type_t)ntohl(fa.cputype) == CPU_TYPE_X86_64) {
                            res = macho_slice_minos_gt_catalina(fd, (off_t)ntohl(fa.offset));
                            break;
                        }
                    }
                }
            }
        }
    }
    close(fd);
    return res;
}

static bool app_url_needs_catarsis(CFURLRef url, char *out_path, size_t out_len) {
    if (!url) return false;
    if (!CFURLGetFileSystemRepresentation(url, true, (UInt8 *)out_path, (CFIndex)out_len)) {
        return false;
    }
    size_t len = strlen(out_path);
    while (len > 1 && out_path[len - 1] == '/') {
        out_path[--len] = '\0';
    }
    if (len < 5 || strcasecmp(out_path + len - 4, ".app") != 0) {
        return false;
    }
    struct stat st;
    if (stat(out_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }

    const char *base = strrchr(out_path, '/');
    base = base ? base + 1 : out_path;
    if (strcasecmp(base, "Catarsis.app") == 0) {
        return false;
    }

    char plist_path[PATH_MAX];
    snprintf(plist_path, sizeof(plist_path), "%s/Contents/Info.plist", out_path);
    CFURLRef plist_url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault, (const UInt8 *)plist_path, (CFIndex)strlen(plist_path), false);
    if (!plist_url) return false;

    CFReadStreamRef stream = CFReadStreamCreateWithFile(kCFAllocatorDefault, plist_url);
    CFRelease(plist_url);
    if (!stream) return false;

    bool needs = false;
    char exe_name[256] = {0};
    if (CFReadStreamOpen(stream)) {
        CFPropertyListRef plist = CFPropertyListCreateWithStream(
            kCFAllocatorDefault, stream, 0, kCFPropertyListImmutable, NULL, NULL);
        CFReadStreamClose(stream);
        if (plist && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
            CFDictionaryRef dict = (CFDictionaryRef)plist;
            CFTypeRef minVer = CFDictionaryGetValue(dict, CFSTR("LSMinimumSystemVersion"));
            if (minVer && CFGetTypeID(minVer) == CFStringGetTypeID()) {
                char ver_buf[64] = {0};
                if (CFStringGetCString((CFStringRef)minVer, ver_buf, sizeof(ver_buf), kCFStringEncodingUTF8)) {
                    if (parse_version_gt_catalina(ver_buf)) {
                        needs = true;
                    }
                }
            }
            if (!needs) {
                CFTypeRef cfExe = CFDictionaryGetValue(dict, CFSTR("CFBundleExecutable"));
                if (cfExe && CFGetTypeID(cfExe) == CFStringGetTypeID()) {
                    CFStringGetCString((CFStringRef)cfExe, exe_name, sizeof(exe_name), kCFStringEncodingUTF8);
                }
            }
        }
        if (plist) CFRelease(plist);
    }
    CFRelease(stream);

    if (!needs && exe_name[0]) {
        char exe_path[PATH_MAX];
        snprintf(exe_path, sizeof(exe_path), "%s/Contents/MacOS/%s", out_path, exe_name);
        if (binary_needs_catarsis(exe_path)) {
            needs = true;
        }
    }
    return needs;
}

static OSStatus launch_via_catarsis(const char *app_path, CFArrayRef doc_urls) {
    char runner[PATH_MAX] = {0};
    Dl_info dli;
    if (dladdr((const void *)launch_via_catarsis, &dli) && dli.dli_fname) {
        char dylib_real[PATH_MAX];
        if (realpath(dli.dli_fname, dylib_real)) {
            // dylib is at <root>/runtime/libcatarsis_auto.dylib -> <root>/bin/catarsis
            char *slash = strrchr(dylib_real, '/');
            if (slash) {
                *slash = '\0';
                slash = strrchr(dylib_real, '/');
                if (slash) {
                    *slash = '\0';
                    snprintf(runner, sizeof(runner), "%s/bin/catarsis", dylib_real);
                }
            }
        }
    }
    if (!runner[0] || access(runner, X_OK) != 0) {
        const char *env_home = getenv("CATARSIS_HOME");
        if (env_home && env_home[0]) {
            snprintf(runner, sizeof(runner), "%s/bin/catarsis", env_home);
        } else {
            const char *home = getenv("HOME");
            if (!home || !home[0]) return -1;
            snprintf(runner, sizeof(runner), "%s/catarsis/bin/catarsis", home);
        }
    }
    if (access(runner, X_OK) != 0) return -1;

    const char *dry = getenv("CATARSIS_AUTO_DRYRUN");
    if (dry && dry[0] && strcmp(dry, "0") != 0) {
        fprintf(stderr, "[Catarsis-Auto] WOULD intercept %s -> %s\n", app_path, runner);
        return noErr;
    }

    CFIndex ndocs = doc_urls ? CFArrayGetCount(doc_urls) : 0;
    if (ndocs > 32) ndocs = 32;
    char *argv[40];
    char doc_bufs[32][PATH_MAX];
    int argc = 0;
    argv[argc++] = runner;
    argv[argc++] = (char *)app_path;
    for (CFIndex i = 0; i < ndocs; i++) {
        CFURLRef u = (CFURLRef)CFArrayGetValueAtIndex(doc_urls, i);
        if (u && CFGetTypeID(u) == CFURLGetTypeID()) {
            if (CFURLGetFileSystemRepresentation(u, true, (UInt8 *)doc_bufs[i], PATH_MAX)) {
                if (strcmp(doc_bufs[i], app_path) != 0) {
                    argv[argc++] = doc_bufs[i];
                }
            }
        }
    }
    argv[argc] = NULL;

    int env_count = 0;
    while (environ && environ[env_count]) env_count++;
    char **clean_env = (char **)malloc((size_t)(env_count + 1) * sizeof(char *));
    if (!clean_env) return -1;
    int j = 0;
    for (int i = 0; i < env_count; i++) {
        if (strncmp(environ[i], "DYLD_INSERT_LIBRARIES=", 22) == 0 ||
            strncmp(environ[i], "DYLD_FORCE_FLAT_NAMESPACE=", 26) == 0) {
            continue;
        }
        clean_env[j++] = environ[i];
    }
    clean_env[j] = NULL;

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, 0);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, runner, NULL, &attr, argv, clean_env);
    posix_spawnattr_destroy(&attr);
    free(clean_env);

    const char *dbg = getenv("CATARSIS_DEBUG");
    if (dbg && dbg[0] && strcmp(dbg, "0") != 0) {
        fprintf(stderr, "[Catarsis-Auto] Intercepted %s -> spawned catarsis (pid=%d, rc=%d)\n",
                app_path, pid, rc);
    }
    return (rc == 0) ? noErr : -1;
}

// ---------------------------------------------------------------------------
// 1. Interposed LaunchServices functions
// ---------------------------------------------------------------------------
static OSStatus catarsis_LSOpenCFURLRef(CFURLRef inURL, CFURLRef *outLaunchedURL) {
    char app_path[PATH_MAX];
    if (app_url_needs_catarsis(inURL, app_path, sizeof(app_path))) {
        if (launch_via_catarsis(app_path, NULL) == noErr) {
            if (outLaunchedURL) {
                CFRetain(inURL);
                *outLaunchedURL = inURL;
            }
            return noErr;
        }
    }
    return LSOpenCFURLRef(inURL, outLaunchedURL);
}

static OSStatus catarsis_LSOpenFromURLSpec(const LSLaunchURLSpec *inLaunchSpec, CFURLRef *outLaunchedURL) {
    if (inLaunchSpec) {
        char app_path[PATH_MAX];
        if (inLaunchSpec->appURL && app_url_needs_catarsis(inLaunchSpec->appURL, app_path, sizeof(app_path))) {
            if (launch_via_catarsis(app_path, inLaunchSpec->itemURLs) == noErr) {
                if (outLaunchedURL) {
                    CFRetain(inLaunchSpec->appURL);
                    *outLaunchedURL = inLaunchSpec->appURL;
                }
                return noErr;
            }
        }
        if (!inLaunchSpec->appURL && inLaunchSpec->itemURLs && CFArrayGetCount(inLaunchSpec->itemURLs) == 1) {
            CFURLRef first = (CFURLRef)CFArrayGetValueAtIndex(inLaunchSpec->itemURLs, 0);
            if (first && CFGetTypeID(first) == CFURLGetTypeID() &&
                app_url_needs_catarsis(first, app_path, sizeof(app_path))) {
                if (launch_via_catarsis(app_path, NULL) == noErr) {
                    if (outLaunchedURL) {
                        CFRetain(first);
                        *outLaunchedURL = first;
                    }
                    return noErr;
                }
            }
        }
    }
    return LSOpenFromURLSpec(inLaunchSpec, outLaunchedURL);
}

static OSStatus catarsis_LSOpenURLsWithRole(
    CFArrayRef inURLs,
    LSRolesMask inRole,
    const AEKeyDesc *inAEParam,
    const LSApplicationParameters *inAppParams,
    ProcessSerialNumber *outPSNs,
    CFIndex inMaxPSNCount) {
    char app_path[PATH_MAX];
    if (inURLs && CFArrayGetCount(inURLs) == 1) {
        CFURLRef first = (CFURLRef)CFArrayGetValueAtIndex(inURLs, 0);
        if (first && CFGetTypeID(first) == CFURLGetTypeID() &&
            app_url_needs_catarsis(first, app_path, sizeof(app_path))) {
            if (launch_via_catarsis(app_path, NULL) == noErr) {
                return noErr;
            }
        }
    }
    return LSOpenURLsWithRole(inURLs, inRole, inAEParam, inAppParams, outPSNs, inMaxPSNCount);
}

__attribute__((used, section("__DATA,__interpose")))
static struct {
    const void *replacement;
    const void *original;
} catarsis_auto_interposes[] = {
    { (const void *)catarsis_LSOpenCFURLRef, (const void *)LSOpenCFURLRef },
    { (const void *)catarsis_LSOpenFromURLSpec, (const void *)LSOpenFromURLSpec },
    { (const void *)catarsis_LSOpenURLsWithRole, (const void *)LSOpenURLsWithRole },
};

// ---------------------------------------------------------------------------
// 2. Remove the crossed-out "unsupported" icon badge in Finder/Dock/Spotlight
//    and iconservicesagent while Catarsis auto-launch is enabled.
// ---------------------------------------------------------------------------
static NSString *const kUnsupportedDeco = @"com.apple.icon-decoration.system.unsupported";

static uint64_t (*orig_ls_badge)(id, SEL) = NULL;
static BOOL (*orig_ls_supported_fmt)(id, SEL) = NULL;
static id (*orig_ls_center_deco)(id, SEL) = NULL;
static id (*orig_is_deco_init_type)(id, SEL, id) = NULL;
static id (*orig_is_icon_with_decos)(id, SEL, NSArray *) = NULL;
static void (*orig_is_gen_set_decos)(id, SEL, NSArray *) = NULL;

static uint64_t catarsis_ls_badge(id self, SEL _cmd) {
    uint64_t b = orig_ls_badge(self, _cmd);
    if ((b & 0xFFULL) == 2ULL) {
        return b & ~0xFFULL;
    }
    return b;
}

static BOOL catarsis_ls_supported_fmt(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static id catarsis_ls_center_deco(id self, SEL _cmd) {
    id res = orig_ls_center_deco(self, _cmd);
    if ([res isKindOfClass:[NSString class]] && [(NSString *)res isEqualToString:kUnsupportedDeco]) {
        return nil;
    }
    return res;
}

static id catarsis_is_deco_init_type(id self, SEL _cmd, id type) {
    if ([type isKindOfClass:[NSString class]] && [(NSString *)type isEqualToString:kUnsupportedDeco]) {
        return nil;
    }
    return orig_is_deco_init_type(self, _cmd, type);
}

static NSArray *filter_unsupported_decos(NSArray *decos) {
    if (!decos || ![decos isKindOfClass:[NSArray class]] || decos.count == 0) return decos;
    NSMutableArray *out = nil;
    SEL selIdent = sel_registerName("identifier");
    for (id d in decos) {
        BOOL drop = NO;
        if ([d isKindOfClass:[NSString class]] && [(NSString *)d isEqualToString:kUnsupportedDeco]) {
            drop = YES;
        } else if ([d respondsToSelector:selIdent]) {
            id ident = ((id (*)(id, SEL))objc_msgSend)(d, selIdent);
            if ([ident isKindOfClass:[NSString class]] && [(NSString *)ident isEqualToString:kUnsupportedDeco]) {
                drop = YES;
            }
        }
        if (drop) {
            if (!out) {
                out = [NSMutableArray arrayWithCapacity:decos.count];
                for (id prev in decos) {
                    if (prev == d) break;
                    [out addObject:prev];
                }
            }
        } else if (out) {
            [out addObject:d];
        }
    }
    return out ? out : decos;
}

static id catarsis_is_icon_with_decos(id self, SEL _cmd, NSArray *decos) {
    return orig_is_icon_with_decos(self, _cmd, filter_unsupported_decos(decos));
}

static void catarsis_is_gen_set_decos(id self, SEL _cmd, NSArray *decos) {
    orig_is_gen_set_decos(self, _cmd, filter_unsupported_decos(decos));
}

__attribute__((constructor))
static void catarsis_auto_init(void) {
    Class lsBinding = objc_getClass("_LSConcreteBinding");
    if (lsBinding) {
        Method m1 = class_getInstanceMethod(lsBinding, sel_registerName("badge"));
        if (m1) orig_ls_badge = (void *)method_setImplementation(m1, (IMP)catarsis_ls_badge);
        Method m2 = class_getInstanceMethod(lsBinding, sel_registerName("applicationHasSupportedFormat"));
        if (m2) orig_ls_supported_fmt = (void *)method_setImplementation(m2, (IMP)catarsis_ls_supported_fmt);
        Method m3 = class_getInstanceMethod(lsBinding, sel_registerName("centerDecoration"));
        if (m3) orig_ls_center_deco = (void *)method_setImplementation(m3, (IMP)catarsis_ls_center_deco);
    }

    Class isDeco = objc_getClass("ISIconDecoration");
    if (isDeco) {
        Method m = class_getInstanceMethod(isDeco, sel_registerName("initWithType:"));
        if (m) orig_is_deco_init_type = (void *)method_setImplementation(m, (IMP)catarsis_is_deco_init_type);
    }

    Class isIcon = objc_getClass("ISIcon");
    if (isIcon) {
        Method m = class_getInstanceMethod(isIcon, sel_registerName("iconWithDecorations:"));
        if (m) orig_is_icon_with_decos = (void *)method_setImplementation(m, (IMP)catarsis_is_icon_with_decos);
    }

    Class isGenReq = objc_getClass("ISGenerationRequest");
    if (isGenReq) {
        Method m = class_getInstanceMethod(isGenReq, sel_registerName("setDecorations:"));
        if (m) orig_is_gen_set_decos = (void *)method_setImplementation(m, (IMP)catarsis_is_gen_set_decos);
    }
}
