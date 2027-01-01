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
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <os/lock.h>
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
// 1b. Custom URL scheme fallback (e.g. x-github-desktop-auth://, discord://)
//     LaunchServices hides apps with LSMinimumSystemVersion > 10.15.7 from
//     URL-scheme lookups and returns kLSApplicationNotFoundErr (-10814).
//     We scan /Applications and ~/Applications Info.plist CFBundleURLTypes
//     only as a fallback when LaunchServices fails, then deliver a standard
//     GURL Apple Event (launching via catarsis first if not running).
// ---------------------------------------------------------------------------
static bool is_builtin_web_scheme(const char *s) {
    if (!s || !s[0]) return true;
    static const char *const skip[] = {
        "file", "http", "https", "about", "data", "javascript", "blob",
        "mailto", "ftp", "ws", "wss", "tel", "sms", "facetime", "maps", NULL
    };
    for (int i = 0; skip[i]; i++) {
        if (strcasecmp(s, skip[i]) == 0) return true;
    }
    return false;
}

static bool scan_dir_for_url_scheme(const char *dir_path, const char *scheme,
                                    char *out_app_path, size_t out_app_len,
                                    char *out_bundle_id, size_t out_bid_len) {
    DIR *d = opendir(dir_path);
    if (!d) return false;
    struct dirent *ent;
    bool found = false;
    while (!found && (ent = readdir(d)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        if (nlen < 5 || strcasecmp(ent->d_name + nlen - 4, ".app") != 0) continue;
        char app_path[PATH_MAX];
        char plist_path[PATH_MAX];
        snprintf(app_path, sizeof(app_path), "%s/%s", dir_path, ent->d_name);
        snprintf(plist_path, sizeof(plist_path), "%s/Contents/Info.plist", app_path);
        CFURLRef plist_url = CFURLCreateFromFileSystemRepresentation(
            kCFAllocatorDefault, (const UInt8 *)plist_path, (CFIndex)strlen(plist_path), false);
        if (!plist_url) continue;
        CFReadStreamRef stream = CFReadStreamCreateWithFile(kCFAllocatorDefault, plist_url);
        CFRelease(plist_url);
        if (!stream) continue;
        if (CFReadStreamOpen(stream)) {
            CFPropertyListRef plist = CFPropertyListCreateWithStream(
                kCFAllocatorDefault, stream, 0, kCFPropertyListImmutable, NULL, NULL);
            CFReadStreamClose(stream);
            if (plist && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
                CFDictionaryRef dict = (CFDictionaryRef)plist;
                CFTypeRef urlTypes = CFDictionaryGetValue(dict, CFSTR("CFBundleURLTypes"));
                if (urlTypes && CFGetTypeID(urlTypes) == CFArrayGetTypeID()) {
                    CFArrayRef typesArr = (CFArrayRef)urlTypes;
                    CFIndex tc = CFArrayGetCount(typesArr);
                    for (CFIndex i = 0; i < tc && !found; i++) {
                        CFTypeRef item = CFArrayGetValueAtIndex(typesArr, i);
                        if (!item || CFGetTypeID(item) != CFDictionaryGetTypeID()) continue;
                        CFTypeRef schemes = CFDictionaryGetValue((CFDictionaryRef)item, CFSTR("CFBundleURLSchemes"));
                        if (!schemes || CFGetTypeID(schemes) != CFArrayGetTypeID()) continue;
                        CFArrayRef schArr = (CFArrayRef)schemes;
                        CFIndex sc = CFArrayGetCount(schArr);
                        for (CFIndex j = 0; j < sc; j++) {
                            CFTypeRef sObj = CFArrayGetValueAtIndex(schArr, j);
                            if (!sObj || CFGetTypeID(sObj) != CFStringGetTypeID()) continue;
                            char sbuf[128] = {0};
                            if (CFStringGetCString((CFStringRef)sObj, sbuf, sizeof(sbuf), kCFStringEncodingUTF8) &&
                                strcasecmp(sbuf, scheme) == 0) {
                                found = true;
                                if (out_app_path && out_app_len > 0) {
                                    strlcpy(out_app_path, app_path, out_app_len);
                                }
                                if (out_bundle_id && out_bid_len > 0) {
                                    out_bundle_id[0] = '\0';
                                    CFTypeRef bid = CFDictionaryGetValue(dict, CFSTR("CFBundleIdentifier"));
                                    if (bid && CFGetTypeID(bid) == CFStringGetTypeID()) {
                                        CFStringGetCString((CFStringRef)bid, out_bundle_id, (CFIndex)out_bid_len, kCFStringEncodingUTF8);
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            }
            if (plist) CFRelease(plist);
        }
        CFRelease(stream);
    }
    closedir(d);
    return found;
}

static bool find_app_for_url_scheme(const char *scheme,
                                    char *out_app_path, size_t out_app_len,
                                    char *out_bundle_id, size_t out_bid_len) {
    if (is_builtin_web_scheme(scheme)) return false;
    if (scan_dir_for_url_scheme("/Applications", scheme, out_app_path, out_app_len, out_bundle_id, out_bid_len)) {
        return true;
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char user_apps[PATH_MAX];
        snprintf(user_apps, sizeof(user_apps), "%s/Applications", home);
        if (scan_dir_for_url_scheme(user_apps, scheme, out_app_path, out_app_len, out_bundle_id, out_bid_len)) {
            return true;
        }
    }
    return false;
}

static bool extract_custom_scheme(CFURLRef url, char *scheme_buf, size_t scheme_len,
                                  char *full_buf, size_t full_len) {
    if (!url || CFGetTypeID(url) != CFURLGetTypeID()) return false;
    CFStringRef cfScheme = CFURLCopyScheme(url);
    if (!cfScheme) return false;
    bool ok = CFStringGetCString(cfScheme, scheme_buf, (CFIndex)scheme_len, kCFStringEncodingUTF8);
    CFRelease(cfScheme);
    if (!ok || is_builtin_web_scheme(scheme_buf)) return false;
    if (full_buf && full_len > 0) {
        CFStringRef cfFull = CFURLGetString(url);
        if (!cfFull || !CFStringGetCString(cfFull, full_buf, (CFIndex)full_len, kCFStringEncodingUTF8)) {
            return false;
        }
    }
    return true;
}

static pid_t find_running_pid_for_app(const char *app_path) {
    char prefix[PATH_MAX];
    snprintf(prefix, sizeof(prefix), "%s/Contents/MacOS/", app_path);
    size_t plen = strlen(prefix);
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (bytes <= 0) return 0;
    size_t cap = (size_t)bytes / sizeof(pid_t) + 64;
    pid_t *pids = (pid_t *)malloc(cap * sizeof(pid_t));
    if (!pids) return 0;
    int got = proc_listpids(PROC_ALL_PIDS, 0, pids, (int)(cap * sizeof(pid_t)));
    int count = (got > 0) ? (got / (int)sizeof(pid_t)) : 0;
    pid_t found = 0;
    char pbuf[PROC_PIDPATHINFO_MAXSIZE];
    for (int i = 0; i < count; i++) {
        if (pids[i] <= 0) continue;
        if (proc_pidpath(pids[i], pbuf, sizeof(pbuf)) > 0) {
            if (strncmp(pbuf, prefix, plen) == 0) {
                found = pids[i];
                break;
            }
        }
    }
    free(pids);
    return found;
}

static OSStatus send_gurl_apple_event(pid_t pid, const char *url_str) {
    AEAddressDesc target = { typeNull, NULL };
    AppleEvent evt = { typeNull, NULL };
    OSStatus err = AECreateDesc(typeKernelProcessID, &pid, sizeof(pid), &target);
    if (err != noErr) return err;
    err = AECreateAppleEvent(kInternetEventClass, kAEGetURL, &target,
                             kAutoGenerateReturnID, kAnyTransactionID, &evt);
    AEDisposeDesc(&target);
    if (err != noErr) return err;
    err = AEPutParamPtr(&evt, keyDirectObject, typeUTF8Text, url_str, (Size)strlen(url_str));
    if (err == noErr) {
        err = AESendMessage(&evt, NULL, kAENoReply, kAEDefaultTimeout);
    }
    AEDisposeDesc(&evt);

    // Bring target app to front if AppKit/NSRunningApplication is loaded
    Class runningAppCls = objc_getClass("NSRunningApplication");
    if (runningAppCls) {
        id app = ((id (*)(id, SEL, pid_t))objc_msgSend)(
            (id)runningAppCls, sel_registerName("runningApplicationWithProcessIdentifier:"), pid);
        if (app) {
            // NSApplicationActivateIgnoringOtherApps = 1 << 1 = 2
            ((BOOL (*)(id, SEL, NSUInteger))objc_msgSend)(
                app, sel_registerName("activateWithOptions:"), 2);
        }
    }
    return err;
}

static OSStatus deliver_url_to_app(const char *app_path, CFURLRef url) {
    char scheme[128] = {0};
    char full_url[4096] = {0};
    if (!extract_custom_scheme(url, scheme, sizeof(scheme), full_url, sizeof(full_url))) {
        return kLSApplicationNotFoundErr;
    }

    pid_t pid = find_running_pid_for_app(app_path);
    if (pid <= 0) {
        if (launch_via_catarsis(app_path, NULL) != noErr) {
            return -1;
        }
        for (int i = 0; i < 30; i++) {
            usleep(100000);
            pid = find_running_pid_for_app(app_path);
            if (pid > 0) {
                usleep(400000);
                break;
            }
        }
    }
    if (pid <= 0) return -1;

    OSStatus st = send_gurl_apple_event(pid, full_url);
    const char *dbg = getenv("CATARSIS_DEBUG");
    if (dbg && dbg[0] && strcmp(dbg, "0") != 0) {
        fprintf(stderr, "[Catarsis-Auto] Delivered %s:// URL to %s (pid=%d, st=%d)\n",
                scheme, app_path, pid, (int)st);
    }
    return st;
}

static OSStatus open_custom_scheme_url(CFURLRef url) {
    char scheme[128] = {0};
    if (!extract_custom_scheme(url, scheme, sizeof(scheme), NULL, 0)) {
        return kLSApplicationNotFoundErr;
    }
    char app_path[PATH_MAX] = {0};
    char bundle_id[256] = {0};
    if (!find_app_for_url_scheme(scheme, app_path, sizeof(app_path), bundle_id, sizeof(bundle_id))) {
        return kLSApplicationNotFoundErr;
    }
    return deliver_url_to_app(app_path, url);
}

// ---------------------------------------------------------------------------
// 1. Interposed LaunchServices functions
// ---------------------------------------------------------------------------
static CFURLRef catarsis_LSCopyDefaultApplicationURLForURL(CFURLRef inURL, LSRolesMask inRoleMask, CFErrorRef *outError) {
    CFURLRef res = LSCopyDefaultApplicationURLForURL(inURL, inRoleMask, outError);
    if (res) return res;
    char scheme[128] = {0};
    char app_path[PATH_MAX] = {0};
    if (extract_custom_scheme(inURL, scheme, sizeof(scheme), NULL, 0) &&
        find_app_for_url_scheme(scheme, app_path, sizeof(app_path), NULL, 0)) {
        if (outError && *outError) {
            CFRelease(*outError);
            *outError = NULL;
        }
        return CFURLCreateFromFileSystemRepresentation(
            kCFAllocatorDefault, (const UInt8 *)app_path, (CFIndex)strlen(app_path), true);
    }
    return NULL;
}

static CFArrayRef catarsis_LSCopyApplicationURLsForURL(CFURLRef inURL, LSRolesMask inRoleMask) {
    CFArrayRef res = LSCopyApplicationURLsForURL(inURL, inRoleMask);
    if (res && CFArrayGetCount(res) > 0) return res;
    char scheme[128] = {0};
    char app_path[PATH_MAX] = {0};
    if (extract_custom_scheme(inURL, scheme, sizeof(scheme), NULL, 0) &&
        find_app_for_url_scheme(scheme, app_path, sizeof(app_path), NULL, 0)) {
        if (res) CFRelease(res);
        CFURLRef appURL = CFURLCreateFromFileSystemRepresentation(
            kCFAllocatorDefault, (const UInt8 *)app_path, (CFIndex)strlen(app_path), true);
        if (appURL) {
            const void *vals[1] = { appURL };
            CFArrayRef arr = CFArrayCreate(kCFAllocatorDefault, vals, 1, &kCFTypeArrayCallBacks);
            CFRelease(appURL);
            return arr;
        }
    }
    return res;
}

static CFStringRef catarsis_LSCopyDefaultHandlerForURLScheme(CFStringRef inURLScheme) {
    CFStringRef res = LSCopyDefaultHandlerForURLScheme(inURLScheme);
    if (res) return res;
    if (inURLScheme && CFGetTypeID(inURLScheme) == CFStringGetTypeID()) {
        char scheme[128] = {0};
        char bundle_id[256] = {0};
        if (CFStringGetCString(inURLScheme, scheme, sizeof(scheme), kCFStringEncodingUTF8) &&
            find_app_for_url_scheme(scheme, NULL, 0, bundle_id, sizeof(bundle_id)) &&
            bundle_id[0]) {
            return CFStringCreateWithCString(kCFAllocatorDefault, bundle_id, kCFStringEncodingUTF8);
        }
    }
    return NULL;
}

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
    OSStatus st = LSOpenCFURLRef(inURL, outLaunchedURL);
    if (st != noErr) {
        if (open_custom_scheme_url(inURL) == noErr) {
            return noErr;
        }
    }
    return st;
}

static OSStatus catarsis_LSOpenFromURLSpec(const LSLaunchURLSpec *inLaunchSpec, CFURLRef *outLaunchedURL) {
    if (inLaunchSpec) {
        char app_path[PATH_MAX];
        if (inLaunchSpec->appURL && app_url_needs_catarsis(inLaunchSpec->appURL, app_path, sizeof(app_path))) {
            // If itemURLs contains a custom URL scheme (e.g. OAuth callback from a browser),
            // deliver it via GURL Apple Event to the running (or newly launched) app instead
            // of dropping non-file URLs in launch_via_catarsis.
            if (inLaunchSpec->itemURLs && CFArrayGetCount(inLaunchSpec->itemURLs) == 1) {
                CFURLRef item = (CFURLRef)CFArrayGetValueAtIndex(inLaunchSpec->itemURLs, 0);
                char sch[128] = {0};
                if (item && extract_custom_scheme(item, sch, sizeof(sch), NULL, 0)) {
                    if (deliver_url_to_app(app_path, item) == noErr) {
                        if (outLaunchedURL) {
                            CFRetain(inLaunchSpec->appURL);
                            *outLaunchedURL = inLaunchSpec->appURL;
                        }
                        return noErr;
                    }
                }
            }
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
    OSStatus st = LSOpenFromURLSpec(inLaunchSpec, outLaunchedURL);
    if (st != noErr &&
        inLaunchSpec && !inLaunchSpec->appURL && inLaunchSpec->itemURLs &&
        CFArrayGetCount(inLaunchSpec->itemURLs) == 1) {
        CFURLRef first = (CFURLRef)CFArrayGetValueAtIndex(inLaunchSpec->itemURLs, 0);
        if (first && open_custom_scheme_url(first) == noErr) {
            return noErr;
        }
    }
    return st;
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
    OSStatus st = LSOpenURLsWithRole(inURLs, inRole, inAEParam, inAppParams, outPSNs, inMaxPSNCount);
    if (st != noErr &&
        inURLs && CFArrayGetCount(inURLs) == 1) {
        CFURLRef first = (CFURLRef)CFArrayGetValueAtIndex(inURLs, 0);
        if (first && open_custom_scheme_url(first) == noErr) {
            return noErr;
        }
    }
    return st;
}

static void catarsis_try_swizzle_objc(void);
static void *catarsis_dlopen(const char *path, int mode) {
    void *h = dlopen(path, mode);
    if (h) {
        catarsis_try_swizzle_objc();
    }
    return h;
}

__attribute__((used, section("__DATA,__interpose")))
static struct {
    const void *replacement;
    const void *original;
} catarsis_auto_interposes[] = {
    { (const void *)catarsis_dlopen, (const void *)dlopen },
    { (const void *)catarsis_LSCopyDefaultApplicationURLForURL, (const void *)LSCopyDefaultApplicationURLForURL },
    { (const void *)catarsis_LSCopyApplicationURLsForURL, (const void *)LSCopyApplicationURLsForURL },
    { (const void *)catarsis_LSCopyDefaultHandlerForURLScheme, (const void *)LSCopyDefaultHandlerForURLScheme },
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

static id (*orig_ws_url_for_app)(id, SEL, NSURL *) = NULL;
static BOOL (*orig_ws_open_url)(id, SEL, NSURL *) = NULL;
static id (*orig_ws_launch_app_url)(id, SEL, NSURL *, NSUInteger, NSDictionary *, NSError **) = NULL;
static id (*orig_ws_open_urls_app_opts)(id, SEL, NSArray *, NSURL *, NSUInteger, NSDictionary *, NSError **) = NULL;
static void (*orig_ws_open_url_cfg)(id, SEL, NSURL *, id, void (^)(id, NSError *)) = NULL;

static id catarsis_ws_url_for_app(id self, SEL _cmd, NSURL *url) {
    id res = orig_ws_url_for_app(self, _cmd, url);
    if (res || !url) return res;
    char scheme[128] = {0};
    char app_path[PATH_MAX] = {0};
    if (extract_custom_scheme((__bridge CFURLRef)url, scheme, sizeof(scheme), NULL, 0) &&
        find_app_for_url_scheme(scheme, app_path, sizeof(app_path), NULL, 0)) {
        return [NSURL fileURLWithPath:[NSString stringWithUTF8String:app_path]];
    }
    return nil;
}

static BOOL catarsis_ws_open_url(id self, SEL _cmd, NSURL *url) {
    if (url) {
        char app_path[PATH_MAX];
        if (app_url_needs_catarsis((__bridge CFURLRef)url, app_path, sizeof(app_path))) {
            if (launch_via_catarsis(app_path, NULL) == noErr) {
                return YES;
            }
        }
    }
    BOOL ok = orig_ws_open_url(self, _cmd, url);
    if (!ok && url) {
        if (open_custom_scheme_url((__bridge CFURLRef)url) == noErr) {
            return YES;
        }
    }
    return ok;
}

static id catarsis_ws_launch_app_url(id self, SEL _cmd, NSURL *url, NSUInteger options,
                                     NSDictionary *config, NSError **error) {
    char app_path[PATH_MAX];
    if (url && app_url_needs_catarsis((__bridge CFURLRef)url, app_path, sizeof(app_path))) {
        if (launch_via_catarsis(app_path, NULL) == noErr) {
            if (error) *error = nil;
            Class runningAppCls = objc_getClass("NSRunningApplication");
            if (runningAppCls) {
                id cur = ((id (*)(id, SEL))objc_msgSend)(
                    (id)runningAppCls, sel_registerName("currentApplication"));
                if (cur) return cur;
            }
            return (id)kCFBooleanTrue;
        }
    }
    return orig_ws_launch_app_url(self, _cmd, url, options, config, error);
}

static id catarsis_ws_open_urls_app_opts(id self, SEL _cmd, NSArray *urls, NSURL *appURL,
                                        NSUInteger options, NSDictionary *config, NSError **error) {
    char app_path[PATH_MAX];
    if (appURL && app_url_needs_catarsis((__bridge CFURLRef)appURL, app_path, sizeof(app_path))) {
        if (urls && urls.count == 1 && [urls[0] isKindOfClass:[NSURL class]]) {
            char sch[128] = {0};
            if (extract_custom_scheme((__bridge CFURLRef)urls[0], sch, sizeof(sch), NULL, 0)) {
                if (deliver_url_to_app(app_path, (__bridge CFURLRef)urls[0]) == noErr) {
                    pid_t pid = find_running_pid_for_app(app_path);
                    Class runningAppCls = objc_getClass("NSRunningApplication");
                    if (runningAppCls && pid > 0) {
                        return ((id (*)(id, SEL, pid_t))objc_msgSend)(
                            (id)runningAppCls, sel_registerName("runningApplicationWithProcessIdentifier:"), pid);
                    }
                    return (id)kCFBooleanTrue;
                }
            }
        }
    }
    return orig_ws_open_urls_app_opts(self, _cmd, urls, appURL, options, config, error);
}

static void catarsis_ws_open_url_cfg(id self, SEL _cmd, NSURL *url, id config, void (^completionHandler)(id, NSError *)) {
    if (url) {
        char sch[128] = {0};
        char app_path[PATH_MAX] = {0};
        if (extract_custom_scheme((__bridge CFURLRef)url, sch, sizeof(sch), NULL, 0) &&
            find_app_for_url_scheme(sch, app_path, sizeof(app_path), NULL, 0)) {
            CFURLRef appCFURL = CFURLCreateFromFileSystemRepresentation(
                kCFAllocatorDefault, (const UInt8 *)app_path, (CFIndex)strlen(app_path), true);
            char tmp_path[PATH_MAX];
            bool needs = appCFURL && app_url_needs_catarsis(appCFURL, tmp_path, sizeof(tmp_path));
            if (appCFURL) CFRelease(appCFURL);
            if (needs && deliver_url_to_app(app_path, (__bridge CFURLRef)url) == noErr) {
                if (completionHandler) {
                    pid_t pid = find_running_pid_for_app(app_path);
                    id app = nil;
                    Class runningAppCls = objc_getClass("NSRunningApplication");
                    if (runningAppCls && pid > 0) {
                        app = ((id (*)(id, SEL, pid_t))objc_msgSend)(
                            (id)runningAppCls, sel_registerName("runningApplicationWithProcessIdentifier:"), pid);
                    }
                    completionHandler(app, nil);
                }
                return;
            }
        }
    }
    orig_ws_open_url_cfg(self, _cmd, url, config, completionHandler);
}

static os_unfair_lock g_swizzle_lock = OS_UNFAIR_LOCK_INIT;
static bool g_ws_swizzled = false;
static bool g_ls_swizzled = false;
static bool g_is_swizzled = false;

static void catarsis_try_swizzle_objc(void) {
    if (g_ws_swizzled && g_ls_swizzled && g_is_swizzled) return;
    os_unfair_lock_lock(&g_swizzle_lock);
    if (!g_ws_swizzled) {
        Class wsCls = objc_getClass("NSWorkspace");
        if (wsCls) {
            Method m1 = class_getInstanceMethod(wsCls, sel_registerName("URLForApplicationToOpenURL:"));
            if (m1) orig_ws_url_for_app = (void *)method_setImplementation(m1, (IMP)catarsis_ws_url_for_app);
            Method m2 = class_getInstanceMethod(wsCls, sel_registerName("openURL:"));
            if (m2) orig_ws_open_url = (void *)method_setImplementation(m2, (IMP)catarsis_ws_open_url);
            Method m2b = class_getInstanceMethod(wsCls, sel_registerName("launchApplicationAtURL:options:configuration:error:"));
            if (m2b) orig_ws_launch_app_url = (void *)method_setImplementation(m2b, (IMP)catarsis_ws_launch_app_url);
            Method m3 = class_getInstanceMethod(wsCls, sel_registerName("openURLs:withApplicationAtURL:options:configuration:error:"));
            if (m3) orig_ws_open_urls_app_opts = (void *)method_setImplementation(m3, (IMP)catarsis_ws_open_urls_app_opts);
            Method m4 = class_getInstanceMethod(wsCls, sel_registerName("openURL:configuration:completionHandler:"));
            if (m4) orig_ws_open_url_cfg = (void *)method_setImplementation(m4, (IMP)catarsis_ws_open_url_cfg);
            g_ws_swizzled = true;
        }
    }

    if (!g_ls_swizzled) {
        Class lsBinding = objc_getClass("_LSConcreteBinding");
        if (lsBinding) {
            Method m1 = class_getInstanceMethod(lsBinding, sel_registerName("badge"));
            if (m1) orig_ls_badge = (void *)method_setImplementation(m1, (IMP)catarsis_ls_badge);
            Method m2 = class_getInstanceMethod(lsBinding, sel_registerName("applicationHasSupportedFormat"));
            if (m2) orig_ls_supported_fmt = (void *)method_setImplementation(m2, (IMP)catarsis_ls_supported_fmt);
            Method m3 = class_getInstanceMethod(lsBinding, sel_registerName("centerDecoration"));
            if (m3) orig_ls_center_deco = (void *)method_setImplementation(m3, (IMP)catarsis_ls_center_deco);
            g_ls_swizzled = true;
        }
    }

    if (!g_is_swizzled) {
        Class isDeco = objc_getClass("ISIconDecoration");
        Class isIcon = objc_getClass("ISIcon");
        Class isGenReq = objc_getClass("ISGenerationRequest");
        if (isDeco || isIcon || isGenReq) {
            if (isDeco) {
                Method m = class_getInstanceMethod(isDeco, sel_registerName("initWithType:"));
                if (m) orig_is_deco_init_type = (void *)method_setImplementation(m, (IMP)catarsis_is_deco_init_type);
            }
            if (isIcon) {
                Method m = class_getInstanceMethod(isIcon, sel_registerName("iconWithDecorations:"));
                if (m) orig_is_icon_with_decos = (void *)method_setImplementation(m, (IMP)catarsis_is_icon_with_decos);
            }
            if (isGenReq) {
                Method m = class_getInstanceMethod(isGenReq, sel_registerName("setDecorations:"));
                if (m) orig_is_gen_set_decos = (void *)method_setImplementation(m, (IMP)catarsis_is_gen_set_decos);
            }
            g_is_swizzled = true;
        }
    }
    os_unfair_lock_unlock(&g_swizzle_lock);
}

static void catarsis_auto_on_add_image(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    if (!g_ws_swizzled || !g_ls_swizzled || !g_is_swizzled) {
        catarsis_try_swizzle_objc();
    }
}

__attribute__((constructor))
static void catarsis_auto_init(void) {
    catarsis_try_swizzle_objc();
    _dyld_register_func_for_add_image(catarsis_auto_on_add_image);
}
