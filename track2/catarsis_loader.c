// catarsis_loader.c - Track 2 In-Memory Mach-O Loader against macOS 14.6.1 x86_64 DSC
//
// Maps the 7-file macOS 14.6.1 dyld_shared_cache_x86_64 at slide=0 (0x7ff800000000+),
// loads a target x86_64 Mach-O binary into memory, resolves LC_DYLD_INFO_ONLY and
// LC_DYLD_CHAINED_FIXUPS (with recursive LC_REEXPORT_DYLIB lookup), runs initializers,
// and jumps to LC_MAIN.

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach-o/fat.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// Chained fixups structs (for Catalina SDK headers that may omit them)
// ---------------------------------------------------------------------------
#ifndef LC_DYLD_EXPORTS_TRIE
#define LC_DYLD_EXPORTS_TRIE (0x33 | LC_REQ_DYLD)
#endif
#ifndef LC_DYLD_CHAINED_FIXUPS
#define LC_DYLD_CHAINED_FIXUPS (0x34 | LC_REQ_DYLD)
#endif

typedef struct {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
} cf_header_t;

typedef struct {
    uint32_t seg_count;
    uint32_t seg_info_offset[1];
} cf_starts_in_image_t;

typedef struct {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    uint16_t page_start[1];
} cf_starts_in_segment_t;

typedef struct {
    uint32_t lib_ordinal : 8,
             weak_import : 1,
             name_offset : 23;
} cf_import_t;

typedef struct {
    uint32_t lib_ordinal : 8,
             weak_import : 1,
             name_offset : 23;
    int32_t  addend;
} cf_import_addend_t;

typedef struct {
    uint64_t lib_ordinal : 16,
             weak_import : 1,
             reserved    : 15,
             name_offset : 32;
    int64_t  addend;
} cf_import_addend64_t;

// ---------------------------------------------------------------------------
// DSC header & structs
// ---------------------------------------------------------------------------
typedef struct {
    char     magic[16];
    uint32_t mappingOffset;
    uint32_t mappingCount;
    uint32_t imagesOffsetOld;
    uint32_t imagesCountOld;
    uint64_t dyldBaseAddress;
    uint64_t codeSignatureOffset;
    uint64_t codeSignatureSize;
    uint64_t slideInfoOffsetUnused;
    uint64_t slideInfoSizeUnused;
    uint64_t localSymbolsOffset;
    uint64_t localSymbolsSize;
    uint8_t  uuid[16];
    uint64_t cacheType;
    uint32_t branchPoolsOffset;
    uint32_t branchPoolsCount;
    uint64_t dyldInCacheMH;
    uint64_t dyldInCacheEntry;
    uint64_t imagesTextOffset;
    uint64_t imagesTextCount;
    uint64_t patchInfoAddr;
    uint64_t patchInfoSize;
    uint64_t otherImageGroupAddrUnused;
    uint64_t otherImageGroupSizeUnused;
    uint64_t progClosuresAddr;
    uint64_t progClosuresSize;
    uint64_t progClosuresTrieAddr;
    uint64_t progClosuresTrieSize;
    uint32_t platform;
    uint32_t formatFlags;
    uint64_t sharedRegionStart;
    uint64_t sharedRegionSize;
    uint64_t maxSlide;
    uint64_t dylibsImageArrayAddr;
    uint64_t dylibsImageArraySize;
    uint64_t dylibsTrieAddr;
    uint64_t dylibsTrieSize;
    uint64_t otherImageArrayAddr;
    uint64_t otherImageArraySize;
    uint64_t otherTrieAddr;
    uint64_t otherTrieSize;
    uint32_t mappingWithSlideOffset;
    uint32_t mappingWithSlideCount;
    uint64_t dylibsPBLStateArrayAddrUnused;
    uint64_t dylibsPBLSetAddr;
    uint64_t programsPBLSetPoolAddr;
    uint64_t programsPBLSetPoolSize;
    uint64_t programTrieAddr;
    uint32_t programTrieSize;
    uint32_t osVersion;
    uint32_t altPlatform;
    uint32_t altOsVersion;
    uint64_t swiftOptsOffset;
    uint64_t swiftOptsSize;
    uint32_t subCacheArrayOffset;
    uint32_t subCacheArrayCount;
    uint8_t  symbolFileUUID[16];
    uint64_t rosettaReadOnlyAddr;
    uint64_t rosettaReadOnlySize;
    uint64_t rosettaReadWriteAddr;
    uint64_t rosettaReadWriteSize;
    uint32_t imagesOffset;
    uint32_t imagesCount;
} dsc_header_t;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint64_t fileOffset;
    uint32_t maxProt;
    uint32_t initProt;
} dsc_mapping_info_t;

typedef struct {
    uint8_t  uuid[16];
    uint64_t cacheVMOffset;
    char     fileSuffix[32];
} dsc_subcache_entry_t;

typedef struct {
    uint64_t address;
    uint64_t modTime;
    uint64_t inode;
    uint32_t pathFileOffset;
    uint32_t pad;
} dsc_image_info_t;

// Global mapped DSC state
static const uint8_t *g_dsc_base = NULL;
static uint64_t g_dsc_size = 0;
static const void *g_objc_headeropt_ro = NULL;
static const void *g_objc_headeropt_rw = NULL;
static const uint8_t *g_objc_selopt = NULL;
static const dsc_image_info_t *g_dsc_imgs = NULL;
static uint32_t g_dsc_img_count = 0;
static bool g_verbose = false;
static bool g_hybrid_libsystem = true;
static const void *g_target_mh = NULL;
static const char *g_target_path = NULL;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint64_t fileOffset;
    uint64_t slideInfoFileOffset;
    uint64_t slideInfoFileSize;
    uint64_t flags;
    uint32_t maxProt;
    uint32_t initProt;
} dsc_mapping_slide_info_t;

typedef struct {
    uint32_t version;
    uint32_t page_size;
    uint32_t page_starts_offset;
    uint32_t page_starts_count;
    uint32_t page_extras_offset;
    uint32_t page_extras_count;
    uint64_t delta_mask;
    uint64_t value_add;
} dsc_slide_info2_t;

static void apply_slide_info_v2_page(uint8_t *page, uint16_t start_off,
                                     uint64_t delta_mask, uint32_t delta_shift,
                                     uint64_t value_mask, uint64_t value_add) {
    uint8_t *p = page + start_off;
    while (1) {
        uint64_t raw = *(uint64_t *)p;
        uint64_t delta = (raw & delta_mask) >> delta_shift;
        uint64_t val = raw & value_mask;
        if (val != 0) val += value_add;
        *(uint64_t *)p = val;
        if (delta == 0) break;
        p += delta * 4;
    }
}

static void apply_slide_info_v2(int fd, const dsc_mapping_slide_info_t *m) {
    if (m->slideInfoFileSize == 0) return;
    uint8_t *sbuf = (uint8_t *)malloc((size_t)m->slideInfoFileSize);
    if (!sbuf) return;
    if (pread(fd, sbuf, (size_t)m->slideInfoFileSize, (off_t)m->slideInfoFileOffset) != (ssize_t)m->slideInfoFileSize) {
        free(sbuf);
        return;
    }
    const dsc_slide_info2_t *si = (const dsc_slide_info2_t *)sbuf;
    if (si->version != 2) {
        free(sbuf);
        return;
    }
    uint64_t delta_mask = si->delta_mask;
    uint64_t value_mask = ~delta_mask;
    uint32_t delta_shift = (uint32_t)__builtin_ctzll(delta_mask);
    uint64_t value_add = si->value_add;

    // Temporarily make writable if mapping was read-only (__DATA_CONST)
    bool was_ro = !(m->initProt & 2);
    if (was_ro) {
        mprotect((void *)(uintptr_t)m->address, (size_t)m->size, PROT_READ | PROT_WRITE);
    }

    const uint16_t *page_starts = (const uint16_t *)(sbuf + si->page_starts_offset);
    const uint16_t *page_extras = (const uint16_t *)(sbuf + si->page_extras_offset);

    for (uint32_t i = 0; i < si->page_starts_count; i++) {
        uint16_t ps = page_starts[i];
        if (ps == 0xFFFF) continue; // DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE
        uint8_t *page = (uint8_t *)(uintptr_t)(m->address + (uint64_t)i * si->page_size);
        if (ps & 0x8000) { // DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA
            uint16_t idx = ps & 0x3FFF;
            while (1) {
                uint16_t ex = page_extras[idx++];
                uint16_t off = (ex & 0x3FFF) * 4;
                apply_slide_info_v2_page(page, off, delta_mask, delta_shift, value_mask, value_add);
                if (ex & 0x8000) break; // DYLD_CACHE_SLIDE_PAGE_ATTR_END
            }
        } else {
            apply_slide_info_v2_page(page, ps * 4, delta_mask, delta_shift, value_mask, value_add);
        }
    }

    // Leave __DATA_CONST writable so macOS 14 libobjc can fix up __objc_selrefs
    (void)was_ro;
    free(sbuf);
}

static int map_one_cache_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    dsc_header_t hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) { close(fd); return -1; }

    if (hdr.mappingWithSlideCount > 0 && hdr.mappingWithSlideOffset > 0) {
        dsc_mapping_slide_info_t *maps = (dsc_mapping_slide_info_t *)malloc(hdr.mappingWithSlideCount * sizeof(dsc_mapping_slide_info_t));
        if (!maps || pread(fd, maps, hdr.mappingWithSlideCount * sizeof(dsc_mapping_slide_info_t), hdr.mappingWithSlideOffset) !=
                     (ssize_t)(hdr.mappingWithSlideCount * sizeof(dsc_mapping_slide_info_t))) {
            free(maps); close(fd); return -1;
        }
        for (uint32_t i = 0; i < hdr.mappingWithSlideCount; i++) {
            int prot = 0;
            if (maps[i].initProt & 1) prot |= PROT_READ;
            if (maps[i].initProt & 2) prot |= PROT_WRITE;
            if (maps[i].initProt & 4) prot |= PROT_EXEC;
            void *p = mmap((void *)(uintptr_t)maps[i].address, (size_t)maps[i].size,
                           prot, MAP_PRIVATE | MAP_FIXED, fd, (off_t)maps[i].fileOffset);
            if (p == MAP_FAILED) {
                fprintf(stderr, "[loader] mmap 0x%llx failed: %s\n",
                        (unsigned long long)maps[i].address, strerror(errno));
                free(maps); close(fd); return -1;
            }
            apply_slide_info_v2(fd, &maps[i]);
        }
        free(maps);
        close(fd);
        return 0;
    }

    dsc_mapping_info_t *maps = (dsc_mapping_info_t *)malloc(hdr.mappingCount * sizeof(dsc_mapping_info_t));
    if (!maps || pread(fd, maps, hdr.mappingCount * sizeof(dsc_mapping_info_t), hdr.mappingOffset) !=
                 (ssize_t)(hdr.mappingCount * sizeof(dsc_mapping_info_t))) {
        free(maps); close(fd); return -1;
    }
    for (uint32_t i = 0; i < hdr.mappingCount; i++) {
        int prot = 0;
        if (maps[i].initProt & 1) prot |= PROT_READ;
        if (maps[i].initProt & 2) prot |= PROT_WRITE;
        if (maps[i].initProt & 4) prot |= PROT_EXEC;
        void *p = mmap((void *)(uintptr_t)maps[i].address, (size_t)maps[i].size,
                       prot, MAP_PRIVATE | MAP_FIXED, fd, (off_t)maps[i].fileOffset);
        if (p == MAP_FAILED) {
            fprintf(stderr, "[loader] mmap 0x%llx failed: %s\n",
                    (unsigned long long)maps[i].address, strerror(errno));
            free(maps); close(fd); return -1;
        }
    }
    free(maps);
    close(fd);
    return 0;
}

static int map_dsc(const char *main_path) {
    int fd = open(main_path, O_RDONLY);
    if (fd < 0) { perror("open dsc"); return -1; }
    dsc_header_t hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) { close(fd); return -1; }
    if (map_one_cache_file(main_path) != 0) { close(fd); return -1; }
    if (hdr.subCacheArrayCount > 0 && hdr.subCacheArrayOffset > 0) {
        dsc_subcache_entry_t *subs = (dsc_subcache_entry_t *)malloc(hdr.subCacheArrayCount * sizeof(dsc_subcache_entry_t));
        if (subs && pread(fd, subs, hdr.subCacheArrayCount * sizeof(dsc_subcache_entry_t), hdr.subCacheArrayOffset) ==
                    (ssize_t)(hdr.subCacheArrayCount * sizeof(dsc_subcache_entry_t))) {
            for (uint32_t i = 0; i < hdr.subCacheArrayCount; i++) {
                char sub_path[PATH_MAX];
                snprintf(sub_path, sizeof(sub_path), "%s%s", main_path, subs[i].fileSuffix);
                if (map_one_cache_file(sub_path) != 0) { free(subs); close(fd); return -1; }
            }
        }
        free(subs);
    }
    close(fd);
    g_dsc_base = (const uint8_t *)(uintptr_t)hdr.sharedRegionStart;
    g_dsc_size = hdr.sharedRegionSize;
    uint32_t img_off = hdr.imagesOffset ? hdr.imagesOffset : hdr.imagesOffsetOld;
    g_dsc_img_count = hdr.imagesCount ? hdr.imagesCount : hdr.imagesCountOld;
    g_dsc_imgs = (const dsc_image_info_t *)(g_dsc_base + img_off);

    // Parse macOS 14 ObjCOptimizationHeader (offset 0x1d0 in dyld_cache_header)
    uint64_t objc_opts_off = *(const uint64_t *)(g_dsc_base + 0x1d0);
    uint64_t objc_opts_size = *(const uint64_t *)(g_dsc_base + 0x1d8);
    if (objc_opts_off && objc_opts_size >= 32) {
        const uint8_t *opt = g_dsc_base + objc_opts_off;
        uint32_t ver = *(const uint32_t *)opt;
        uint64_t ro_off = *(const uint64_t *)(opt + 8);
        uint64_t rw_off = *(const uint64_t *)(opt + 16);
        uint64_t sel_off = *(const uint64_t *)(opt + 24);
        if (ro_off) g_objc_headeropt_ro = g_dsc_base + ro_off;
        if (rw_off) g_objc_headeropt_rw = g_dsc_base + rw_off;
        if (sel_off) g_objc_selopt = g_dsc_base + sel_off;
        if (g_verbose) {
            fprintf(stderr, "[loader] objc_opt v%u: headeropt_ro=%p headeropt_rw=%p selopt=%p\n",
                    ver, g_objc_headeropt_ro, g_objc_headeropt_rw, (const void *)g_objc_selopt);
        }
    }
    return 0;
}

static const struct mach_header_64 *dsc_find_image(const char *path) {
    if (!path) return NULL;
    for (uint32_t i = 0; i < g_dsc_img_count; i++) {
        const char *ipath = (const char *)(g_dsc_base + g_dsc_imgs[i].pathFileOffset);
        if (strcmp(ipath, path) == 0) {
            return (const struct mach_header_64 *)(uintptr_t)g_dsc_imgs[i].address;
        }
    }
    return NULL;
}

static uint64_t read_uleb128(const uint8_t **p, const uint8_t *end) {
    uint64_t result = 0;
    int bit = 0;
    while (*p < end) {
        uint8_t b = *(*p)++;
        result |= (uint64_t)(b & 0x7f) << bit;
        if ((b & 0x80) == 0) break;
        bit += 7;
    }
    return result;
}

static int64_t read_sleb128(const uint8_t **p, const uint8_t *end) {
    int64_t result = 0;
    int bit = 0;
    uint8_t b = 0;
    while (*p < end) {
        b = *(*p)++;
        result |= (int64_t)(b & 0x7f) << bit;
        bit += 7;
        if ((b & 0x80) == 0) break;
    }
    if (bit < 64 && (b & 0x40)) {
        result |= -(1LL << bit);
    }
    return result;
}

static void *dsc_find_export(const struct mach_header_64 *mh, const char *sym_name, int depth) {
    if (!mh || !sym_name || depth > 8) return NULL;

    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    uint32_t trie_off = 0, trie_size = 0;
    uint64_t linkedit_vm = 0, linkedit_foff = 0, text_vm = 0;
    const char *deps[256];
    int ndep = 0;
    const char *reexports[64];
    int nreexp = 0;

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) text_vm = seg->vmaddr;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                linkedit_vm = seg->vmaddr;
                linkedit_foff = seg->fileoff;
            }
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            const struct linkedit_data_command *led = (const struct linkedit_data_command *)lc;
            trie_off = led->dataoff;
            trie_size = led->datasize;
        } else if (lc->cmd == LC_DYLD_INFO_ONLY || lc->cmd == LC_DYLD_INFO) {
            const struct dyld_info_command *di = (const struct dyld_info_command *)lc;
            trie_off = di->export_off;
            trie_size = di->export_size;
        } else if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
                   lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            const char *name = (const char *)lc_ptr + dc->dylib.name.offset;
            if (ndep < 256) deps[ndep++] = name;
            if (lc->cmd == LC_REEXPORT_DYLIB && nreexp < 64) {
                reexports[nreexp++] = name;
            }
        }
        lc_ptr += lc->cmdsize;
    }

    if (trie_off && trie_size && linkedit_vm) {
        const uint8_t *start = (const uint8_t *)(uintptr_t)(linkedit_vm + (trie_off - linkedit_foff));
        const uint8_t *end = start + trie_size;
        const uint8_t *p = start;
        const char *s = sym_name;

        while (p < end) {
            uint64_t term_size = read_uleb128(&p, end);
            if (*s == '\0' && term_size != 0) {
                const uint8_t *t = p;
                const uint8_t *tend = p + term_size;
                uint64_t flags = read_uleb128(&t, tend);
                if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
                    uint64_t ord = read_uleb128(&t, tend);
                    const char *import_name = (t < tend && *t != '\0') ? (const char *)t : sym_name;
                    if (ord >= 1 && ord <= (uint64_t)ndep) {
                        const struct mach_header_64 *dmh = dsc_find_image(deps[ord - 1]);
                        return dsc_find_export(dmh, import_name, depth + 1);
                    }
                    return NULL;
                } else if (flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) {
                    uint64_t stub_off = read_uleb128(&t, tend);
                    return (void *)(uintptr_t)(text_vm + stub_off);
                } else {
                    uint64_t off = read_uleb128(&t, tend);
                    return (void *)(uintptr_t)(text_vm + off);
                }
            }
            p += term_size;
            if (p >= end) break;
            uint8_t child_count = *p++;
            int matched = 0;
            for (uint8_t c = 0; c < child_count && p < end; c++) {
                const char *edge = (const char *)p;
                size_t elen = strlen(edge);
                p += elen + 1;
                uint64_t child_off = read_uleb128(&p, end);
                if (strncmp(s, edge, elen) == 0) {
                    s += elen;
                    p = start + child_off;
                    matched = 1;
                    break;
                }
            }
            if (!matched) break;
        }
    }

    // Also search LC_REEXPORT_DYLIB children
    for (int i = 0; i < nreexp; i++) {
        const struct mach_header_64 *rmh = dsc_find_image(reexports[i]);
        void *res = dsc_find_export(rmh, sym_name, depth + 1);
        if (res) return res;
    }
    return NULL;
}

static bool is_host_system_lib(const char *path) {
    if (!path) return false;
    return (strcmp(path, "/usr/lib/libSystem.B.dylib") == 0 ||
            strncmp(path, "/usr/lib/system/", 16) == 0);
}

static void *resolve_symbol(const char *lib_path, const char *sym_name, bool weak) {
    // Strip leading '_' for host dlsym
    const char *dlsym_name = (sym_name[0] == '_') ? sym_name + 1 : sym_name;

    if (g_hybrid_libsystem && is_host_system_lib(lib_path)) {
        void *host_sym = dlsym(RTLD_DEFAULT, dlsym_name);
        if (host_sym) return host_sym;
    }

    const struct mach_header_64 *mh = dsc_find_image(lib_path);
    if (mh) {
        void *sym = dsc_find_export(mh, sym_name, 0);
        if (sym) return sym;
    }

    // Fallback to host RTLD_DEFAULT (e.g. Catalina libraries)
    void *host_sym = dlsym(RTLD_DEFAULT, dlsym_name);
    if (host_sym) return host_sym;

    if (!weak) {
        fprintf(stderr, "[loader] WARNING: unresolved symbol %s (from %s)\n",
                sym_name, lib_path ? lib_path : "(flat)");
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Load & bind target x86_64 Mach-O executable
// ---------------------------------------------------------------------------
typedef struct {
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t initprot;
    char segname[17];
} loaded_seg_t;

static int g_app_argc_storage = 0;
static char **g_app_argv_storage = NULL;
static char **g_app_envp_storage = NULL;

static int *catarsis_NSGetArgc(void) { return &g_app_argc_storage; }
static char ***catarsis_NSGetArgv(void) { return &g_app_argv_storage; }
static char ***catarsis_NSGetEnviron(void) { return &g_app_envp_storage; }

static uint8_t *g_trampoline_page = NULL;
static size_t g_trampoline_off = 0;

static void patch_x64_jump(void *target, void *dest) {
    if (!target || !dest) return;
    uintptr_t page = (uintptr_t)target & ~(uintptr_t)0xFFF;
    size_t len = (((uintptr_t)target + 16) - page + 0xFFF) & ~(size_t)0xFFF;
    if (mprotect((void *)page, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        fprintf(stderr, "[loader] WARNING: mprotect(%p) failed: %s\n", (void *)page, strerror(errno));
        return;
    }
    // Use a 5-byte near jmp (e9 rel32) via a trampoline island at 0x7ff7ffff0000
    // so we never clobber tiny (<12 byte) neighboring functions!
    if (!g_trampoline_page) {
        void *isl = mmap((void *)0x7ff7ffff0000ULL, 0x4000,
                         PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        if (isl != MAP_FAILED) g_trampoline_page = (uint8_t *)isl;
    }
    if (g_trampoline_page && g_trampoline_off + 16 <= 0x4000) {
        uint8_t *slot = g_trampoline_page + g_trampoline_off;
        int64_t rel = (int64_t)((uintptr_t)slot - ((uintptr_t)target + 5));
        if (rel >= INT32_MIN && rel <= INT32_MAX) {
            g_trampoline_off += 16;
            // Island slot: movabs $dest, %rax ; jmp *%rax
            slot[0] = 0x48; slot[1] = 0xB8;
            memcpy(slot + 2, &dest, 8);
            slot[10] = 0xFF; slot[11] = 0xE0;
            // 5-byte rel32 jump at target
            uint8_t *p = (uint8_t *)target;
            int32_t rel32 = (int32_t)rel;
            p[0] = 0xE9;
            memcpy(p + 1, &rel32, 4);
            return;
        }
    }
    // Fallback: 12-byte movabs + jmp
    uint8_t *p = (uint8_t *)target;
    p[0] = 0x48; p[1] = 0xB8;
    memcpy(p + 2, &dest, 8);
    p[10] = 0xFF; p[11] = 0xE0;
}

typedef struct { long once; void *ptr; } catarsis_alloc_once_t;
static void *catarsis_os_alloc_once(catarsis_alloc_once_t *slot, size_t sz, void (*init)(void *)) {
    if (!slot) return NULL;
    if (slot->once != -1L) {
        void *p = calloc(1, sz);
        slot->ptr = p;
        if (init && p) init(p);
        slot->once = -1L;
    }
    return slot->ptr;
}

static void *catarsis_zone_malloc(void *z, size_t s) { (void)z; return malloc(s); }
static void *catarsis_zone_calloc(void *z, size_t n, size_t s) { (void)z; return calloc(n, s); }
static void *catarsis_zone_realloc(void *z, void *p, size_t s) { (void)z; return realloc(p, s); }
static void catarsis_zone_free(void *z, void *p) { (void)z; free(p); }
static void *catarsis_zone_memalign(void *z, size_t a, size_t s) { (void)z; void *p = NULL; return (posix_memalign(&p, a < sizeof(void*) ? sizeof(void*) : a, s) == 0) ? p : NULL; }
static void *catarsis_malloc_type_malloc(size_t size, uint64_t type_id) { (void)type_id; return malloc(size); }
static void *catarsis_malloc_type_calloc(size_t count, size_t size, uint64_t type_id) { (void)type_id; return calloc(count, size); }
static void *catarsis_malloc_type_realloc(void *ptr, size_t size, uint64_t type_id) { (void)type_id; return realloc(ptr, size); }
static void *catarsis_malloc_type_zone_malloc(void *zone, size_t size, uint64_t type_id) { (void)zone; (void)type_id; return malloc(size); }
static void *catarsis_malloc_type_zone_calloc(void *zone, size_t count, size_t size, uint64_t type_id) { (void)zone; (void)type_id; return calloc(count, size); }
static void *catarsis_malloc_zone_malloc_with_options_np(void *zone, size_t align, size_t size, uint64_t opts) {
    (void)zone;
    if (opts & 1) { // MALLOC_NP_OPTION_CLEAR / zeroed
        void *p = NULL;
        if (align > sizeof(void *) && posix_memalign(&p, align, size) == 0) { memset(p, 0, size); return p; }
        return calloc(1, size);
    }
    if (align > sizeof(void *)) {
        void *p = NULL;
        if (posix_memalign(&p, align, size) == 0) return p;
    }
    return malloc(size);
}
static void catarsis_set_errno(int e) { errno = e; }
static int *catarsis_get_errno_ptr(void) { return &errno; }
static const char *catarsis_getprogname(void) {
    if (!g_target_path) return "catarsis";
    const char *s = strrchr(g_target_path, '/');
    return s ? s + 1 : g_target_path;
}
static const struct segment_command_64 *catarsis_getsegbyname(const char *segname) {
    if (!g_target_mh || !segname) return NULL;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)g_target_mh;
    const uint8_t *p = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
            if (strncmp(sc->segname, segname, 16) == 0) return sc;
        }
        p += lc->cmdsize;
    }
    return NULL;
}
static const struct section_64 *catarsis_getsectbyname(const char *segname, const char *sectname) {
    if (!g_target_mh || !segname || !sectname) return NULL;
    return getsectbynamefromheader_64((const struct mach_header_64 *)g_target_mh, segname, sectname);
}
static const uint8_t *catarsis_getsectdata(const char *seg, const char *sect, unsigned long *size) {
    if (!g_target_mh || !seg || !sect) { if (size) *size = 0; return NULL; }
    return getsectiondata((const struct mach_header_64 *)g_target_mh, seg, sect, size);
}
static int catarsis_ret_zero(void) { return 0; }
static int catarsis_ret_epipe(void) { return EPIPE; }
static bool catarsis_ret_true(void) { return true; }
static bool catarsis_ret_false(void) { return false; }
static void *catarsis_ret_null(void) { return NULL; }
static uint32_t catarsis_ret_macos_platform(void) { return 1; } // PLATFORM_MACOS
static uint32_t catarsis_ret_sdk_ver(void) { return 0x000E0600; } // macOS 14.6.0
static void *catarsis_foreign_dlsym(void *handle, const char *symbol) {
    if (!symbol) return NULL;
    if (strcmp(symbol, "malloc_zone_malloc") == 0) return (void *)catarsis_zone_malloc;
    if (strcmp(symbol, "malloc_zone_calloc") == 0) return (void *)catarsis_zone_calloc;
    if (strcmp(symbol, "malloc_zone_realloc") == 0) return (void *)catarsis_zone_realloc;
    if (strcmp(symbol, "malloc_zone_free") == 0) return (void *)catarsis_zone_free;
    if (strcmp(symbol, "malloc_zone_memalign") == 0) return (void *)catarsis_zone_memalign;
    // Check host RTLD_DEFAULT first for RTLD_DEFAULT/RTLD_NEXT/RTLD_SELF
    void *h = dlsym(RTLD_DEFAULT, symbol);
    if (h) return h;
    (void)handle;
    return NULL;
}

static void *catarsis_foreign_dlopen(const char *path, int mode) {
    if (!path) return RTLD_DEFAULT;
    // If the requested library is in our mapped macOS 14 DSC, return its mach_header as a non-NULL handle
    const struct mach_header_64 *mh = dsc_find_image(path);
    if (mh) return (void *)mh;
    return dlopen(path, mode);
}

static int catarsis_NSGetExecutablePath(char *buf, uint32_t *bufsize) {
    if (!bufsize || !g_target_path) return -1;
    uint32_t need = (uint32_t)strlen(g_target_path) + 1;
    if (!buf || *bufsize < need) {
        *bufsize = need;
        return -1;
    }
    memcpy(buf, g_target_path, need);
    return 0;
}

typedef struct {
    const struct mach_header *mh;
    const void *dwarf_section;
    uintptr_t dwarf_section_length;
    const void *compact_unwind_section;
    uintptr_t compact_unwind_section_length;
} catarsis_unwind_sections_t;

static const void *catarsis_dyld_image_header_containing_address(const void *addr);
static bool catarsis_dyld_find_unwind_sections(const void *addr, catarsis_unwind_sections_t *info) {
    if (!info) return false;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)catarsis_dyld_image_header_containing_address(addr);
    if (!mh) return false;
    info->mh = (const struct mach_header *)mh;
    unsigned long sz = 0;
    info->dwarf_section = getsectiondata(mh, "__TEXT", "__eh_frame", &sz);
    info->dwarf_section_length = sz;
    sz = 0;
    info->compact_unwind_section = getsectiondata(mh, "__TEXT", "__unwind_info", &sz);
    info->compact_unwind_section_length = sz;
    return true;
}

static uint32_t catarsis_dyld_image_count(void) { return 1; }
static const void *catarsis_dyld_get_image_header(uint32_t idx) { return (idx == 0) ? g_target_mh : NULL; }
static const char *catarsis_dyld_get_image_name(uint32_t idx) { return (idx == 0) ? g_target_path : NULL; }
static const void *catarsis_dyld_get_prog_image_header(void) { return g_target_mh; }
static const char *catarsis_dyld_image_path_containing_address(const void *addr) {
    uintptr_t a = (uintptr_t)addr;
    if (g_target_mh && a >= (uintptr_t)g_target_mh && a < (uintptr_t)g_target_mh + 0x1000000) {
        return g_target_path;
    }
    const char *best_path = NULL;
    uint64_t best_addr = 0;
    for (uint32_t i = 0; i < g_dsc_img_count; i++) {
        uint64_t img_addr = g_dsc_imgs[i].address;
        if (img_addr <= a && img_addr > best_addr) {
            best_addr = img_addr;
            best_path = (const char *)(g_dsc_base + g_dsc_imgs[i].pathFileOffset);
        }
    }
    return best_path;
}

static const void *catarsis_dyld_image_header_containing_address(const void *addr) {
    uintptr_t a = (uintptr_t)addr;
    if (g_target_mh && a >= (uintptr_t)g_target_mh && a < (uintptr_t)g_target_mh + 0x1000000) {
        return g_target_mh;
    }
    uint64_t best_addr = 0;
    for (uint32_t i = 0; i < g_dsc_img_count; i++) {
        uint64_t img_addr = g_dsc_imgs[i].address;
        if (img_addr <= a && img_addr > best_addr) {
            best_addr = img_addr;
        }
    }
    return (const void *)(uintptr_t)best_addr;
}

typedef struct { const void *ptr; size_t size; } dyld_section_result_t;
static dyld_section_result_t catarsis_dyld_lookup_section_info(const struct mach_header *mh, void *handle, uint32_t kind) {
    (void)handle;
    dyld_section_result_t r = { NULL, 0 };
    if (!mh) return r;
    static const char *const sect_names[] = {
        "__swift5_protos",    // 0
        "__swift5_proto",     // 1
        "__swift5_types",     // 2
        "__swift5_replace",   // 3
        "__swift5_replace2",  // 4
        "__swift5_ac_funcs",  // 5
        "__objc_imageinfo",   // 6
        "__objc_selrefs",     // 7
        "__objc_msgrefs",     // 8
        "__objc_classrefs",   // 9
        "__objc_superrefs",   // 10
        "__objc_protorefs",   // 11
        "__objc_classlist",   // 12
        "__objc_nlclslist",   // 13
        "__objc_stublist",    // 14
        "__objc_catlist",     // 15
        "__objc_catlist2",    // 16
        "__objc_nlcatlist",   // 17
        "__objc_protolist",   // 18
        "__objc_fork_ok",     // 19
        "__objc_rawisa",      // 20
    };
    static uint32_t seen_kinds = 0;
    if (g_verbose && kind < 32 && !(seen_kinds & (1u << kind))) {
        seen_kinds |= (1u << kind);
        fprintf(stderr, "[loader] lookup_section_info kind=%u -> %s\n", kind,
                kind < sizeof(sect_names)/sizeof(sect_names[0]) ? sect_names[kind] : "OUT_OF_RANGE");
    }
    if (kind >= sizeof(sect_names) / sizeof(sect_names[0])) return r;
    const char *sec = sect_names[kind];
    unsigned long sz = 0;
    const char *segs[] = { "__DATA_CONST", "__DATA", "__TEXT", "__DATA_DIRTY", NULL };
    for (int i = 0; segs[i]; i++) {
        uint8_t *p = getsectiondata((const struct mach_header_64 *)mh, segs[i], sec, &sz);
        if (p && sz) {
            r.ptr = p;
            r.size = sz;
            return r;
        }
    }
    return r;
}
static uint64_t objc_lookup8(const uint8_t *k, size_t length, uint64_t level) {
    uint64_t a = level, b = level, c = 0x9e3779b97f4a7c13ULL;
    size_t len = length;
    #define MIX64(a, b, c) do { \
        a -= b; a -= c; a ^= (c >> 43); \
        b -= c; b -= a; b ^= (a << 9);  \
        c -= a; c -= b; c ^= (b >> 8);  \
        a -= b; a -= c; a ^= (c >> 38); \
        b -= c; b -= a; b ^= (a << 23); \
        c -= a; c -= b; c ^= (b >> 5);  \
        a -= b; a -= c; a ^= (c >> 35); \
        b -= c; b -= a; b ^= (a << 49); \
        c -= a; c -= b; c ^= (b >> 11); \
        a -= b; a -= c; a ^= (c >> 12); \
        b -= c; b -= a; b ^= (a << 18); \
        c -= a; c -= b; c ^= (b >> 22); \
    } while (0)
    while (len >= 24) {
        uint64_t w0, w1, w2;
        memcpy(&w0, k, 8); memcpy(&w1, k + 8, 8); memcpy(&w2, k + 16, 8);
        a += w0; b += w1; c += w2;
        MIX64(a, b, c);
        k += 24; len -= 24;
    }
    c += length;
    if (len > 0) {
        uint8_t pad[24] = {0};
        memcpy(pad, k, len);
        uint64_t w0, w1, w2;
        memcpy(&w0, pad, 8); memcpy(&w1, pad + 8, 8); memcpy(&w2, pad + 16, 8);
        a += w0; b += w1; c += (w2 << 8);
    }
    MIX64(a, b, c);
    #undef MIX64
    return c;
}

static const char *catarsis_dyld_get_objc_selector(const char *selName) {
    if (!selName || !g_objc_selopt) return NULL;
    uint32_t cap = *(const uint32_t *)(g_objc_selopt + 4);
    uint32_t shift = *(const uint32_t *)(g_objc_selopt + 12);
    uint32_t mask = *(const uint32_t *)(g_objc_selopt + 16);
    uint64_t salt = *(const uint64_t *)(g_objc_selopt + 24);
    const uint32_t *scramble = (const uint32_t *)(g_objc_selopt + 32);
    const uint8_t *tab = g_objc_selopt + 32 + 1024;
    const int32_t *offsets = (const int32_t *)(tab + (mask + 1) + cap);

    size_t len = strlen(selName);
    uint64_t h = objc_lookup8((const uint8_t *)selName, len, salt);
    uint32_t idx = (uint32_t)((h >> shift) ^ scramble[tab[h & mask]]);
    if (idx >= cap) return NULL;
    int32_t off = offsets[idx];
    if (off == 0) return NULL;
    const char *candidate = (const char *)(g_objc_selopt + (int64_t)off);
    if (strcmp(candidate, selName) == 0) return candidate;
    return NULL;
}

static const void *catarsis_dyld_objc_header_opt_ro(void) { return g_objc_headeropt_ro; }
static const void *catarsis_dyld_objc_header_opt_rw(void) { return g_objc_headeropt_rw; }
static const void *catarsis_dyld_get_shared_cache_range(size_t *length) {
    if (length) *length = (size_t)g_dsc_size;
    return (const void *)g_dsc_base;
}

static bool catarsis_dyld_is_memory_immutable(const void *addr, size_t length) {
    (void)length;
    uintptr_t a = (uintptr_t)addr;
    uintptr_t b = (uintptr_t)g_dsc_base;
    return (a >= b && a < b + g_dsc_size);
}

typedef struct {
    const struct mach_header *mh;   // 0x00
    const char *path;               // 0x08
    const char *path_or_sec;        // 0x10
    uint64_t dyldFlags;             // 0x18
} dyld_objc_mapped_info_t;          // 32 bytes (version=3 stride = 1<<5)

typedef struct {
    uintptr_t version;
    void (*mapped)(uint32_t count, const dyld_objc_mapped_info_t info[]);
    void (*init)(const dyld_objc_mapped_info_t *info);
    void (*unmapped)(const char *path, const struct mach_header *mh);
} dyld_objc_callbacks_v3_t;

static void (*g_objc_load_images)(const dyld_objc_mapped_info_t *info) = NULL;
static dyld_objc_mapped_info_t g_mapped_infos[32];
static uint32_t g_mapped_count = 0;

static void catarsis_dyld_objc_register_callbacks(const dyld_objc_callbacks_v3_t *cb) {
    if (!cb || !cb->mapped) return;
    g_objc_load_images = cb->init;
    if (g_verbose) {
        fprintf(stderr, "[loader] _dyld_objc_register_callbacks(version=%lu, mapped=%p, init=%p)\n",
                (unsigned long)cb->version, (void *)cb->mapped, (void *)cb->init);
    }
    // Notify macOS 14 libobjc of core DSC images + target executable
    const char *core_imgs[] = {
        "/usr/lib/libobjc.A.dylib",
        "/usr/lib/system/libsystem_blocks.dylib",
        "/usr/lib/system/libdispatch.dylib",
        "/usr/lib/system/libxpc.dylib",
        "/usr/lib/system/libsystem_trace.dylib",
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
        "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
        "/System/Library/Frameworks/Security.framework/Versions/A/Security",
        "/usr/lib/swift/libswiftCore.dylib",
        "/usr/lib/swift/libswiftObjectiveC.dylib",
        "/usr/lib/swift/libswiftCoreFoundation.dylib",
        "/usr/lib/swift/libswiftDarwin.dylib",
        "/usr/lib/swift/libswiftDispatch.dylib",
        "/usr/lib/swift/libswiftXPC.dylib",
        "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore",
        NULL
    };
    dyld_objc_mapped_info_t infos[32];
    uint32_t cnt = 0;
    for (int i = 0; core_imgs[i] && cnt < 30; i++) {
        const struct mach_header_64 *mh = dsc_find_image(core_imgs[i]);
        if (mh) {
            infos[cnt].mh = (const struct mach_header *)mh;
            infos[cnt].path = core_imgs[i];
            infos[cnt].path_or_sec = NULL;
            infos[cnt].dyldFlags = 0;
            cnt++;
        }
    }
    if (g_target_mh && g_target_path) {
        infos[cnt].mh = (const struct mach_header *)g_target_mh;
        infos[cnt].path = g_target_path;
        infos[cnt].path_or_sec = NULL;
        infos[cnt].dyldFlags = 0;
        cnt++;
    }
    g_mapped_count = cnt;
    memcpy(g_mapped_infos, infos, cnt * sizeof(dyld_objc_mapped_info_t));
    cb->mapped(cnt, infos);
}

static void run_image_initializers(const struct mach_header_64 *mh, const char *name) {
    if (!mh) return;
    unsigned long sz = 0;
    uint64_t *inits = (uint64_t *)getsectiondata(mh, "__DATA_CONST", "__mod_init_func", &sz);
    if (!inits) inits = (uint64_t *)getsectiondata(mh, "__DATA", "__mod_init_func", &sz);
    if (inits && sz) {
        size_t n = sz / sizeof(uint64_t);
        if (g_verbose) fprintf(stderr, "[loader] running %zu __mod_init_func initializers for %s\n", n, name);
        for (size_t i = 0; i < n; i++) {
            typedef void (*init_fn_t)(void);
            init_fn_t fn = (init_fn_t)(uintptr_t)inits[i];
            if (fn) fn();
        }
        return;
    }
    uint32_t *offs = (uint32_t *)getsectiondata(mh, "__TEXT", "__init_offsets", &sz);
    if (offs && sz) {
        size_t n = sz / sizeof(uint32_t);
        if (g_verbose) fprintf(stderr, "[loader] running %zu __init_offsets initializers for %s\n", n, name);
        for (size_t i = 0; i < n; i++) {
            typedef void (*init_fn_t)(void);
            init_fn_t fn = (init_fn_t)((uintptr_t)mh + offs[i]);
            fn();
        }
    }
}

static void bridge_foreign_crt_to_host(int app_argc, char **app_argv, char **envp) {
    g_app_argc_storage = app_argc;
    g_app_argv_storage = app_argv;
    g_app_envp_storage = envp;

    // Patch macOS 14 libsystem_c _NSGetArgc/_NSGetArgv/_NSGetEnviron + stdio -> host Catalina
    const struct mach_header_64 *libc_mh = dsc_find_image("/usr/lib/system/libsystem_c.dylib");
    if (libc_mh) {
        patch_x64_jump(dsc_find_export(libc_mh, "__NSGetArgc", 0), (void *)catarsis_NSGetArgc);
        patch_x64_jump(dsc_find_export(libc_mh, "__NSGetArgv", 0), (void *)catarsis_NSGetArgv);
        patch_x64_jump(dsc_find_export(libc_mh, "__NSGetEnviron", 0), (void *)catarsis_NSGetEnviron);
        const char *csyms[] = {
            "_printf", "_fprintf", "_vfprintf", "_vprintf", "_sprintf", "_snprintf",
            "_vsnprintf", "_vasprintf", "_asprintf", "_puts", "_fputs", "_putchar",
            "_fwrite", "_fread", "_fflush", "_fopen", "_fclose", "_getenv", "_exit",
            "__exit", "_abort", "_strerror", "_syslog", "_vsyslog",
            "_getprogname", "_setprogname", "_atexit",
            NULL
        };
        for (int i = 0; csyms[i]; i++) {
            void *f_sym = dsc_find_export(libc_mh, csyms[i], 0);
            void *h_sym = dlsym(RTLD_DEFAULT, csyms[i] + 1);
            if (f_sym && h_sym) patch_x64_jump(f_sym, h_sym);
        }
        void *f_gp = dsc_find_export(libc_mh, "_getprogname", 0);
        if (g_verbose) fprintf(stderr, "[loader] f_gp=%p\n", f_gp);
        if (!f_gp) f_gp = (void *)0x7ff8002f0f9cULL;
        patch_x64_jump(f_gp, (void *)catarsis_getprogname);
        // Also redirect foreign __stderrp / __stdoutp / __stdinp pointers to host FILE*
        const char *fptrs[] = { "___stderrp", "___stdoutp", "___stdinp", NULL };
        for (int i = 0; fptrs[i]; i++) {
            void **f_fp = (void **)dsc_find_export(libc_mh, fptrs[i], 0);
            void **h_fp = (void **)dlsym(RTLD_DEFAULT, fptrs[i] + 1);
            if (f_fp && h_fp) *f_fp = *h_fp;
        }
    }

    // Bridge macOS 14 libsystem_platform locks -> Catalina's native libsystem_platform
    const struct mach_header_64 *plat_mh = dsc_find_image("/usr/lib/system/libsystem_platform.dylib");
    if (plat_mh) {
        const char *plsyms[] = {
            "_os_unfair_lock_lock", "_os_unfair_lock_unlock", "_os_unfair_lock_trylock",
            "_os_unfair_lock_assert_owner", "_os_unfair_lock_assert_not_owner",
            NULL
        };
        for (int i = 0; plsyms[i]; i++) {
            void *f_sym = dsc_find_export(plat_mh, plsyms[i], 0);
            void *h_sym = dlsym(RTLD_DEFAULT, plsyms[i] + 1);
            if (f_sym && h_sym) patch_x64_jump(f_sym, h_sym);
        }
        patch_x64_jump(dsc_find_export(plat_mh, "__os_alloc_once", 0), (void *)catarsis_os_alloc_once);
    }

    // Bridge macOS 14 libsystem_malloc -> Catalina's already-initialized native allocator
    const struct mach_header_64 *malloc_mh = dsc_find_image("/usr/lib/system/libsystem_malloc.dylib");
    if (malloc_mh) {
        const char *msyms[] = {
            "_malloc", "_free", "_calloc", "_realloc", "_valloc",
            "_posix_memalign", "_malloc_size", "_malloc_good_size",
            "_malloc_default_zone", "_malloc_create_zone", "_malloc_destroy_zone",
            "_malloc_zone_from_ptr", "_malloc_set_zone_name", "_malloc_default_purgeable_zone",
            NULL
        };
        for (int i = 0; msyms[i]; i++) {
            void *f_sym = dsc_find_export(malloc_mh, msyms[i], 0);
            void *h_sym = dlsym(RTLD_DEFAULT, msyms[i] + 1);
            if (f_sym && h_sym) patch_x64_jump(f_sym, h_sym);
        }
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_register", 0), (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_malloc", 0), (void *)catarsis_zone_malloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_calloc", 0), (void *)catarsis_zone_calloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_realloc", 0), (void *)catarsis_zone_realloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_free", 0), (void *)catarsis_zone_free);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_memalign", 0), (void *)catarsis_zone_memalign);
        // macOS 14 typed-malloc / options APIs (absent on Catalina)
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_type_malloc", 0), (void *)catarsis_malloc_type_malloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_type_calloc", 0), (void *)catarsis_malloc_type_calloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_type_realloc", 0), (void *)catarsis_malloc_type_realloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_type_zone_malloc", 0), (void *)catarsis_malloc_type_zone_malloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_type_zone_calloc", 0), (void *)catarsis_malloc_type_zone_calloc);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_zone_malloc_with_options_np", 0), (void *)catarsis_malloc_zone_malloc_with_options_np);
        patch_x64_jump(dsc_find_export(malloc_mh, "_malloc_type_zone_malloc_with_options_np", 0), (void *)catarsis_malloc_zone_malloc_with_options_np);
    }

    // Bridge macOS 14 libsystem_pthread -> Catalina's already-initialized native pthread
    const struct mach_header_64 *pthread_mh = dsc_find_image("/usr/lib/system/libsystem_pthread.dylib");
    if (pthread_mh) {
        const char *psyms[] = {
            "_pthread_mutex_lock", "_pthread_mutex_unlock", "_pthread_mutex_init",
            "_pthread_mutex_destroy", "_pthread_rwlock_rdlock", "_pthread_rwlock_wrlock",
            "_pthread_rwlock_unlock", "_pthread_key_create", "_pthread_getspecific",
            "_pthread_setspecific", "_pthread_once", "_pthread_self", "_pthread_main_np",
            NULL
        };
        for (int i = 0; psyms[i]; i++) {
            void *f_sym = dsc_find_export(pthread_mh, psyms[i], 0);
            void *h_sym = dlsym(RTLD_DEFAULT, psyms[i] + 1);
            if (f_sym && h_sym) patch_x64_jump(f_sym, h_sym);
        }
    }

    // Bridge macOS 14 libsystem_kernel globals & XNU 19.6.0 syscall shims
    const struct mach_header_64 *kern_mh = dsc_find_image("/usr/lib/system/libsystem_kernel.dylib");
    if (kern_mh) {
        mach_port_t *f_task_self = (mach_port_t *)dsc_find_export(kern_mh, "_mach_task_self_", 0);
        if (f_task_self) *f_task_self = mach_task_self();
        mach_port_t *f_boot_port = (mach_port_t *)dsc_find_export(kern_mh, "_bootstrap_port", 0);
        if (f_boot_port) *f_boot_port = bootstrap_port;
        // Bridge macOS 14 libmacho _getsegbyname / _getsectbyname -> target executable header
        const struct mach_header_64 *macho_mh = dsc_find_image("/usr/lib/system/libmacho.dylib");
        if (macho_mh) {
            patch_x64_jump(dsc_find_export(macho_mh, "_getsegbyname", 0), (void *)catarsis_getsegbyname);
            patch_x64_jump(dsc_find_export(macho_mh, "_getsectbyname", 0), (void *)catarsis_getsectbyname);
            patch_x64_jump(dsc_find_export(macho_mh, "_getsectdata", 0), (void *)catarsis_getsectdata);
            patch_x64_jump(dsc_find_export(macho_mh, "_getsectbynamefromheader_64", 0),
                           dlsym(RTLD_DEFAULT, "getsectbynamefromheader_64"));
            patch_x64_jump(dsc_find_export(macho_mh, "_getsectiondata", 0),
                           dlsym(RTLD_DEFAULT, "getsectiondata"));
        }

        // Bridge macOS 14 libsystem_notify -> host Catalina libsystem_notify
        const struct mach_header_64 *notify_mh = dsc_find_image("/usr/lib/system/libsystem_notify.dylib");
        if (notify_mh) {
            const char *nsyms[] = {
                "_notify_register_check", "_notify_register_dispatch",
                "_notify_register_mach_port", "_notify_register_signal",
                "_notify_register_file_descriptor", "_notify_register_plain",
                "_notify_check", "_notify_get_state", "_notify_set_state",
                "_notify_cancel", "_notify_post", "_notify_is_valid_token",
                NULL
            };
            for (int i = 0; nsyms[i]; i++) {
                void *f_sym = dsc_find_export(notify_mh, nsyms[i], 0);
                void *h_sym = dlsym(RTLD_DEFAULT, nsyms[i] + 1);
                if (f_sym && h_sym) patch_x64_jump(f_sym, h_sym);
            }
        }

        // Bridge macOS 14 libxpc bootstrap_look_up* -> host Catalina launchd!
        const struct mach_header_64 *xpc_mh = dsc_find_image("/usr/lib/system/libxpc.dylib");
        if (xpc_mh) {
            const char *xsyms[] = {
                "_bootstrap_look_up", "_bootstrap_look_up2", "_bootstrap_look_up3",
                "_bootstrap_check_in", "_bootstrap_check_in2",
                NULL
            };
            for (int i = 0; xsyms[i]; i++) {
                void *f_sym = dsc_find_export(xpc_mh, xsyms[i], 0);
                void *h_sym = dlsym(RTLD_DEFAULT, xsyms[i] + 1);
                if (g_verbose) fprintf(stderr, "[loader] xpc %s: f=%p h=%p\n", xsyms[i], f_sym, h_sym);
                if (f_sym && h_sym) patch_x64_jump(f_sym, h_sym);
            }
            patch_x64_jump(dsc_find_export(xpc_mh, "_xpc_pipe_routine", 0), (void *)catarsis_ret_epipe);
            patch_x64_jump(dsc_find_export(xpc_mh, "_xpc_pipe_routine_with_flags", 0), (void *)catarsis_ret_epipe);
            patch_x64_jump(dsc_find_export(xpc_mh, "_xpc_pipe_simpleroutine", 0), (void *)catarsis_ret_epipe);
        }
        patch_x64_jump(dsc_find_export(kern_mh, "_task_restartable_ranges_register", 0),
                       (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(kern_mh, "_cerror", 0),
                       dlsym(RTLD_DEFAULT, "cerror"));
        patch_x64_jump(dsc_find_export(kern_mh, "_cerror_nocancel", 0),
                       dlsym(RTLD_DEFAULT, "cerror_nocancel"));
        patch_x64_jump(dsc_find_export(kern_mh, "___error", 0),
                       (void *)catarsis_get_errno_ptr);
        patch_x64_jump(dsc_find_export(kern_mh, "_cthread_set_errno_self", 0),
                       (void *)catarsis_set_errno);
        // Also patch cerror_nocancel / cerror directly via host if present
        void *h_cerror = dlsym(RTLD_DEFAULT, "cerror");
        if (h_cerror) {
            patch_x64_jump((void *)0x7ff8003fd4f1ULL, h_cerror);
        }
    }

    // Bridge macOS 14 libdyld shared-cache & objc-callback hooks + CRT globals
    const struct mach_header_64 *libdyld_mh = dsc_find_image("/usr/lib/system/libdyld.dylib");
    if (libdyld_mh) {
        int *p_argc = (int *)dsc_find_export(libdyld_mh, "_NXArgc", 0);
        char ***p_argv = (char ***)dsc_find_export(libdyld_mh, "_NXArgv", 0);
        char ***p_env = (char ***)dsc_find_export(libdyld_mh, "_environ", 0);
        const char **p_prog = (const char **)dsc_find_export(libdyld_mh, "___progname", 0);
        if (p_argc) *p_argc = app_argc;
        if (p_argv) *p_argv = app_argv;
        if (p_env) *p_env = envp;
        if (p_prog) *p_prog = catarsis_getprogname();
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_shared_cache_range", 0),
                       (void *)catarsis_dyld_get_shared_cache_range);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_is_memory_immutable", 0),
                       (void *)catarsis_dyld_is_memory_immutable);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_objc_register_callbacks", 0),
                       (void *)catarsis_dyld_objc_register_callbacks);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_program_sdk_at_least", 0),
                       (void *)catarsis_ret_true);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_get_program_sdk_version", 0),
                       (void *)catarsis_ret_sdk_ver);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_get_active_platform", 0),
                       (void *)catarsis_ret_macos_platform);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_get_base_platform", 0),
                       (void *)catarsis_ret_macos_platform);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_is_simulator_platform", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_shared_cache_some_image_overridden", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_has_fix_for_radar", 0),
                       (void *)catarsis_ret_true);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_for_each_objc_class", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_for_each_objc_protocol", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_objc_selector", 0),
                       (void *)catarsis_dyld_get_objc_selector);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_shared_cache_optimized", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_shared_cache_uuid", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_is_objc_constant", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_for_objc_header_opt_ro", 0),
                       (void *)catarsis_dyld_objc_header_opt_ro);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_for_objc_header_opt_rw", 0),
                       (void *)catarsis_dyld_objc_header_opt_rw);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_objc_protocol", 0),
                       (void *)catarsis_ret_null);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_lookup_section_info", 0),
                       (void *)catarsis_dyld_lookup_section_info);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_image_path_containing_address", 0),
                       (void *)catarsis_dyld_image_path_containing_address);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_image_header_containing_address", 0),
                       (void *)catarsis_dyld_image_header_containing_address);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_sdk_at_least", 0),
                       (void *)catarsis_ret_true);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_minos_at_least", 0),
                       (void *)catarsis_ret_true);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_prog_image_header", 0),
                       (void *)catarsis_dyld_get_prog_image_header);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_get_image_vmaddr_slide", 0),
                       (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_objc_class_count", 0),
                       (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_objc_uses_large_shared_cache", 0),
                       (void *)catarsis_ret_true);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dlsym", 0),
                       (void *)catarsis_foreign_dlsym);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dlopen", 0),
                       (void *)catarsis_foreign_dlopen);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dlclose", 0),
                       (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dladdr", 0),
                       (void *)dlsym(RTLD_DEFAULT, "dladdr"));
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_image_count", 0),
                       (void *)catarsis_dyld_image_count);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_image_header", 0),
                       (void *)catarsis_dyld_get_image_header);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_image_name", 0),
                       (void *)catarsis_dyld_get_image_name);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_get_image_vmaddr_slide", 0),
                       (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_process_is_restricted", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_has_inserted_or_interposing_libraries", 0),
                       (void *)catarsis_ret_false);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_get_program_min_os_version", 0),
                       (void *)catarsis_ret_sdk_ver);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_find_unwind_sections", 0),
                       (void *)catarsis_dyld_find_unwind_sections);
        patch_x64_jump(dsc_find_export(libdyld_mh, "_dyld_get_sdk_version", 0),
                       (void *)catarsis_ret_sdk_ver);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__NSGetExecutablePath", 0),
                       (void *)catarsis_NSGetExecutablePath);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_register_func_for_add_image", 0),
                       (void *)catarsis_ret_zero);
        patch_x64_jump(dsc_find_export(libdyld_mh, "__dyld_register_func_for_remove_image", 0),
                       (void *)catarsis_ret_zero);
    }

    if (g_verbose) {
        fprintf(stderr, "[loader] bridged foreign libsystem_c/malloc/pthread/libdyld to host Catalina runtime\n");
    }

    // Initialize macOS 14.6.1 libobjc runtime!
    const struct mach_header_64 *objc_mh = dsc_find_image("/usr/lib/libobjc.A.dylib");
    if (objc_mh) {
        typedef void (*objc_init_fn)(void);
        objc_init_fn init_fn = (objc_init_fn)dsc_find_export(objc_mh, "__objc_init", 0);
        if (init_fn) {
            if (g_verbose) fprintf(stderr, "[loader] calling macOS 14.6.1 _objc_init @ %p\n", (void *)init_fn);
            init_fn();
            if (g_verbose) fprintf(stderr, "[loader] macOS 14.6.1 _objc_init succeeded!\n");
        }
        // Fix up __objc_selrefs in target executable using macOS 14's sel_registerName
        typedef const void *(*sel_reg_fn)(const char *);
        sel_reg_fn foreign_sel_registerName = (sel_reg_fn)dsc_find_export(objc_mh, "_sel_registerName", 0);
        if (foreign_sel_registerName && g_target_mh) {
            unsigned long sz = 0;
            const char **selrefs = (const char **)getsectiondata(
                (const struct mach_header_64 *)g_target_mh, "__DATA", "__objc_selrefs", &sz);
            if (!selrefs) {
                selrefs = (const char **)getsectiondata(
                    (const struct mach_header_64 *)g_target_mh, "__DATA_CONST", "__objc_selrefs", &sz);
            }
            if (selrefs && sz) {
                size_t n = sz / sizeof(const char *);
                for (size_t i = 0; i < n; i++) {
                    if (selrefs[i]) selrefs[i] = (const char *)foreign_sel_registerName(selrefs[i]);
                }
                if (g_verbose) fprintf(stderr, "[loader] uniqued %zu target __objc_selrefs via macOS 14 libobjc\n", n);
            }
        }
    }

    // Initialize macOS 14.6.1 CoreFoundation & Foundation!
    const struct mach_header_64 *cf_mh = dsc_find_image("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation");
    if (cf_mh) {
        run_image_initializers(cf_mh, "CoreFoundation");
        if (g_verbose) fprintf(stderr, "[loader] macOS 14.6.1 CoreFoundation initialized!\n");
    }
    const struct mach_header_64 *fnd_mh = dsc_find_image("/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation");
    if (fnd_mh) {
        run_image_initializers(fnd_mh, "Foundation");
        if (g_verbose) fprintf(stderr, "[loader] macOS 14.6.1 Foundation initialized!\n");
    }
    // Run ObjC +load & category attachment via macOS 14 libobjc load_images(&info)
    if (g_objc_load_images) {
        for (uint32_t i = 0; i < g_mapped_count; i++) {
            g_objc_load_images(&g_mapped_infos[i]);
        }
        if (g_verbose) fprintf(stderr, "[loader] ran ObjC load_images for %u images!\n", g_mapped_count);
    }
}

static int load_and_run(const char *exe_path, int app_argc, char **app_argv, char **envp) {
    int fd = open(exe_path, O_RDONLY);
    if (fd < 0) { perror("open exe"); return 1; }

    off_t slice_off = 0;
    uint32_t magic = 0;
    if (pread(fd, &magic, 4, 0) != 4) { close(fd); return 1; }
    if (ntohl(magic) == FAT_MAGIC) {
        struct fat_header fh;
        pread(fd, &fh, sizeof(fh), 0);
        uint32_t nfat = ntohl(fh.nfat_arch);
        for (uint32_t i = 0; i < nfat; i++) {
            struct fat_arch fa;
            pread(fd, &fa, sizeof(fa), sizeof(fh) + i * sizeof(fa));
            if ((cpu_type_t)ntohl(fa.cputype) == CPU_TYPE_X86_64) {
                slice_off = (off_t)ntohl(fa.offset);
                break;
            }
        }
    }

    struct mach_header_64 mh;
    if (pread(fd, &mh, sizeof(mh), slice_off) != sizeof(mh) || mh.magic != MH_MAGIC_64) {
        fprintf(stderr, "[loader] not a valid x86_64 Mach-O: %s\n", exe_path);
        close(fd);
        return 1;
    }

    uint8_t *lc_buf = (uint8_t *)malloc(mh.sizeofcmds);
    pread(fd, lc_buf, mh.sizeofcmds, slice_off + (off_t)sizeof(mh));

    loaded_seg_t segs[32];
    int nsegs = 0;
    const char *libs[256];
    int nlibs = 0;
    uint64_t min_vm = UINT64_MAX, max_vm = 0;
    uint64_t entry_off = 0;
    uint32_t cf_off = 0, cf_size = 0;
    struct dyld_info_command di = {0};
    bool has_di = false;

    uint32_t off = 0;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command *lc = (struct load_command *)(lc_buf + off);
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__PAGEZERO") != 0 && nsegs < 32) {
                segs[nsegs].vmaddr = sc->vmaddr;
                segs[nsegs].vmsize = sc->vmsize;
                segs[nsegs].fileoff = sc->fileoff;
                segs[nsegs].filesize = sc->filesize;
                segs[nsegs].initprot = sc->initprot;
                memcpy(segs[nsegs].segname, sc->segname, 16);
                segs[nsegs].segname[16] = '\0';
                if (sc->vmaddr < min_vm) min_vm = sc->vmaddr;
                if (sc->vmaddr + sc->vmsize > max_vm) max_vm = sc->vmaddr + sc->vmsize;
                nsegs++;
            }
        } else if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
                   lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
            struct dylib_command *dc = (struct dylib_command *)lc;
            if (nlibs < 256) libs[nlibs++] = (const char *)(lc_buf + off + dc->dylib.name.offset);
        } else if (lc->cmd == LC_MAIN) {
            struct entry_point_command *ep = (struct entry_point_command *)lc;
            entry_off = ep->entryoff;
        } else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
            struct linkedit_data_command *led = (struct linkedit_data_command *)lc;
            cf_off = led->dataoff;
            cf_size = led->datasize;
        } else if (lc->cmd == LC_DYLD_INFO_ONLY || lc->cmd == LC_DYLD_INFO) {
            memcpy(&di, lc, sizeof(di));
            has_di = true;
        }
        off += lc->cmdsize;
    }

    // Reserve contiguous VM region for the executable
    size_t total_vm = (size_t)(max_vm - min_vm);
    void *base_mem = mmap(NULL, total_vm, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base_mem == MAP_FAILED) { perror("mmap reserve"); close(fd); return 1; }
    int64_t slide = (int64_t)((uintptr_t)base_mem - min_vm);

    for (int i = 0; i < nsegs; i++) {
        uintptr_t dst = (uintptr_t)(segs[i].vmaddr + slide);
        // Map writable first so we can apply fixups, then mprotect to final prot
        void *p = mmap((void *)dst, (size_t)segs[i].vmsize,
                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        if (p == MAP_FAILED) { perror("mmap seg"); close(fd); return 1; }
        if (segs[i].filesize > 0) {
            pread(fd, p, (size_t)segs[i].filesize, slice_off + (off_t)segs[i].fileoff);
        }
    }

    if (g_verbose) {
        fprintf(stderr, "[loader] mapped %s at %p (slide=0x%llx, segs=%d, libs=%d)\n",
                exe_path, base_mem, (unsigned long long)slide, nsegs, nlibs);
    }

    // Apply LC_DYLD_CHAINED_FIXUPS if present
    if (cf_off && cf_size) {
        uint8_t *cf_buf = (uint8_t *)malloc(cf_size);
        pread(fd, cf_buf, cf_size, slice_off + (off_t)cf_off);
        cf_header_t *cfh = (cf_header_t *)cf_buf;
        const char *syms = (const char *)(cf_buf + cfh->symbols_offset);
        void **targets = (void **)calloc(cfh->imports_count, sizeof(void *));

        for (uint32_t i = 0; i < cfh->imports_count; i++) {
            uint32_t ord = 0;
            bool weak = false;
            const char *sname = "";
            int64_t addend = 0;
            if (cfh->imports_format == 1) {
                cf_import_t *imp = (cf_import_t *)(cf_buf + cfh->imports_offset) + i;
                ord = imp->lib_ordinal; weak = imp->weak_import; sname = syms + imp->name_offset;
            } else if (cfh->imports_format == 2) {
                cf_import_addend_t *imp = (cf_import_addend_t *)(cf_buf + cfh->imports_offset) + i;
                ord = imp->lib_ordinal; weak = imp->weak_import; sname = syms + imp->name_offset; addend = imp->addend;
            } else if (cfh->imports_format == 3) {
                cf_import_addend64_t *imp = (cf_import_addend64_t *)(cf_buf + cfh->imports_offset) + i;
                ord = (uint32_t)imp->lib_ordinal; weak = imp->weak_import; sname = syms + imp->name_offset; addend = imp->addend;
            }
            const char *lpath = (ord >= 1 && ord <= (uint32_t)nlibs) ? libs[ord - 1] : NULL;
            void *addr = resolve_symbol(lpath, sname, weak);
            targets[i] = addr ? (void *)((uintptr_t)addr + addend) : NULL;
        }

        cf_starts_in_image_t *starts = (cf_starts_in_image_t *)(cf_buf + cfh->starts_offset);
        int fixed = 0;
        for (uint32_t s = 0; s < starts->seg_count; s++) {
            if (starts->seg_info_offset[s] == 0) continue;
            cf_starts_in_segment_t *seg = (cf_starts_in_segment_t *)((uint8_t *)starts + starts->seg_info_offset[s]);
            for (uint16_t p = 0; p < seg->page_count; p++) {
                uint16_t ps = seg->page_start[p];
                if (ps == 0xFFFF) continue;
                uintptr_t chain_addr = (uintptr_t)base_mem + seg->segment_offset + (uint64_t)p * seg->page_size + ps;
                while (1) {
                    uint64_t *slot = (uint64_t *)chain_addr;
                    uint64_t raw = *slot;
                    uint64_t is_bind = (raw >> 63) & 1;
                    uint64_t next = (raw >> 51) & 0xFFF;
                    if (is_bind) {
                        uint32_t ord = (uint32_t)(raw & 0xFFFFFF);
                        uint8_t addend = (uint8_t)((raw >> 24) & 0xFF);
                        *slot = (ord < cfh->imports_count && targets[ord]) ? ((uintptr_t)targets[ord] + addend) : 0;
                    } else {
                        uint64_t target = raw & 0xFFFFFFFFFULL;
                        uint64_t high8 = (raw >> 36) & 0xFF;
                        uint64_t val = target | (high8 << 56);
                        if (seg->pointer_format == 6) { // DYLD_CHAINED_PTR_64_OFFSET
                            *slot = (uintptr_t)base_mem + val;
                        } else { // DYLD_CHAINED_PTR_64
                            *slot = val + (uint64_t)slide;
                        }
                    }
                    fixed++;
                    if (next == 0) break;
                    chain_addr += next * 4;
                }
            }
        }
        if (g_verbose) fprintf(stderr, "[loader] applied %d chained fixups (%u imports)\n", fixed, cfh->imports_count);
        free(targets);
        free(cf_buf);
    }

    // Apply LC_DYLD_INFO_ONLY rebases & binds if present
    if (has_di) {
        // Rebases
        if (di.rebase_off && di.rebase_size) {
            uint8_t *rb = (uint8_t *)malloc(di.rebase_size);
            pread(fd, rb, di.rebase_size, slice_off + (off_t)di.rebase_off);
            const uint8_t *p = rb, *end = rb + di.rebase_size;
            int seg_idx = 0; uint64_t seg_off = 0;
            while (p < end) {
                uint8_t op = *p & 0xF0, imm = *p & 0x0F; p++;
                if (op == REBASE_OPCODE_DONE) break;
                else if (op == REBASE_OPCODE_SET_TYPE_IMM) {}
                else if (op == REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB) { seg_idx = imm; seg_off = read_uleb128(&p, end); }
                else if (op == REBASE_OPCODE_ADD_ADDR_ULEB) { seg_off += read_uleb128(&p, end); }
                else if (op == REBASE_OPCODE_ADD_ADDR_IMM_SCALED) { seg_off += imm * 8; }
                else if (op == REBASE_OPCODE_DO_REBASE_IMM_TIMES) {
                    for (int k = 0; k < imm; k++) {
                        *(uint64_t *)(uintptr_t)(segs[seg_idx - 1].vmaddr + slide + seg_off) += (uint64_t)slide;
                        seg_off += 8;
                    }
                } else if (op == REBASE_OPCODE_DO_REBASE_ULEB_TIMES) {
                    uint64_t cnt = read_uleb128(&p, end);
                    for (uint64_t k = 0; k < cnt; k++) {
                        *(uint64_t *)(uintptr_t)(segs[seg_idx - 1].vmaddr + slide + seg_off) += (uint64_t)slide;
                        seg_off += 8;
                    }
                } else if (op == REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB) {
                    *(uint64_t *)(uintptr_t)(segs[seg_idx - 1].vmaddr + slide + seg_off) += (uint64_t)slide;
                    seg_off += 8 + read_uleb128(&p, end);
                } else if (op == REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB) {
                    uint64_t cnt = read_uleb128(&p, end), skip = read_uleb128(&p, end);
                    for (uint64_t k = 0; k < cnt; k++) {
                        *(uint64_t *)(uintptr_t)(segs[seg_idx - 1].vmaddr + slide + seg_off) += (uint64_t)slide;
                        seg_off += 8 + skip;
                    }
                }
            }
            free(rb);
        }
        // Binds + Lazy binds
        uint32_t boffs[2] = { di.bind_off, di.lazy_bind_off };
        uint32_t bsizes[2] = { di.bind_size, di.lazy_bind_size };
        for (int pass = 0; pass < 2; pass++) {
            if (!boffs[pass] || !bsizes[pass]) continue;
            uint8_t *bb = (uint8_t *)malloc(bsizes[pass]);
            pread(fd, bb, bsizes[pass], slice_off + (off_t)boffs[pass]);
            const uint8_t *p = bb, *end = bb + bsizes[pass];
            int seg_idx = 0; uint64_t seg_off = 0; int ord = 0; int64_t addend = 0;
            const char *sname = ""; uint8_t sflags = 0;
            while (p < end) {
                uint8_t op = *p & 0xF0, imm = *p & 0x0F; p++;
                if (op == BIND_OPCODE_DONE) { if (pass == 0) break; else continue; }
                else if (op == BIND_OPCODE_SET_DYLIB_ORDINAL_IMM) { ord = imm; }
                else if (op == BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB) { ord = (int)read_uleb128(&p, end); }
                else if (op == BIND_OPCODE_SET_DYLIB_SPECIAL_IMM) { ord = imm ? (int)(int8_t)(0xF0 | imm) : 0; }
                else if (op == BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM) { sflags = imm; sname = (const char *)p; while (p < end && *p) p++; p++; }
                else if (op == BIND_OPCODE_SET_TYPE_IMM) {}
                else if (op == BIND_OPCODE_SET_ADDEND_SLEB) { addend = read_sleb128(&p, end); }
                else if (op == BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB) { seg_idx = imm; seg_off = read_uleb128(&p, end); }
                else if (op == BIND_OPCODE_ADD_ADDR_ULEB) { seg_off += read_uleb128(&p, end); }
                else if (op == BIND_OPCODE_DO_BIND || op == BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB ||
                         op == BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED || op == BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB) {
                    const char *lpath = (ord >= 1 && ord <= nlibs) ? libs[ord - 1] : NULL;
                    void *addr = resolve_symbol(lpath, sname, (sflags & BIND_SYMBOL_FLAGS_WEAK_IMPORT) != 0);
                    uint64_t val = addr ? ((uintptr_t)addr + addend) : 0;
                    if (op == BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB) {
                        uint64_t cnt = read_uleb128(&p, end), skip = read_uleb128(&p, end);
                        for (uint64_t k = 0; k < cnt; k++) {
                            *(uint64_t *)(uintptr_t)(segs[seg_idx - 1].vmaddr + slide + seg_off) = val;
                            seg_off += 8 + skip;
                        }
                    } else {
                        *(uint64_t *)(uintptr_t)(segs[seg_idx - 1].vmaddr + slide + seg_off) = val;
                        seg_off += 8;
                        if (op == BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB) seg_off += read_uleb128(&p, end);
                        else if (op == BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED) seg_off += imm * 8;
                    }
                }
            }
            free(bb);
        }
    }

    // Apply RX to __TEXT before calling _objc_init, keeping __DATA_CONST writable for selector fixups
    for (int i = 0; i < nsegs; i++) {
        int prot = 0;
        if (segs[i].initprot & 1) prot |= PROT_READ;
        if (segs[i].initprot & 2) prot |= PROT_WRITE;
        if (segs[i].initprot & 4) prot |= PROT_EXEC;
        if (strcmp(segs[i].segname, "__DATA_CONST") == 0) prot |= PROT_WRITE;
        mprotect((void *)(uintptr_t)(segs[i].vmaddr + slide), (size_t)segs[i].vmsize, prot);
    }

    close(fd);
    free(lc_buf);

    if (!entry_off) {
        fprintf(stderr, "[loader] no LC_MAIN found in %s\n", exe_path);
        return 1;
    }

    g_target_mh = base_mem;
    g_target_path = exe_path;
    bridge_foreign_crt_to_host(app_argc, app_argv, envp);

    typedef int (*main_fn)(int, char **, char **);
    main_fn entry = (main_fn)((uintptr_t)base_mem + entry_off);
    if (g_verbose) fprintf(stderr, "[loader] jumping to LC_MAIN @ %p\n", (void *)entry);
    return entry(app_argc, app_argv, envp);
}

static void catarsis_sig_handler(int sig) {
    void *bt[32];
    int n = backtrace(bt, 32);
    fprintf(stderr, "\n[loader] caught signal %d, backtrace (%d frames):\n", sig, n);
    for (int i = 0; i < n; i++) {
        fprintf(stderr, "  #%d %p\n", i, bt[i]);
    }
    _exit(128 + sig);
}

int main(int argc, char **argv, char **envp) {
    signal(SIGABRT, catarsis_sig_handler);
    signal(SIGSEGV, catarsis_sig_handler);
    const char *dsc_path = getenv("CATARSIS_DSC");
    char default_dsc[PATH_MAX];
    if (!dsc_path || !dsc_path[0]) {
        snprintf(default_dsc, sizeof(default_dsc),
                 "%s/catarsis/sysroots/macos14/dsc/dyld_shared_cache_x86_64",
                 getenv("HOME") ? getenv("HOME") : "");
        dsc_path = default_dsc;
    }

    int idx = 1;
    while (idx < argc && argv[idx][0] == '-') {
        if (strcmp(argv[idx], "-v") == 0 || strcmp(argv[idx], "--verbose") == 0) {
            g_verbose = true;
            idx++;
        } else if (strcmp(argv[idx], "--foreign-libsystem") == 0) {
            g_hybrid_libsystem = false;
            idx++;
        } else {
            break;
        }
    }
    if (idx >= argc) {
        fprintf(stderr, "Usage: %s [-v] [--foreign-libsystem] /path/to/macos14_binary [args...]\n", argv[0]);
        return 1;
    }

    if (map_dsc(dsc_path) != 0) {
        fprintf(stderr, "[loader] failed to map macOS 14 DSC: %s\n", dsc_path);
        return 1;
    }
    if (g_verbose) {
        fprintf(stderr, "[loader] mapped macOS 14 DSC (%u images) at slide=0\n", g_dsc_img_count);
    }
    return load_and_run(argv[idx], argc - idx, argv + idx, envp);
}
