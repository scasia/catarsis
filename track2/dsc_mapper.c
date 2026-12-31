// dsc_mapper.c - Track 2 PoC: Map macOS 14.x x86_64 dyld_shared_cache at slide=0 on Catalina
//
// Catalina's native DSC lives at 0x7fff20000000+, while macOS 14's x86_64 DSC lives
// at 0x7ff800000000..0x7ffc80000000 — completely non-overlapping!
// Mapping all subcaches at slide=0 via private mmap() preserves every internal
// pointer, ObjC selector, and Swift metadata reference with zero rebasing.

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// Minimal dyld_cache_header fields (compatible with macOS 12-15 x86_64 DSC)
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

static int map_one_cache_file(const char *path, int *out_mappings) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "  [err] open(%s): %s\n", path, strerror(errno));
        return -1;
    }
    dsc_header_t hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) {
        fprintf(stderr, "  [err] short header read: %s\n", path);
        close(fd);
        return -1;
    }
    if (strncmp(hdr.magic, "dyld_v1", 7) != 0) {
        fprintf(stderr, "  [err] invalid magic in %s: %.16s\n", path, hdr.magic);
        close(fd);
        return -1;
    }

    dsc_mapping_info_t *maps = (dsc_mapping_info_t *)malloc(hdr.mappingCount * sizeof(dsc_mapping_info_t));
    if (!maps || pread(fd, maps, hdr.mappingCount * sizeof(dsc_mapping_info_t), hdr.mappingOffset) !=
                 (ssize_t)(hdr.mappingCount * sizeof(dsc_mapping_info_t))) {
        fprintf(stderr, "  [err] failed reading mappings in %s\n", path);
        free(maps);
        close(fd);
        return -1;
    }

    for (uint32_t i = 0; i < hdr.mappingCount; i++) {
        int prot = 0;
        if (maps[i].initProt & 1) prot |= PROT_READ;
        if (maps[i].initProt & 2) prot |= PROT_WRITE;
        if (maps[i].initProt & 4) prot |= PROT_EXEC;
        void *p = mmap((void *)(uintptr_t)maps[i].address,
                       (size_t)maps[i].size,
                       prot,
                       MAP_PRIVATE | MAP_FIXED,
                       fd,
                       (off_t)maps[i].fileOffset);
        if (p == MAP_FAILED) {
            fprintf(stderr, "  [err] mmap 0x%llx (size 0x%llx, prot %d) from %s failed: %s\n",
                    (unsigned long long)maps[i].address,
                    (unsigned long long)maps[i].size,
                    prot, path, strerror(errno));
            free(maps);
            close(fd);
            return -1;
        }
        (*out_mappings)++;
    }
    free(maps);
    close(fd);
    return 0;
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

// Look up a symbol inside an image's LC_DYLD_EXPORTS_TRIE
static void *find_export_in_mh(const struct mach_header_64 *mh, const char *sym_name) {
    const uint8_t *lc_ptr = (const uint8_t *)(mh + 1);
    uint32_t trie_off = 0, trie_size = 0;
    uint64_t linkedit_vm = 0, linkedit_foff = 0;
    uint64_t text_vm = 0;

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
        }
        lc_ptr += lc->cmdsize;
    }
    if (!trie_off || !trie_size || !linkedit_vm) return NULL;

    const uint8_t *start = (const uint8_t *)(uintptr_t)(linkedit_vm + (trie_off - linkedit_foff));
    const uint8_t *end = start + trie_size;
    const uint8_t *p = start;
    const char *s = sym_name;

    while (p < end) {
        uint64_t term_size = read_uleb128(&p, end);
        if (*s == '\0' && term_size != 0) {
            const uint8_t *t = p;
            uint64_t flags = read_uleb128(&t, p + term_size);
            if ((flags & 0x08) == 0) { // not re-export
                uint64_t off = read_uleb128(&t, p + term_size);
                return (void *)(uintptr_t)(text_vm + off);
            }
            return NULL;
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
        if (!matched) return NULL;
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s /path/to/dyld_shared_cache_x86_64\n", argv[0]);
        return 1;
    }
    const char *main_path = argv[1];
    int fd = open(main_path, O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }
    dsc_header_t hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) {
        fprintf(stderr, "Failed to read DSC header\n");
        close(fd);
        return 1;
    }
    printf("[Track2] DSC magic=%.16s sharedRegion=0x%llx..0x%llx subCaches=%u images=%u\n",
           hdr.magic,
           (unsigned long long)hdr.sharedRegionStart,
           (unsigned long long)(hdr.sharedRegionStart + hdr.sharedRegionSize),
           hdr.subCacheArrayCount,
           hdr.imagesCount ? hdr.imagesCount : hdr.imagesCountOld);

    int total_maps = 0;
    if (map_one_cache_file(main_path, &total_maps) != 0) {
        close(fd);
        return 1;
    }

    // Map all subcaches
    if (hdr.subCacheArrayCount > 0 && hdr.subCacheArrayOffset > 0) {
        dsc_subcache_entry_t *subs = (dsc_subcache_entry_t *)malloc(hdr.subCacheArrayCount * sizeof(dsc_subcache_entry_t));
        if (subs && pread(fd, subs, hdr.subCacheArrayCount * sizeof(dsc_subcache_entry_t), hdr.subCacheArrayOffset) ==
                    (ssize_t)(hdr.subCacheArrayCount * sizeof(dsc_subcache_entry_t))) {
            for (uint32_t i = 0; i < hdr.subCacheArrayCount; i++) {
                char sub_path[PATH_MAX];
                snprintf(sub_path, sizeof(sub_path), "%s%s", main_path, subs[i].fileSuffix);
                if (map_one_cache_file(sub_path, &total_maps) != 0) {
                    fprintf(stderr, "[Track2] Failed mapping subcache %s\n", sub_path);
                    free(subs);
                    close(fd);
                    return 1;
                }
            }
        }
        free(subs);
    }
    close(fd);

    printf("[Track2] SUCCESS! Mapped entire macOS 14 x86_64 DSC at slide=0 (%d VM mappings)!\n", total_maps);

    // Inspect key macOS 14 images directly from mapped memory!
    uint32_t img_off = hdr.imagesOffset ? hdr.imagesOffset : hdr.imagesOffsetOld;
    uint32_t img_cnt = hdr.imagesCount ? hdr.imagesCount : hdr.imagesCountOld;
    const uint8_t *base = (const uint8_t *)(uintptr_t)hdr.sharedRegionStart;
    const dsc_image_info_t *imgs = (const dsc_image_info_t *)(base + img_off);

    const char *targets[] = {
        "/usr/lib/system/libsystem_kernel.dylib",
        "/usr/lib/system/libsystem_c.dylib",
        "/usr/lib/swift/libswiftCore.dylib",
        "/usr/lib/swift/libswiftObservation.dylib",
        "/usr/lib/swift/libswift_Concurrency.dylib",
        "/usr/lib/swift/libswiftSpatial.dylib",
        "/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI",
        "/System/Library/Frameworks/DeveloperToolsSupport.framework/Versions/A/DeveloperToolsSupport",
        NULL
    };

    typedef pid_t (*getpid_fn)(void);
    typedef size_t (*strlen_fn)(const char *);
    getpid_fn foreign_getpid = NULL;
    strlen_fn foreign_strlen = NULL;

    for (uint32_t i = 0; i < img_cnt; i++) {
        const char *ipath = (const char *)(base + imgs[i].pathFileOffset);
        for (int t = 0; targets[t]; t++) {
            if (strcmp(ipath, targets[t]) == 0) {
                const struct mach_header_64 *mh = (const struct mach_header_64 *)(uintptr_t)imgs[i].address;
                printf("  [mapped] %-75s mh=%p magic=0x%x ncmds=%u\n",
                       ipath, (const void *)mh, mh->magic, mh->ncmds);
                if (strcmp(ipath, "/usr/lib/system/libsystem_kernel.dylib") == 0) {
                    foreign_getpid = (getpid_fn)find_export_in_mh(mh, "_getpid");
                } else if (strcmp(ipath, "/usr/lib/system/libsystem_c.dylib") == 0) {
                    foreign_strlen = (strlen_fn)find_export_in_mh(mh, "_strlen");
                } else if (strstr(ipath, "libswift_Concurrency")) {
                    void *sym = find_export_in_mh(mh, "_swift_task_alloc");
                    printf("           -> resolved _swift_task_alloc = %p\n", sym);
                }
            }
        }
    }

    if (foreign_getpid) {
        pid_t p = foreign_getpid();
        printf("[Track2] EXECUTED macOS 14.6.1 libsystem_kernel::_getpid() @ %p -> pid=%d (native getpid=%d)!\n",
               (void *)foreign_getpid, p, getpid());
    }
    if (foreign_strlen) {
        const char *msg = "Hello from macOS 14.6.1 userspace running on Catalina XNU 19.6.0!";
        size_t n = foreign_strlen(msg);
        printf("[Track2] EXECUTED macOS 14.6.1 libsystem_c::_strlen() @ %p -> len=%zu (expected=%zu)!\n",
               (void *)foreign_strlen, n, strlen(msg));
    }
    return 0;
}
