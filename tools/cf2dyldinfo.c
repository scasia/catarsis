// cf2dyldinfo.c - Convert macOS 12+ LC_DYLD_CHAINED_FIXUPS to Catalina LC_DYLD_INFO_ONLY
// and lower LC_BUILD_VERSION minos/sdk to 10.15.0.
// Build: clang -O2 -Wall -o ~/catarsis/tools/cf2dyldinfo ~/catarsis/tools/cf2dyldinfo.c

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <mach-o/loader.h>

#ifndef LC_DYLD_EXPORTS_TRIE
#define LC_DYLD_EXPORTS_TRIE (0x33 | LC_REQ_DYLD)
#endif
#ifndef LC_DYLD_CHAINED_FIXUPS
#define LC_DYLD_CHAINED_FIXUPS (0x34 | LC_REQ_DYLD)
#endif

// Chained fixups structs (Apple <mach-o/fixup-chains.h>)
struct dyld_chained_fixups_header {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
};

struct dyld_chained_starts_in_image {
    uint32_t seg_count;
    uint32_t seg_info_offset[1];
};

struct dyld_chained_starts_in_segment {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    uint16_t page_start[1];
};

enum {
    DYLD_CHAINED_IMPORT          = 1,
    DYLD_CHAINED_IMPORT_ADDEND   = 2,
    DYLD_CHAINED_IMPORT_ADDEND64 = 3,
};

enum {
    DYLD_CHAINED_PTR_64          = 2,
    DYLD_CHAINED_PTR_64_OFFSET   = 6,
};

#define DYLD_CHAINED_PTR_START_NONE  0xFFFF
#define DYLD_CHAINED_PTR_START_MULTI 0x8000

// Dynamic byte buffer
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} Buf;

static void buf_push(Buf *b, uint8_t v) {
    if (b->len == b->cap) {
        b->cap = b->cap ? b->cap * 2 : 4096;
        b->data = realloc(b->data, b->cap);
        if (!b->data) { perror("realloc"); exit(1); }
    }
    b->data[b->len++] = v;
}

static void buf_append(Buf *b, const void *src, size_t n) {
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        while (nc < b->len + n) nc *= 2;
        b->cap = nc;
        b->data = realloc(b->data, b->cap);
        if (!b->data) { perror("realloc"); exit(1); }
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void buf_uleb128(Buf *b, uint64_t v) {
    do {
        uint8_t byte = v & 0x7f;
        v >>= 7;
        if (v != 0) byte |= 0x80;
        buf_push(b, byte);
    } while (v != 0);
}

static void buf_sleb128(Buf *b, int64_t v) {
    int more = 1;
    while (more) {
        uint8_t byte = v & 0x7f;
        v >>= 7;
        if ((v == 0 && !(byte & 0x40)) || (v == -1 && (byte & 0x40))) {
            more = 0;
        } else {
            byte |= 0x80;
        }
        buf_push(b, byte);
    }
}

typedef struct {
    uint32_t seg_idx;
    uint64_t seg_off;
} RebaseEntry;

typedef struct {
    uint32_t seg_idx;
    uint64_t seg_off;
    int32_t  lib_ordinal;
    uint8_t  weak;
    int64_t  addend;
    const char *symbol;
} BindEntry;

static int cmp_rebase(const void *a, const void *b) {
    const RebaseEntry *ra = a, *rb = b;
    if (ra->seg_idx != rb->seg_idx) return (ra->seg_idx < rb->seg_idx) ? -1 : 1;
    if (ra->seg_off != rb->seg_off) return (ra->seg_off < rb->seg_off) ? -1 : 1;
    return 0;
}

static int cmp_bind(const void *a, const void *b) {
    const BindEntry *ba = a, *bb = b;
    if (ba->lib_ordinal != bb->lib_ordinal) return (ba->lib_ordinal < bb->lib_ordinal) ? -1 : 1;
    int sc = strcmp(ba->symbol, bb->symbol);
    if (sc != 0) return sc;
    if (ba->weak != bb->weak) return (ba->weak < bb->weak) ? -1 : 1;
    if (ba->addend != bb->addend) return (ba->addend < bb->addend) ? -1 : 1;
    if (ba->seg_idx != bb->seg_idx) return (ba->seg_idx < bb->seg_idx) ? -1 : 1;
    if (ba->seg_off != bb->seg_off) return (ba->seg_off < bb->seg_off) ? -1 : 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <mach-o-file>\n", argv[0]);
        return 1;
    }
    const char *path = argv[1];

    struct stat st;
    if (stat(path, &st) != 0) {
        perror("stat");
        return 1;
    }
    size_t fsize = (size_t)st.st_size;
    FILE *fp = fopen(path, "rb");
    if (!fp) { perror("fopen"); return 1; }
    uint8_t *buf = malloc(fsize);
    if (!buf) { perror("malloc"); return 1; }
    if (fread(buf, 1, fsize, fp) != fsize) { perror("fread"); return 1; }
    fclose(fp);

    struct mach_header_64 *hdr = (struct mach_header_64 *)buf;
    if (hdr->magic != MH_MAGIC_64) {
        fprintf(stderr, "Skipping non-64-bit Mach-O: %s\n", path);
        free(buf);
        return 0;
    }

    // Scan load commands
    struct segment_command_64 *segs[64];
    int nsegs = 0;
    struct segment_command_64 *linkedit_seg = NULL;
    uint64_t text_vmaddr = 0;
    struct linkedit_data_command *cf_cmd = NULL;
    struct linkedit_data_command *exp_cmd = NULL;
    struct linkedit_data_command *cs_cmd = NULL;
    struct dyld_info_command *dyld_info_cmd = NULL;

    uint32_t off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        struct load_command *lc = (struct load_command *)(buf + off);
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)lc;
            if (nsegs < 64) segs[nsegs++] = sc;
            if (strcmp(sc->segname, "__TEXT") == 0) text_vmaddr = sc->vmaddr;
            if (strcmp(sc->segname, "__LINKEDIT") == 0) linkedit_seg = sc;
        } else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
            cf_cmd = (struct linkedit_data_command *)lc;
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            exp_cmd = (struct linkedit_data_command *)lc;
        } else if (lc->cmd == LC_CODE_SIGNATURE) {
            cs_cmd = (struct linkedit_data_command *)lc;
        } else if (lc->cmd == LC_DYLD_INFO || lc->cmd == LC_DYLD_INFO_ONLY) {
            dyld_info_cmd = (struct dyld_info_command *)lc;
        } else if (lc->cmd == LC_BUILD_VERSION) {
            struct build_version_command *bv = (struct build_version_command *)lc;
            // 10.15.0 = (10 << 16) | (15 << 8) | 0 = 0x000a0f00
            uint32_t v1015 = (10u << 16) | (15u << 8);
            if (bv->minos > v1015) bv->minos = v1015;
            if (bv->sdk > v1015) bv->sdk = v1015;
        }
        off += lc->cmdsize;
    }

    if (!cf_cmd) {
        // Still save lowered LC_BUILD_VERSION if present
        fp = fopen(path, "wb");
        if (!fp) { perror("fopen wb"); return 1; }
        fwrite(buf, 1, fsize, fp);
        fclose(fp);
        free(buf);
        printf("[minos-only] %s\n", path);
        return 0;
    }

    if (dyld_info_cmd) {
        fprintf(stderr, "Unexpected: binary has both LC_DYLD_CHAINED_FIXUPS and LC_DYLD_INFO: %s\n", path);
        free(buf);
        return 1;
    }
    if (!linkedit_seg) {
        fprintf(stderr, "Missing __LINKEDIT in %s\n", path);
        free(buf);
        return 1;
    }

    const uint8_t *cf_base = buf + cf_cmd->dataoff;
    const struct dyld_chained_fixups_header *cfh = (const struct dyld_chained_fixups_header *)cf_base;
    if (cfh->fixups_version != 0 || cfh->symbols_format != 0 || cfh->imports_format != DYLD_CHAINED_IMPORT) {
        fprintf(stderr, "Unsupported chained fixups format (ver=%u imp_fmt=%u sym_fmt=%u) in %s\n",
                cfh->fixups_version, cfh->imports_format, cfh->symbols_format, path);
        free(buf);
        return 1;
    }

    const uint32_t *imports = (const uint32_t *)(cf_base + cfh->imports_offset);
    const char *syms = (const char *)(cf_base + cfh->symbols_offset);
    const struct dyld_chained_starts_in_image *starts_img =
        (const struct dyld_chained_starts_in_image *)(cf_base + cfh->starts_offset);

    RebaseEntry *rebases = NULL;
    size_t nrebases = 0, cap_rebases = 0;
    BindEntry *binds = NULL;
    size_t nbinds = 0, cap_binds = 0;

    for (uint32_t seg_idx = 0; seg_idx < starts_img->seg_count; seg_idx++) {
        uint32_t seg_info_off = starts_img->seg_info_offset[seg_idx];
        if (seg_info_off == 0) continue;
        if ((int)seg_idx >= nsegs) {
            fprintf(stderr, "seg_idx %u >= nsegs %d\n", seg_idx, nsegs);
            return 1;
        }
        struct segment_command_64 *seg = segs[seg_idx];
        const struct dyld_chained_starts_in_segment *sseg =
            (const struct dyld_chained_starts_in_segment *)((const uint8_t *)starts_img + seg_info_off);

        uint16_t pfmt = sseg->pointer_format;
        if (pfmt != DYLD_CHAINED_PTR_64 && pfmt != DYLD_CHAINED_PTR_64_OFFSET) {
            fprintf(stderr, "Unsupported pointer_format %u in %s\n", pfmt, path);
            return 1;
        }

        for (uint16_t page = 0; page < sseg->page_count; page++) {
            uint16_t pstart = sseg->page_start[page];
            if (pstart == DYLD_CHAINED_PTR_START_NONE) continue;
            if (pstart & DYLD_CHAINED_PTR_START_MULTI) {
                fprintf(stderr, "Unsupported DYLD_CHAINED_PTR_START_MULTI in %s\n", path);
                return 1;
            }
            uint64_t seg_off = (uint64_t)page * sseg->page_size + pstart;
            while (1) {
                uint64_t file_off = seg->fileoff + seg_off;
                if (file_off + 8 > fsize) {
                    fprintf(stderr, "Out-of-bounds chain offset 0x%llx in %s\n",
                            (unsigned long long)file_off, path);
                    return 1;
                }
                uint64_t raw;
                memcpy(&raw, buf + file_off, 8);

                uint64_t is_bind = (raw >> 63) & 1ULL;
                uint64_t next    = (raw >> 51) & 0xFFFULL;

                if (is_bind) {
                    uint32_t ordinal = (uint32_t)(raw & 0xFFFFFFULL);
                    int64_t  addend  = (int64_t)((raw >> 24) & 0xFFULL);
                    if (ordinal >= cfh->imports_count) {
                        fprintf(stderr, "Invalid import ordinal %u >= %u\n", ordinal, cfh->imports_count);
                        return 1;
                    }
                    uint32_t imp = imports[ordinal];
                    int32_t  lib_ord = (int8_t)(imp & 0xFF);
                    uint8_t  weak    = (uint8_t)((imp >> 8) & 1);
                    uint32_t name_o  = (imp >> 9) & 0x7FFFFF;

                    // Zero out the chained metadata in the slot
                    uint64_t zero = 0;
                    memcpy(buf + file_off, &zero, 8);

                    if (nbinds == cap_binds) {
                        cap_binds = cap_binds ? cap_binds * 2 : 1024;
                        binds = realloc(binds, cap_binds * sizeof(BindEntry));
                    }
                    binds[nbinds++] = (BindEntry){
                        .seg_idx = seg_idx,
                        .seg_off = seg_off,
                        .lib_ordinal = lib_ord,
                        .weak = weak,
                        .addend = addend,
                        .symbol = syms + name_o
                    };
                } else {
                    uint64_t target = raw & 0xFFFFFFFFFULL;
                    uint64_t high8  = (raw >> 36) & 0xFFULL;
                    uint64_t unslid = (pfmt == DYLD_CHAINED_PTR_64_OFFSET)
                                      ? (text_vmaddr + target)
                                      : target;
                    unslid |= (high8 << 56);
                    memcpy(buf + file_off, &unslid, 8);

                    if (nrebases == cap_rebases) {
                        cap_rebases = cap_rebases ? cap_rebases * 2 : 4096;
                        rebases = realloc(rebases, cap_rebases * sizeof(RebaseEntry));
                    }
                    rebases[nrebases++] = (RebaseEntry){
                        .seg_idx = seg_idx,
                        .seg_off = seg_off
                    };
                }

                if (next == 0) break;
                seg_off += next * 4;
            }
        }
    }

    // Encode rebase opcodes
    Buf rebase_buf = {0};
    if (nrebases > 0) {
        qsort(rebases, nrebases, sizeof(RebaseEntry), cmp_rebase);
        buf_push(&rebase_buf, REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER);
        size_t i = 0;
        while (i < nrebases) {
            uint32_t sidx = rebases[i].seg_idx;
            uint64_t soff = rebases[i].seg_off;
            // Count consecutive 8-byte pointers in same segment
            size_t run = 1;
            while (i + run < nrebases &&
                   rebases[i + run].seg_idx == sidx &&
                   rebases[i + run].seg_off == soff + run * 8) {
                run++;
            }
            buf_push(&rebase_buf, REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | (uint8_t)(sidx & 0x0f));
            buf_uleb128(&rebase_buf, soff);
            if (run <= 15) {
                buf_push(&rebase_buf, REBASE_OPCODE_DO_REBASE_IMM_TIMES | (uint8_t)run);
            } else {
                buf_push(&rebase_buf, REBASE_OPCODE_DO_REBASE_ULEB_TIMES);
                buf_uleb128(&rebase_buf, run);
            }
            i += run;
        }
        buf_push(&rebase_buf, REBASE_OPCODE_DONE);
        while (rebase_buf.len % 8 != 0) buf_push(&rebase_buf, 0);
    }

    // Encode bind opcodes
    Buf bind_buf = {0};
    if (nbinds > 0) {
        qsort(binds, nbinds, sizeof(BindEntry), cmp_bind);
        buf_push(&bind_buf, BIND_OPCODE_SET_TYPE_IMM | BIND_TYPE_POINTER);
        int32_t cur_lib = INT32_MIN;
        const char *cur_sym = NULL;
        uint8_t cur_weak = 255;
        int64_t cur_addend = 0;
        for (size_t i = 0; i < nbinds; i++) {
            BindEntry *b = &binds[i];
            if (b->lib_ordinal != cur_lib) {
                cur_lib = b->lib_ordinal;
                if (cur_lib <= 0) {
                    buf_push(&bind_buf, BIND_OPCODE_SET_DYLIB_SPECIAL_IMM | (uint8_t)(cur_lib & 0x0f));
                } else if (cur_lib <= 15) {
                    buf_push(&bind_buf, BIND_OPCODE_SET_DYLIB_ORDINAL_IMM | (uint8_t)cur_lib);
                } else {
                    buf_push(&bind_buf, BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB);
                    buf_uleb128(&bind_buf, (uint64_t)cur_lib);
                }
            }
            if (!cur_sym || strcmp(cur_sym, b->symbol) != 0 || cur_weak != b->weak) {
                cur_sym = b->symbol;
                cur_weak = b->weak;
                buf_push(&bind_buf, BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM |
                                    (b->weak ? BIND_SYMBOL_FLAGS_WEAK_IMPORT : 0));
                buf_append(&bind_buf, b->symbol, strlen(b->symbol) + 1);
            }
            if (b->addend != cur_addend) {
                cur_addend = b->addend;
                buf_push(&bind_buf, BIND_OPCODE_SET_ADDEND_SLEB);
                buf_sleb128(&bind_buf, cur_addend);
            }
            buf_push(&bind_buf, BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | (uint8_t)(b->seg_idx & 0x0f));
            buf_uleb128(&bind_buf, b->seg_off);
            buf_push(&bind_buf, BIND_OPCODE_DO_BIND);
        }
        buf_push(&bind_buf, BIND_OPCODE_DONE);
        while (bind_buf.len % 8 != 0) buf_push(&bind_buf, 0);
    }

    // Save export trie and other __LINKEDIT section ranges BEFORE modifying load commands in buf
    uint32_t export_off = exp_cmd ? exp_cmd->dataoff : 0;
    uint32_t export_size = exp_cmd ? exp_cmd->datasize : 0;
    uint64_t linkedit_fileoff = linkedit_seg->fileoff;

    // Collect existing __LINKEDIT sub-blobs to rebuild __LINKEDIT in canonical Apple order:
    // 1. rebase, 2. bind, 3. export, 4. function_starts, 5. data_in_code,
    // 6. symtab (syms), 7. dysymtab (indirectsyms), 8. symtab (strings)
    struct linkedit_data_command *fn_starts_cmd = NULL;
    struct linkedit_data_command *data_in_code_cmd = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;
    off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        struct load_command *lc = (struct load_command *)(buf + off);
        if (lc->cmd == LC_FUNCTION_STARTS) fn_starts_cmd = (struct linkedit_data_command *)lc;
        else if (lc->cmd == LC_DATA_IN_CODE) data_in_code_cmd = (struct linkedit_data_command *)lc;
        else if (lc->cmd == LC_SYMTAB) symtab_cmd = (struct symtab_command *)lc;
        else if (lc->cmd == LC_DYSYMTAB) dysymtab_cmd = (struct dysymtab_command *)lc;
        off += lc->cmdsize;
    }

    Buf new_le = {0};
    #define LE_ALIGN8() do { while (new_le.len % 8 != 0) buf_push(&new_le, 0); } while (0)
    #define LE_CUR_OFF() ((uint32_t)(linkedit_fileoff + new_le.len))

    uint32_t new_rebase_off = 0, new_bind_off = 0, new_export_off = 0;
    uint32_t new_fn_off = 0, new_dic_off = 0;
    uint32_t new_sym_off = 0, new_ind_off = 0, new_str_off = 0;

    if (rebase_buf.len) {
        new_rebase_off = LE_CUR_OFF();
        buf_append(&new_le, rebase_buf.data, rebase_buf.len);
        LE_ALIGN8();
    }
    if (bind_buf.len) {
        new_bind_off = LE_CUR_OFF();
        buf_append(&new_le, bind_buf.data, bind_buf.len);
        LE_ALIGN8();
    }
    if (export_size) {
        new_export_off = LE_CUR_OFF();
        buf_append(&new_le, buf + export_off, export_size);
        LE_ALIGN8();
    }
    if (fn_starts_cmd) {
        new_fn_off = LE_CUR_OFF();
        if (fn_starts_cmd->datasize) {
            buf_append(&new_le, buf + fn_starts_cmd->dataoff, fn_starts_cmd->datasize);
            LE_ALIGN8();
        }
    }
    if (data_in_code_cmd) {
        new_dic_off = LE_CUR_OFF();
        if (data_in_code_cmd->datasize) {
            buf_append(&new_le, buf + data_in_code_cmd->dataoff, data_in_code_cmd->datasize);
            LE_ALIGN8();
        }
    }
    if (symtab_cmd && symtab_cmd->nsyms) {
        new_sym_off = LE_CUR_OFF();
        buf_append(&new_le, buf + symtab_cmd->symoff, (size_t)symtab_cmd->nsyms * 16);
        LE_ALIGN8();
    }
    if (dysymtab_cmd && dysymtab_cmd->nindirectsyms) {
        new_ind_off = LE_CUR_OFF();
        buf_append(&new_le, buf + dysymtab_cmd->indirectsymoff, (size_t)dysymtab_cmd->nindirectsyms * 4);
        LE_ALIGN8();
    }
    if (symtab_cmd && symtab_cmd->strsize) {
        new_str_off = LE_CUR_OFF();
        buf_append(&new_le, buf + symtab_cmd->stroff, symtab_cmd->strsize);
        LE_ALIGN8();
    }

    size_t new_fsize = linkedit_fileoff + new_le.len;

    // Rebuild load commands: drop LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_CODE_SIGNATURE
    // and add LC_DYLD_INFO_ONLY.
    Buf new_lcs = {0};
    uint32_t new_ncmds = 0;
    off = sizeof(struct mach_header_64);
    uint32_t orig_sizeofcmds = hdr->sizeofcmds;
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        struct load_command *lc = (struct load_command *)(buf + off);
        if (lc->cmd == LC_DYLD_CHAINED_FIXUPS ||
            lc->cmd == LC_DYLD_EXPORTS_TRIE ||
            lc->cmd == LC_CODE_SIGNATURE) {
            off += lc->cmdsize;
            continue;
        }
        buf_append(&new_lcs, lc, lc->cmdsize);
        new_ncmds++;
        off += lc->cmdsize;
    }

    struct dyld_info_command dic;
    memset(&dic, 0, sizeof(dic));
    dic.cmd = LC_DYLD_INFO_ONLY;
    dic.cmdsize = sizeof(dic);
    dic.rebase_off = new_rebase_off;
    dic.rebase_size = (uint32_t)rebase_buf.len;
    dic.bind_off = new_bind_off;
    dic.bind_size = (uint32_t)bind_buf.len;
    dic.export_off = new_export_off;
    dic.export_size = export_size;
    buf_append(&new_lcs, &dic, sizeof(dic));
    new_ncmds++;

    // Verify header padding fits new_lcs.len
    uint32_t min_sect_off = UINT32_MAX;
    for (int s = 0; s < nsegs; s++) {
        struct section_64 *sects = (struct section_64 *)(segs[s] + 1);
        for (uint32_t k = 0; k < segs[s]->nsects; k++) {
            if (sects[k].size > 0 && sects[k].offset > 0 && sects[k].offset < min_sect_off) {
                min_sect_off = sects[k].offset;
            }
        }
    }
    if (sizeof(struct mach_header_64) + new_lcs.len > min_sect_off) {
        fprintf(stderr, "Not enough header padding (%zu > %u) in %s\n",
                sizeof(struct mach_header_64) + new_lcs.len, min_sect_off, path);
        return 1;
    }

    // Update __LINKEDIT and all linkedit-referencing load commands inside new_lcs
    uint32_t loff = 0;
    while (loff < new_lcs.len) {
        struct load_command *lc = (struct load_command *)(new_lcs.data + loff);
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__LINKEDIT") == 0) {
                sc->filesize = new_le.len;
                sc->vmsize = (sc->filesize + 0xfffULL) & ~0xfffULL;
            }
        } else if (lc->cmd == LC_FUNCTION_STARTS) {
            struct linkedit_data_command *c = (struct linkedit_data_command *)lc;
            c->dataoff = new_fn_off;
        } else if (lc->cmd == LC_DATA_IN_CODE) {
            struct linkedit_data_command *c = (struct linkedit_data_command *)lc;
            c->dataoff = new_dic_off;
        } else if (lc->cmd == LC_SYMTAB) {
            struct symtab_command *c = (struct symtab_command *)lc;
            if (c->nsyms) c->symoff = new_sym_off;
            if (c->strsize) c->stroff = new_str_off;
        } else if (lc->cmd == LC_DYSYMTAB) {
            struct dysymtab_command *c = (struct dysymtab_command *)lc;
            if (c->nindirectsyms) c->indirectsymoff = new_ind_off;
        }
        loff += lc->cmdsize;
    }

    // Write new load commands into buf
    hdr->ncmds = new_ncmds;
    hdr->sizeofcmds = (uint32_t)new_lcs.len;
    memcpy(buf + sizeof(struct mach_header_64), new_lcs.data, new_lcs.len);
    if (new_lcs.len < orig_sizeofcmds) {
        memset(buf + sizeof(struct mach_header_64) + new_lcs.len, 0, orig_sizeofcmds - new_lcs.len);
    }

    // Write output file: everything before __LINKEDIT, followed by rebuilt canonical __LINKEDIT
    fp = fopen(path, "wb");
    if (!fp) { perror("fopen wb"); return 1; }
    if (fwrite(buf, 1, linkedit_fileoff, fp) != linkedit_fileoff) { perror("fwrite"); return 1; }
    if (new_le.len && fwrite(new_le.data, 1, new_le.len, fp) != new_le.len) { perror("fwrite le"); return 1; }
    fclose(fp);
    (void)new_fsize;

    printf("[converted] %s (rebases=%zu, binds=%zu, rebase_sz=%zu, bind_sz=%zu)\n",
           path, nrebases, nbinds, rebase_buf.len, bind_buf.len);

    free(rebases);
    free(binds);
    free(rebase_buf.data);
    free(bind_buf.data);
    free(new_le.data);
    free(new_lcs.data);
    free(buf);
    return 0;
}
