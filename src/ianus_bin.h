/*
 * ianus_bin.h - zero-dependency, bounds-checked symbol table reader for
 * ELF64, Mach-O 64-bit and Universal (Fat) binaries.
 *
 * Every offset read from the file is validated with bin_range_ok() before it
 * is dereferenced, and all integers are decoded with explicit endianness, so
 * Linux binaries can be inspected on macOS and vice versa. No <elf.h> or
 * <mach-o/loader.h> is needed.
 *
 * For each named symbol the callback receives `isImport`:
 *   1  undefined symbol (ELF st_shndx == SHN_UNDEF, Mach-O N_UNDF): the
 *      binary calls this function from another library
 *   0  defined symbol: the binary implements it
 */
#ifndef IANUS_BIN_H
#define IANUS_BIN_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef enum {
    IANUS_BIN_NONE = 0,
    IANUS_BIN_ELF64,
    IANUS_BIN_MACHO64,
    IANUS_BIN_MACHO_FAT
} IanusBinFormat;

typedef void (*ianus_sym_cb)(const char *sym, size_t sym_len,
                             IanusBinFormat fmt, int isImport, void *userdata);

static int bin_range_ok(size_t total, uint64_t off, uint64_t need) {
    if (off > (uint64_t)total) return 0;
    if (need > (uint64_t)total - off) return 0;
    return 1;
}

static uint16_t bin_u16(const uint8_t *p, int be) {
    if (be) return (uint16_t)(((uint32_t)p[0] << 8) | (uint32_t)p[1]);
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t bin_u32(const uint8_t *p, int be) {
    if (be) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    }
    return  (uint32_t)p[0]        | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t bin_u64(const uint8_t *p, int be) {
    if (be) {
        return ((uint64_t)bin_u32(p, 1) << 32) | (uint64_t)bin_u32(p + 4, 1);
    }
    return (uint64_t)bin_u32(p, 0) | ((uint64_t)bin_u32(p + 4, 0) << 32);
}

static IanusBinFormat ianus_bin_detect(const uint8_t *buf, size_t len) {
    if (!buf || len < 4) return IANUS_BIN_NONE;

    if (buf[0] == 0x7Fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
        if (len >= 5 && buf[4] != 2u) return IANUS_BIN_NONE;
        return IANUS_BIN_ELF64;
    }

    uint32_t magic_le = bin_u32(buf, 0);
    if (magic_le == 0xFEEDFACFu || magic_le == 0xCFFAEDFEu) {
        return IANUS_BIN_MACHO64;
    }

    if (len >= 8 && bin_u32(buf, 1) == 0xCAFEBABEu) {
        /* Java .class files share the CAFEBABE magic; their next word is a
         * version number (>= 45), while Fat headers hold a small arch count. */
        uint32_t nfat = bin_u32(buf + 4, 1);
        if (nfat >= 1u && nfat <= 16u) return IANUS_BIN_MACHO_FAT;
    }

    return IANUS_BIN_NONE;
}

static int bin_scan_elf64(const uint8_t *buf, size_t len,
                          ianus_sym_cb cb, void *ud) {
    if (len < 64) return 0;
    if (buf[4] != 2u) return 0;
    if (buf[5] != 1u && buf[5] != 2u) return 0;
    int be = (buf[5] == 2u);

    uint64_t shoff     = bin_u64(buf + 40, be);
    uint16_t shentsize = bin_u16(buf + 58, be);
    uint16_t shnum     = bin_u16(buf + 60, be);

    if (shoff == 0 || shnum == 0 || shentsize < 64u) return 0;
    if ((uint64_t)shnum > ((uint64_t)len / (uint64_t)shentsize)) return 0;
    if (!bin_range_ok(len, shoff, (uint64_t)shnum * (uint64_t)shentsize)) return 0;

    for (uint16_t i = 0; i < shnum; i++) {
        const uint8_t *sh = buf + (size_t)shoff + (size_t)i * (size_t)shentsize;
        uint32_t sh_type = bin_u32(sh + 4, be);
        if (sh_type != 2u && sh_type != 11u) continue;   /* SHT_SYMTAB / SHT_DYNSYM */

        uint64_t sym_off     = bin_u64(sh + 24, be);
        uint64_t sym_size    = bin_u64(sh + 32, be);
        uint32_t sh_link     = bin_u32(sh + 40, be);
        uint64_t sym_entsize = bin_u64(sh + 56, be);

        if (sym_entsize < 24u || sym_size < sym_entsize) continue;
        if (!bin_range_ok(len, sym_off, sym_size)) continue;
        if (sh_link >= (uint32_t)shnum) continue;

        const uint8_t *str_sh = buf + (size_t)shoff + (size_t)sh_link * (size_t)shentsize;
        if (bin_u32(str_sh + 4, be) != 3u) continue;

        uint64_t str_off  = bin_u64(str_sh + 24, be);
        uint64_t str_size = bin_u64(str_sh + 32, be);
        if (str_size == 0 || !bin_range_ok(len, str_off, str_size)) continue;

        const uint8_t *strtab = buf + (size_t)str_off;
        uint64_t nsyms = sym_size / sym_entsize;

        for (uint64_t j = 0; j < nsyms; j++) {
            const uint8_t *sym = buf + (size_t)sym_off + (size_t)(j * sym_entsize);
            uint32_t st_name = bin_u32(sym, be);
            uint16_t st_shndx = bin_u16(sym + 6, be);   /* 0 = SHN_UNDEF */
            if (st_name == 0 || (uint64_t)st_name >= str_size) continue;

            const uint8_t *s = strtab + (size_t)st_name;
            size_t avail = (size_t)(str_size - (uint64_t)st_name);
            const uint8_t *nul = (const uint8_t *)memchr(s, '\0', avail);
            if (!nul) continue;

            size_t slen = (size_t)(nul - s);
            const uint8_t *at = (const uint8_t *)memchr(s, '@', slen);
            if (at) slen = (size_t)(at - s);

            if (slen > 0) cb((const char *)s, slen, IANUS_BIN_ELF64, st_shndx == 0u, ud);
        }
    }
    return 1;
}

static int bin_scan_macho64(const uint8_t *buf, size_t len,
                            ianus_sym_cb cb, void *ud) {
    if (len < 32) return 0;

    uint32_t magic_le = bin_u32(buf, 0);
    int be;
    if (magic_le == 0xFEEDFACFu) {
        be = 0;
    } else if (magic_le == 0xCFFAEDFEu) {
        be = 1;
    } else {
        return 0;
    }

    uint32_t ncmds      = bin_u32(buf + 16, be);
    uint32_t sizeofcmds = bin_u32(buf + 20, be);
    if (!bin_range_ok(len, 32u, sizeofcmds)) return 0;

    uint64_t off = 32u;
    uint64_t end = 32u + (uint64_t)sizeofcmds;

    for (uint32_t i = 0; i < ncmds; i++) {
        if (end - off < 8u) break;
        uint32_t cmd     = bin_u32(buf + (size_t)off, be);
        uint32_t cmdsize = bin_u32(buf + (size_t)off + 4, be);
        if (cmdsize < 8u || (uint64_t)cmdsize > (end - off)) break;

        if (cmd == 0x2u && cmdsize >= 24u) {
            uint32_t symoff  = bin_u32(buf + (size_t)off + 8, be);
            uint32_t nsyms   = bin_u32(buf + (size_t)off + 12, be);
            uint32_t stroff  = bin_u32(buf + (size_t)off + 16, be);
            uint32_t strsize = bin_u32(buf + (size_t)off + 20, be);

            if (nsyms > 0 && strsize > 0 &&
                (uint64_t)nsyms <= ((uint64_t)len / 16u) &&
                bin_range_ok(len, symoff, (uint64_t)nsyms * 16u) &&
                bin_range_ok(len, stroff, strsize)) {
                const uint8_t *strtab = buf + (size_t)stroff;
                for (uint32_t j = 0; j < nsyms; j++) {
                    const uint8_t *nl = buf + (size_t)symoff + (size_t)j * 16u;
                    uint32_t n_strx = bin_u32(nl, be);
                    uint8_t  n_type = nl[4];

                    if ((n_type & 0xE0u) != 0) continue;          /* N_STAB: debug entry */
                    int isImport = (n_type & 0x0Eu) == 0u;         /* N_TYPE == N_UNDF */
                    if (n_strx == 0 || n_strx >= strsize) continue;

                    const uint8_t *s = strtab + (size_t)n_strx;
                    size_t avail = (size_t)(strsize - n_strx);
                    const uint8_t *nul = (const uint8_t *)memchr(s, '\0', avail);
                    if (!nul) continue;

                    size_t slen = (size_t)(nul - s);
                    if (slen > 1 && s[0] == '_') {
                        s++;
                        slen--;
                    }
                    if (slen > 0) cb((const char *)s, slen, IANUS_BIN_MACHO64, isImport, ud);
                }
            }
        }
        off += (uint64_t)cmdsize;
    }
    return 1;
}

static int bin_scan_macho_fat(const uint8_t *buf, size_t len,
                              ianus_sym_cb cb, void *ud) {
    if (len < 8 || bin_u32(buf, 1) != 0xCAFEBABEu) return 0;

    uint32_t nfat = bin_u32(buf + 4, 1);
    if (nfat == 0 || nfat > 16u) return 0;
    if (!bin_range_ok(len, 8u, (uint64_t)nfat * 20u)) return 0;

    int scanned = 0;
    for (uint32_t i = 0; i < nfat; i++) {
        const uint8_t *arch = buf + 8 + (size_t)i * 20u;
        uint32_t slice_off  = bin_u32(arch + 8, 1);
        uint32_t slice_size = bin_u32(arch + 12, 1);
        if (slice_off < 8u || slice_size < 32u) continue;
        if (!bin_range_ok(len, slice_off, slice_size)) continue;
        if (bin_scan_macho64(buf + (size_t)slice_off, (size_t)slice_size, cb, ud)) {
            scanned = 1;
        }
    }
    return scanned;
}

static int ianus_bin_scan(const uint8_t *buf, size_t len,
                          ianus_sym_cb cb, void *ud) {
    if (!buf || !cb) return 0;
    switch (ianus_bin_detect(buf, len)) {
        case IANUS_BIN_ELF64:     return bin_scan_elf64(buf, len, cb, ud);
        case IANUS_BIN_MACHO64:   return bin_scan_macho64(buf, len, cb, ud);
        case IANUS_BIN_MACHO_FAT: return bin_scan_macho_fat(buf, len, cb, ud);
        default:                  return 0;
    }
}

#endif /* IANUS_BIN_H */
