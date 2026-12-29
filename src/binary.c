/* binary.c -- read the symbol tables of ELF64 and Mach-O binaries.
 *
 * Often the source is not available: a vendor library, a prebuilt package.
 * But a dynamically linked binary has to name the functions it calls from
 * other libraries, so its symbol table tells us which crypto it uses.
 *
 * Two design choices:
 *
 * 1. No <elf.h> or <mach-o/loader.h>. Those headers exist only on their own
 *    platform, while we want to audit a Linux .so from a Mac and a Mac
 *    .dylib from Linux. The formats are simple enough to decode by hand,
 *    reading every integer byte by byte with an explicit endianness.
 *
 * 2. The file is hostile until proven otherwise. Every offset and size comes
 *    from the file itself, so before following one we check with rangeOk()
 *    that it stays inside the buffer. The fuzzer feeds this code random and
 *    mutated binaries under AddressSanitizer to keep it that way.
 *
 * For each symbol we also report whether the binary imports it (calls it,
 * defined elsewhere) or exports it (defines it). The difference matters:
 * libcrypto.so *defines* MD5, but that does not mean it *uses* MD5. */

#include <string.h>

#include "ianus.h"

/* Return 1 if [off, off+need) lies inside a buffer of 'total' bytes.
 * Written as two comparisons on purpose: the obvious off + need <= total can
 * overflow when a malicious file stores a huge offset, wrap around to a
 * small number, and pass the check. total - off cannot underflow once we
 * know off <= total. */
static int rangeOk(size_t total, uint64_t off, uint64_t need) {
    if (off > (uint64_t)total) return 0;
    if (need > (uint64_t)total - off) return 0;
    return 1;
}

/* Integer decoders. 'be' selects big endian. Bytes are combined with
 * shifts, never read through a cast pointer: that would depend on the host
 * byte order and break on unaligned addresses. */
static uint16_t readU16(const uint8_t *p, int be) {
    if (be) return (uint16_t)((p[0] << 8) | p[1]);
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t readU32(const uint8_t *p, int be) {
    if (be) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t readU64(const uint8_t *p, int be) {
    if (be) return ((uint64_t)readU32(p, 1) << 32) | readU32(p + 4, 1);
    return readU32(p, 0) | ((uint64_t)readU32(p + 4, 0) << 32);
}

/* Look at the magic number and tell what kind of binary this is. */
BinFormat binDetect(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 4) return BIN_NONE;

    if (buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
        /* Byte 4 is the class: 2 means 64 bit. 32 bit ELF is rare today
         * and not supported. */
        if (len >= 5 && buf[4] != 2) return BIN_UNSUPPORTED;
        return BIN_ELF64;
    }

    uint32_t magic = readU32(buf, 0);
    if (magic == 0xFEEDFACF || magic == 0xCFFAEDFE) return BIN_MACHO64;
    if (magic == 0xFEEDFACE || magic == 0xCEFAEDFE ||
        (len >= 8 && memcmp(buf, "!<arch>\n", 8) == 0)) return BIN_UNSUPPORTED;

    if (len >= 64 && buf[0] == 'M' && buf[1] == 'Z') {
        uint32_t peoff = readU32(buf + 60, 0);
        if (rangeOk(len, peoff, 4) && memcmp(buf + peoff, "PE\0\0", 4) == 0)
            return BIN_UNSUPPORTED;
    }

    /* Universal (Fat) Mach-O files start with CAFEBABE, and so do Java
     * class files. The next word tells them apart: Fat headers store the
     * number of architectures (a handful), class files store a version
     * number (45 or more). */
    if (len >= 8 && readU32(buf, 1) == 0xCAFEBABE) {
        uint32_t nfat = readU32(buf + 4, 1);
        if (nfat >= 1 && nfat <= 16) return BIN_MACHO_FAT;
    }
    return BIN_NONE;
}

/* ================================== ELF64 ================================= */

#define SHT_SYMTAB   2      /* Full symbol table (absent if stripped). */
#define SHT_STRTAB   3
#define SHT_DYNSYM   11     /* Dynamic symbols: survives stripping. */
#define SHN_UNDEF    0      /* Section index of an undefined symbol. */

/* Walk the section headers, and for every symbol table call 'cb' with each
 * named symbol. We read both .symtab and .dynsym: the first is richer, the
 * second is what remains in a stripped binary. A symbol in both is
 * reported twice, and the caller deduplicates. */
static int scanElf64(const uint8_t *buf, size_t len,
                     binSymbolCallback *cb, void *privdata) {
    if (len < 64 || buf[4] != 2) return 0;
    if (buf[5] != 1 && buf[5] != 2) return 0;   /* 1 = little, 2 = big endian. */
    int be = buf[5] == 2;

    uint64_t shoff = readU64(buf + 40, be);
    uint16_t shentsize = readU16(buf + 58, be);
    uint16_t shnum = readU16(buf + 60, be);

    if (shoff == 0 || shnum == 0 || shentsize < 64) return 0;
    if (shnum > len / shentsize) return 0;
    if (!rangeOk(len, shoff, (uint64_t)shnum * shentsize)) return 0;

    int foundTable = 0, complete = 1;
    for (uint16_t i = 0; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * shentsize;
        uint32_t type = readU32(sh + 4, be);
        if (type != SHT_SYMTAB && type != SHT_DYNSYM) continue;

        uint64_t symoff = readU64(sh + 24, be);
        uint64_t symsize = readU64(sh + 32, be);
        uint32_t link = readU32(sh + 40, be);   /* Its string table. */
        uint64_t entsize = readU64(sh + 56, be);

        if (entsize < 24 || symsize % entsize != 0 || symsize < entsize ||
            !rangeOk(len, symoff, symsize) || link >= shnum) {
            complete = 0;
            continue;
        }

        const uint8_t *strsh = buf + shoff + (size_t)link * shentsize;
        if (readU32(strsh + 4, be) != SHT_STRTAB) { complete = 0; continue; }
        uint64_t stroff = readU64(strsh + 24, be);
        uint64_t strsize = readU64(strsh + 32, be);
        if (strsize == 0 || !rangeOk(len, stroff, strsize)) { complete = 0; continue; }
        foundTable = 1;

        const uint8_t *strtab = buf + stroff;
        uint64_t nsyms = symsize / entsize;

        for (uint64_t j = 0; j < nsyms; j++) {
            const uint8_t *sym = buf + symoff + j * entsize;
            uint32_t name = readU32(sym, be);
            uint16_t shndx = readU16(sym + 6, be);
            if (name == 0) continue;
            if (name >= strsize) { complete = 0; continue; }

            /* The name must be NUL terminated inside the string table.
             * memchr() bounded by what is left guarantees we never read
             * past it, even if the terminator is missing. */
            const uint8_t *s = strtab + name;
            const uint8_t *nul = memchr(s, '\0', strsize - name);
            if (nul == NULL) { complete = 0; continue; }
            size_t slen = (size_t)(nul - s);

            /* GNU symbol versioning appends "@VERSION" (MD5_Init@OPENSSL_3.0)
             * to the name. The version is not part of the function name. */
            const uint8_t *at = memchr(s, '@', slen);
            if (at) slen = (size_t)(at - s);

            if (slen > 0) cb((const char *)s, slen, shndx == SHN_UNDEF, privdata);
        }
    }
    return foundTable && complete;
}

/* ================================= Mach-O ================================= */

#define LC_SYMTAB    0x2
#define N_STAB       0xE0   /* Debugger entries, not real symbols. */
#define N_TYPE       0x0E
#define N_UNDF       0x0    /* Undefined: imported from another image. */
#define NLIST64_SIZE 16

/* Walk the load commands looking for LC_SYMTAB, then its nlist_64 entries.
 * C symbols on macOS carry a leading underscore (_CC_MD5), which we drop
 * so the names match the rules. */
static int scanMachO64(const uint8_t *buf, size_t len,
                       binSymbolCallback *cb, void *privdata) {
    if (len < 32) return 0;

    uint32_t magic = readU32(buf, 0);
    int be;
    if (magic == 0xFEEDFACF) be = 0;
    else if (magic == 0xCFFAEDFE) be = 1;
    else return 0;

    uint32_t ncmds = readU32(buf + 16, be);
    uint32_t sizeofcmds = readU32(buf + 20, be);
    if (!rangeOk(len, 32, sizeofcmds)) return 0;

    uint64_t off = 32;
    uint64_t end = 32 + (uint64_t)sizeofcmds;

    int foundTable = 0, complete = 1;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (end - off < 8) return 0;
        uint32_t cmd = readU32(buf + off, be);
        uint32_t cmdsize = readU32(buf + off + 4, be);
        /* A command smaller than its own header would make us loop
         * forever on the same offset. */
        if (cmdsize < 8 || cmdsize > end - off) return 0;

        if (cmd == LC_SYMTAB) {
            if (cmdsize < 24) { complete = 0; off += cmdsize; continue; }
            uint32_t symoff = readU32(buf + off + 8, be);
            uint32_t nsyms = readU32(buf + off + 12, be);
            uint32_t stroff = readU32(buf + off + 16, be);
            uint32_t strsize = readU32(buf + off + 20, be);

            if (nsyms > 0 && strsize > 0 && nsyms <= len / NLIST64_SIZE &&
                rangeOk(len, symoff, (uint64_t)nsyms * NLIST64_SIZE) &&
                rangeOk(len, stroff, strsize)) {
                foundTable = 1;
                const uint8_t *strtab = buf + stroff;
                for (uint32_t j = 0; j < nsyms; j++) {
                    const uint8_t *nl = buf + symoff + (size_t)j * NLIST64_SIZE;
                    uint32_t strx = readU32(nl, be);
                    uint8_t type = nl[4];

                    if (type & N_STAB) continue;
                    int isImport = (type & N_TYPE) == N_UNDF;
                    if (strx == 0) continue;
                    if (strx >= strsize) { complete = 0; continue; }

                    const uint8_t *s = strtab + strx;
                    const uint8_t *nul = memchr(s, '\0', strsize - strx);
                    if (nul == NULL) { complete = 0; continue; }

                    size_t slen = (size_t)(nul - s);
                    if (slen > 1 && s[0] == '_') {
                        s++;
                        slen--;
                    }
                    if (slen > 0) cb((const char *)s, slen, isImport, privdata);
                }
            } else {
                complete = 0;
            }
        }
        off += cmdsize;
    }
    return foundTable && complete && off == end;
}

/* A Universal binary is a small header followed by one Mach-O per
 * architecture (x86_64, arm64...). We scan every slice: they are usually
 * built from the same source, and the caller deduplicates. */
static int scanMachOFat(const uint8_t *buf, size_t len,
                        binSymbolCallback *cb, void *privdata) {
    if (len < 8 || readU32(buf, 1) != 0xCAFEBABE) return 0;

    uint32_t nfat = readU32(buf + 4, 1);       /* Fat headers are big endian. */
    if (nfat == 0 || nfat > 16) return 0;
    if (!rangeOk(len, 8, (uint64_t)nfat * 20)) return 0;

    int complete = 1;
    for (uint32_t i = 0; i < nfat; i++) {
        const uint8_t *arch = buf + 8 + (size_t)i * 20;
        uint32_t sliceOff = readU32(arch + 8, 1);
        uint32_t sliceSize = readU32(arch + 12, 1);
        if (sliceOff < 8 + nfat * 20 || sliceSize < 32 ||
            !rangeOk(len, sliceOff, sliceSize)) { complete = 0; continue; }
        if (!scanMachO64(buf + sliceOff, sliceSize, cb, privdata)) complete = 0;
    }
    return complete;
}

/* Call 'cb' for every named symbol of the binary in 'buf'. Return 1 if the
 * supported symbol tables were read without a detected error, 0 otherwise.
 * A failure can still have produced partial findings. */
int binScan(const uint8_t *buf, size_t len, binSymbolCallback *cb,
            void *privdata) {
    if (buf == NULL || cb == NULL) return 0;
    switch (binDetect(buf, len)) {
    case BIN_ELF64:     return scanElf64(buf, len, cb, privdata);
    case BIN_MACHO64:   return scanMachO64(buf, len, cb, privdata);
    case BIN_MACHO_FAT: return scanMachOFat(buf, len, cb, privdata);
    default:            return 0;
    }
}
