/*
 * Harness libFuzzer per il lexer C e i parser binari ELF64/Mach-O di ianus.
 * Verifica memory safety (ASan/UBSan) e invarianti strutturali su input casuali.
 */

#define IANUS_NO_MAIN
#define IANUS_LEXER_ONLY
#include "../src/ianus.c"

static void fuzzBinSymbol(const char *sym, size_t symLen,
                          IanusBinFormat fmt, void *userdata) {
    (void)fmt;
    FindingList *out = (FindingList *)userdata;
    const CryptoRule *rule = matchRule(sym, symLen);
    if (rule != NULL) {
        findingListPush(out, "fuzz.bin", 0, 0, rule);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FindingList findings;
    findingListInit(&findings);

    if (ianus_bin_detect(data, size) != IANUS_BIN_NONE) {
        ianus_bin_scan(data, size, fuzzBinSymbol, &findings);
    } else {
        scanBuffer((const char *)data, size, "fuzz.c", &findings);
    }

    /* Invarianti strutturali: file e rule non-NULL; coordinate (0,0) per binari
     * oppure (>=1, >=1) per file sorgente. */
    for (size_t i = 0; i < findings.count; i++) {
        const Finding *f = &findings.items[i];
        if (f->file == NULL || f->rule == NULL ||
            (f->line == 0) != (f->col == 0)) {
            abort();
        }
    }

    findingListFree(&findings);
    return 0;
}
