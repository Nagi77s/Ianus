/*
 * libFuzzer harness for the source lexer and the ELF64 / Mach-O parsers.
 * Build: make fuzz   Run: ./fuzz_ianus -max_total_time=60 fuzz/corpus
 * ASan/UBSan catch memory errors; the loop below checks structural invariants.
 */

#define IANUS_NO_MAIN
#define IANUS_LEXER_ONLY
#include "../src/ianus.c"

static void fuzzBinSymbol(const char *sym, size_t symLen,
                          IanusBinFormat fmt, int isImport, void *userdata) {
    (void)fmt;
    (void)isImport;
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

    /* Invariants: non-NULL file and rule; binaries report (0,0), sources (>=1,>=1). */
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
