/*
 * Harness libFuzzer per il lexer C zero-copy di ianus.
 *
 * Definiamo sia IANUS_NO_MAIN che IANUS_LEXER_ONLY così compiliamo solo il
 * motore di scansione in memoria senza warning -Wunused-function sulle API I/O.
 * Verifica memory safety (ASan/UBSan) e invarianti strutturali su input casuali.
 */

#define IANUS_NO_MAIN
#define IANUS_LEXER_ONLY
#include "../src/ianus.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FindingList findings;
    findingListInit(&findings);

    scanBuffer((const char *)data, size, "fuzz.c", &findings);

    /* Invarianti strutturali: nessun puntatore NULL e coordinate sempre >= 1. */
    for (size_t i = 0; i < findings.count; i++) {
        const Finding *f = &findings.items[i];
        if (f->file == NULL || f->rule == NULL || f->line == 0 || f->col == 0) {
            abort();
        }
    }

    findingListFree(&findings);
    return 0;
}
