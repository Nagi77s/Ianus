/* fuzz_ianus.c -- libFuzzer harness for the lexer and the binary readers.
 *
 * These are the two parts of ianus that read untrusted bytes, so they are
 * the two parts that must never crash, hang or read out of bounds, whatever
 * the input. libFuzzer generates inputs, AddressSanitizer and UBSan catch
 * memory and arithmetic errors, and the loop at the end checks that every
 * finding is well formed.
 *
 *   make fuzz && ./fuzz_ianus -max_total_time=60 examples */

#include <stdlib.h>

#include "../src/ianus.h"

static void onSymbol(const char *sym, size_t len, int isImport, void *privdata) {
    (void)isImport;
    const CryptoRule *rule = ruleFind(sym, len);
    if (rule) findingListAdd(privdata, "fuzz.bin", 0, 0, rule, FINDING_BINARY_IMPORT);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FindingList findings;
    findingListInit(&findings);

    if (binDetect(data, size) != BIN_NONE)
        binScan(data, size, onSymbol, &findings);
    else
        lexScan((const char *)data, size, "fuzz.c", &findings);

    /* Sources have both line and column, binaries neither. */
    for (size_t i = 0; i < findings.count; i++) {
        const Finding *f = &findings.items[i];
        if (f->file == NULL || f->rule == NULL || (f->line == 0) != (f->col == 0))
            abort();
    }

    findingListFree(&findings);
    return 0;
}
