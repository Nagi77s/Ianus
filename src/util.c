/* util.c -- memory helpers and the list of findings.
 *
 * ianus is a command line tool that runs for a fraction of a second. If
 * malloc() fails there is nothing useful to recover, so the x* wrappers
 * print a message and exit. This removes an error path from every caller,
 * which is worth more than the theoretical ability to survive OOM. */

#include <stdlib.h>
#include <string.h>

#include "ianus.h"

void *xmalloc(size_t size) {
    void *ptr = malloc(size);
    if (ptr == NULL) {
        fprintf(stderr, "ianus: out of memory allocating %zu bytes\n", size);
        exit(EXIT_IO_ERROR);
    }
    return ptr;
}

void *xrealloc(void *ptr, size_t size) {
    void *newptr = realloc(ptr, size);
    if (newptr == NULL) {
        fprintf(stderr, "ianus: out of memory reallocating %zu bytes\n", size);
        exit(EXIT_IO_ERROR);
    }
    return newptr;
}

/* strdup() is POSIX, not C99, so we carry our own. */
char *xstrdup(const char *s) {
    size_t len = strlen(s);
    char *copy = xmalloc(len + 1);
    memcpy(copy, s, len + 1);
    return copy;
}

void findingListInit(FindingList *list) {
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
    list->scanIncomplete = 0;
    list->agility.fixedSites = 0;
    list->agility.selectableSites = 0;
}

void findingListFree(FindingList *list) {
    for (size_t i = 0; i < list->count; i++) free(list->items[i].file);
    free(list->items);
    findingListInit(list);
}

/* Append a finding. The array doubles when full, so adding N findings
 * costs O(N) overall. The file name is copied because callers build paths
 * in temporary buffers that are freed as the walk goes on. */
void findingListAdd(FindingList *list, const char *file, size_t line,
                    size_t col, const CryptoRule *rule, FindingKind kind) {
    if (list->count == list->capacity) {
        size_t newcap = list->capacity ? list->capacity * 2 : 32;
        if (newcap > SIZE_MAX / sizeof(Finding)) {
            fprintf(stderr, "ianus: finding list capacity overflow\n");
            exit(EXIT_IO_ERROR);
        }
        list->items = xrealloc(list->items, newcap * sizeof(Finding));
        list->capacity = newcap;
    }

    Finding *f = &list->items[list->count++];
    f->file = xstrdup(file);
    f->line = line;
    f->col = col;
    f->rule = rule;
    f->kind = kind;
}

/* Return 1 if any finding is at least as urgent as 'failOn'. Tiers are
 * ordered by urgency (see ianus.h), so "at least as urgent" is '<='.
 * PQC_READY findings are an inventory, not a problem, so they never fail. */
int findingListFails(const FindingList *list, RiskTier failOn) {
    for (size_t i = 0; i < list->count; i++) {
        RiskTier risk = list->items[i].rule->risk;
        if (risk != RISK_PQC_READY && risk <= failOn) return 1;
    }
    return 0;
}

/* --require-hybrid: is any key exchange named as ML-KEM alone? Drafts do
 * not count here. They are hybrid, and wrong for another reason that the
 * report already shows on its own line. */
int findingListHasStandalone(const FindingList *list) {
    for (size_t i = 0; i < list->count; i++)
        if (list->items[i].rule->form == PQ_STANDALONE) return 1;
    return 0;
}
