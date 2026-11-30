/*
 * ianus_ignore.h - Supporto .ianusignore con glob matcher iterativo O(P*S).
 *
 * Scelte architetturali (stile antirez):
 * 1. Perché NON usare <fnmatch.h>?
 *    POSIX fnmatch() non supporta il globbing ricorsivo '**' (es. ricorsivo su sottodirectory con doppio asterisco)
 *    e presenta differenze sottili di comportamento tra BSD/macOS e GNU/Linux.
 * 2. Perché NON usare <regex.h>?
 *    Compilare decine di regex all'avvio aggiunge complessità e rischi di
 *    backtracking catastrofico (ReDoS) su path lunghi o patologici.
 * 3. Perché un matcher iterativo a doppio punto di backtrack invece della ricorsione?
 *    La ricorsione su glob come "a*a*a*a*b" degenera in tempo esponenziale e
 *    consuma stack. Tenendo due soli stati di backtrack ('*' intra-directory e
 *    '**' cross-directory), il matcher gira in spazio O(1), zero allocazioni
 *    nel hot-loop di scansione e tempo garantito O(P*S) nel caso peggiore.
 * 4. Semantica last-match-wins con '!':
 *    Come in .gitignore, le regole vengono valutate in ordine di apparizione;
 *    una regola preceduta da '!' può re-includere un file precedentemente escluso.
 */

#ifndef IANUS_IGNORE_H
#define IANUS_IGNORE_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *pattern;
    int dirOnly;   /* 1 se la regola termina con '/' (es. "vendor/") */
    int anchored;  /* 1 se contiene '/' interno -> matcha sul path relativo */
    int negated;   /* 1 se inizia con '!' -> annulla un'esclusione precedente */
} IgnoreRule;

typedef struct {
    IgnoreRule *rules;
    size_t count;
    size_t cap;
} IgnoreList;

static void ianusIgnoreInit(IgnoreList *list) {
    list->rules = NULL;
    list->count = 0;
    list->cap = 0;
}

static void ianusIgnoreFree(IgnoreList *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->rules[i].pattern);
    }
    free(list->rules);
    list->rules = NULL;
    list->count = 0;
    list->cap = 0;
}

/*
 * Matcher iterativo per glob stile .gitignore:
 *   - '?'  matcha esattamente un carattere diverso da '/'
 *   - '*'  matcha zero o più caratteri diversi da '/'
 *   - '**' matcha zero o più caratteri inclusi '/' (con '**\/' capace di
 *          matchare anche zero directory, così "**\/foo.c" matcha "foo.c").
 */
static int ianusGlobMatch(const char *pat, const char *str) {
    const char *p = pat;
    const char *s = str;
    const char *starPat = NULL;
    const char *starStr = NULL;
    const char *dstarPat = NULL;
    const char *dstarStr = NULL;
    int dstarSlash = 0;

    while (*s != '\0') {
        if (*p == '*' && p[1] == '*') {
            while (*p == '*') p++;
            if (*p == '/') {
                p++;
                dstarSlash = 1;
            } else {
                dstarSlash = 0;
            }
            dstarPat = p;
            dstarStr = s;
            /* Un nuovo '**' domina qualunque '*' precedente. */
            starPat = NULL;
            continue;
        }
        if (*p == '*') {
            p++;
            starPat = p;
            starStr = s;
            continue;
        }
        if ((*p == '?' && *s != '/') || (*p == *s)) {
            p++;
            s++;
            continue;
        }
        /* Backtrack 1: '*' singolo (non può mai attraversare '/') */
        if (starPat != NULL && *starStr != '/') {
            starStr++;
            s = starStr;
            p = starPat;
            continue;
        }
        /* Backtrack 2: '**' ricorsivo (può attraversare '/') */
        if (dstarPat != NULL) {
            if (dstarSlash) {
                /* Per '**\/' avanziamo al prossimo confine di directory ('/')
                 * così "**\/foo.c" non matcha erroneamente "barfoo.c". */
                while (*dstarStr != '\0' && *dstarStr != '/') dstarStr++;
                if (*dstarStr == '/') {
                    dstarStr++;
                    s = dstarStr;
                    p = dstarPat;
                    starPat = NULL;
                    continue;
                }
            } else if (*dstarStr != '\0') {
                dstarStr++;
                s = dstarStr;
                p = dstarPat;
                starPat = NULL;
                continue;
            }
        }
        return 0;
    }

    /* Consuma eventuali wildcard finali (*, **, **\/) rimasti nel pattern. */
    while (*p == '*') {
        if (p[1] == '*') {
            while (*p == '*') p++;
            if (*p == '/') p++;
        } else {
            p++;
        }
    }
    return (*p == '\0');
}

/* Aggiunge una singola riga di regola già letta (ignora commenti '#' e righe vuote). */
static void ianusIgnoreAddLine(IgnoreList *list, const char *rawLine) {
    size_t len = strlen(rawLine);

    /* Rimuove \r, \n e spazi/tab finali */
    while (len > 0 && (rawLine[len - 1] == '\n' || rawLine[len - 1] == '\r' ||
                       rawLine[len - 1] == ' '  || rawLine[len - 1] == '\t')) {
        len--;
    }

    /* Salta eventuali spazi iniziali */
    size_t start = 0;
    while (start < len && (rawLine[start] == ' ' || rawLine[start] == '\t')) {
        start++;
    }
    if (start >= len || rawLine[start] == '#') return;

    int negated = 0;
    if (rawLine[start] == '!') {
        negated = 1;
        start++;
        if (start >= len) return;
    }

    int dirOnly = 0;
    if (rawLine[len - 1] == '/') {
        dirOnly = 1;
        while (len > start && rawLine[len - 1] == '/') len--;
        if (start >= len) return;
    }

    /* Un '/' iniziale ancora la regola alla radice senza restare nel pattern */
    int anchored = 0;
    if (rawLine[start] == '/') {
        anchored = 1;
        start++;
        if (start >= len) return;
    }

    size_t plen = len - start;
    if (memchr(rawLine + start, '/', plen) != NULL) {
        anchored = 1;
    }

    if (list->count == list->cap) {
        size_t newCap = (list->cap == 0) ? 16u : list->cap * 2u;
        list->rules = (IgnoreRule *)xrealloc(list->rules, newCap * sizeof(*list->rules));
        list->cap = newCap;
    }

    char *copy = (char *)xmalloc(plen + 1u);
    memcpy(copy, rawLine + start, plen);
    copy[plen] = '\0';

    IgnoreRule *r = &list->rules[list->count++];
    r->pattern = copy;
    r->dirOnly = dirOnly;
    r->anchored = anchored;
    r->negated = negated;
}

/*
 * Carica un file .ianusignore.
 * Ritorna 0 se caricato con successo, 1 se il file non esiste (non è un errore
 * quando si tenta il caricamento automatico di ".ianusignore"), -1 su altri errori I/O.
 */
static int ianusIgnoreLoadFile(IgnoreList *list, const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) return 1;

    char buf[1024];
    while (fgets(buf, (int)sizeof(buf), fp) != NULL) {
        size_t n = strlen(buf);
        /* Se una riga supera 1023 byte, scartiamo il residuo fino a '\n'
         * invece di spezzarla in due regole false. */
        if (n == sizeof(buf) - 1u && buf[n - 1u] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') { /* skip */ }
            continue;
        }
        ianusIgnoreAddLine(list, buf);
    }

    int err = ferror(fp) ? -1 : 0;
    fclose(fp);
    return err;
}

/*
 * Valuta se 'path' deve essere ignorato.
 * - Normalizza prefissi "./" così "./vendor" e "vendor" si comportano allo stesso modo.
 * - Quando una directory matcha una regola dirOnly (es. "vendor/"), il chiamante
 *   pota l'intero sottoalbero prima ancora di chiamare opendir().
 */
static int ianusIgnoreMatch(const IgnoreList *list, const char *path, int isDir) {
    if (list == NULL || list->count == 0 || path == NULL) return 0;

    const char *norm = path;
    while (norm[0] == '.' && norm[1] == '/') norm += 2;
    while (norm[0] == '/') norm++;

    const char *slash = strrchr(norm, '/');
    const char *base = (slash != NULL) ? slash + 1 : norm;

    int ignored = 0;
    for (size_t i = 0; i < list->count; i++) {
        const IgnoreRule *r = &list->rules[i];
        if (r->dirOnly && !isDir) continue;

        const char *target = r->anchored ? norm : base;
        if (ianusGlobMatch(r->pattern, target)) {
            ignored = !r->negated;
        }
    }
    return ignored;
}

#endif /* IANUS_IGNORE_H */
