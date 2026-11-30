/*
 * ianus_ignore.h - .ianusignore support (a practical subset of .gitignore).
 *
 * - fnmatch() is not used: POSIX has no '**' and BSD/GNU behaviour differs.
 * - The matcher is iterative with two backtrack points ('*' within a path
 *   segment, '**' across segments): O(1) space and O(P*S) worst-case time,
 *   unlike a naive recursive glob that goes exponential on "a*a*a*a*b".
 * - Rules are evaluated in order, last match wins; '!' re-includes a path.
 * - Patterns containing '/' are anchored to the scan root; others match the
 *   basename at any depth.
 */

#ifndef IANUS_IGNORE_H
#define IANUS_IGNORE_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *pattern;
    int dirOnly;   /* pattern ended with '/': match directories only */
    int anchored;  /* contains '/': match the path relative to the root */
    int negated;   /* started with '!': re-include */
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
 * Glob matcher:
 *   '?'   one character other than '/'
 *   '*'   zero or more characters other than '/'
 *   '**'  zero or more characters including '/'; a leading "**\/" also
 *         matches zero directories, so "**\/foo.c" matches "foo.c".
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
            /* a new '**' supersedes any earlier '*' */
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
        /* backtrack 1: '*' never crosses '/' */
        if (starPat != NULL && *starStr != '/') {
            starStr++;
            s = starStr;
            p = starPat;
            continue;
        }
        /* backtrack 2: '**' may cross '/' */
        if (dstarPat != NULL) {
            if (dstarSlash) {
                /* for '**\/' resume at the next directory boundary, so that
                 * "**\/foo.c" does not match "barfoo.c" */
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

    /* trailing wildcards (*, **, **\/) match the empty string */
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

/* Parses one line of an ignore file; blank lines and '#' comments are skipped. */
static void ianusIgnoreAddLine(IgnoreList *list, const char *rawLine) {
    size_t len = strlen(rawLine);

    /* strip trailing CR/LF and blanks */
    while (len > 0 && (rawLine[len - 1] == '\n' || rawLine[len - 1] == '\r' ||
                       rawLine[len - 1] == ' '  || rawLine[len - 1] == '\t')) {
        len--;
    }

    /* skip leading blanks */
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

    /* a leading '/' anchors the rule and is dropped from the pattern */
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
 * Loads an ignore file. Returns 0 on success, 1 if it does not exist (not an
 * error for the implicit ".ianusignore"), -1 on any other I/O error.
 */
static int ianusIgnoreLoadFile(IgnoreList *list, const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) return 1;

    char buf[1024];
    while (fgets(buf, (int)sizeof(buf), fp) != NULL) {
        size_t n = strlen(buf);
        /* drop over-long lines entirely rather than splitting them */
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
 * Returns 1 if `path` (relative to the scan root) is ignored. Leading "./"
 * is normalised away. When a directory matches, the caller prunes the whole
 * subtree without opening it.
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
