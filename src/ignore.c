/* ignore.c -- .ianusignore: skip vendored code, tests, generated files.
 *
 * The syntax is the part of .gitignore that people actually use, so a user
 * can often copy lines from one file to the other:
 *
 *   vendor/          a trailing '/' matches directories only
 *   *.pb.c           '*' matches within one path segment
 *   **\/test_*.c     '**' matches across segments
 *   src/gen/         a '/' inside anchors the pattern to the scan root
 *   !vendor/ours/    a leading '!' re-includes; the last match wins
 *
 * (The backslash in "**\/" above only keeps this comment from ending.)
 *
 * We do not use fnmatch(): POSIX has no '**', and the BSD and GNU versions
 * disagree on details. Our matcher is small enough to own. */

#include <stdlib.h>
#include <string.h>

#include "ianus.h"

void ignoreInit(IgnoreList *list) {
    list->rules = NULL;
    list->count = 0;
    list->capacity = 0;
}

void ignoreFree(IgnoreList *list) {
    for (size_t i = 0; i < list->count; i++) free(list->rules[i].pattern);
    free(list->rules);
    ignoreInit(list);
}

/* Match 'str' against a glob 'pat'.
 *
 * The usual recursive glob matcher is short, but on patterns like
 * "a*a*a*a*b" it backtracks into exponential time. This one is iterative:
 * it only remembers the last '*' and the last '**' seen, and on a mismatch
 * it retries from there, one character further. That bounds the work to
 * O(len(pat) * len(str)) and the memory to a few pointers.
 *
 * Two restart points are needed because the wildcards differ: '*' may not
 * cross a '/', '**' may. */
static int globMatch(const char *pat, const char *str) {
    const char *p = pat, *s = str;
    const char *starP = NULL, *starS = NULL;      /* Last '*'. */
    const char *dstarP = NULL, *dstarS = NULL;    /* Last '**'. */
    int dstarSlash = 0;                           /* Was it "**\/"? */

    while (*s) {
        if (p[0] == '*' && p[1] == '*') {
            while (*p == '*') p++;
            dstarSlash = (*p == '/');
            if (dstarSlash) p++;
            dstarP = p;
            dstarS = s;
            starP = NULL;   /* A '**' makes any earlier '*' irrelevant. */
            continue;
        }
        if (*p == '*') {
            starP = ++p;
            starS = s;
            continue;
        }
        if ((*p == '?' && *s != '/') || *p == *s) {
            p++;
            s++;
            continue;
        }

        /* Mismatch: let the last '*' eat one more character, unless that
         * character is a '/', which '*' cannot cross. */
        if (starP && *starS != '/') {
            s = ++starS;
            p = starP;
            continue;
        }

        /* Otherwise let the last '**' eat more. For "**\/" we jump to the
         * next directory boundary, not to the next character: "**\/foo.c"
         * must match "a/foo.c" but not "barfoo.c". */
        if (dstarP) {
            if (dstarSlash) {
                while (*dstarS && *dstarS != '/') dstarS++;
                if (*dstarS == '/') {
                    s = ++dstarS;
                    p = dstarP;
                    starP = NULL;
                    continue;
                }
            } else if (*dstarS) {
                s = ++dstarS;
                p = dstarP;
                starP = NULL;
                continue;
            }
        }
        return 0;
    }

    /* The string is over. Whatever is left of the pattern must be able to
     * match nothing: only '*', '**' and "**\/" can. */
    while (*p == '*') {
        if (p[1] == '*') {
            while (*p == '*') p++;
            if (*p == '/') p++;
        } else {
            p++;
        }
    }
    return *p == '\0';
}

/* Parse one line of an ignore file and add it to the list. Blank lines and
 * '#' comments are skipped. */
void ignoreAddLine(IgnoreList *list, const char *line) {
    size_t len = strlen(line);
    while (len > 0 && strchr("\n\r \t", line[len - 1])) len--;

    size_t start = 0;
    while (start < len && (line[start] == ' ' || line[start] == '\t')) start++;
    if (start >= len || line[start] == '#') return;

    int negated = 0;
    if (line[start] == '!') {
        negated = 1;
        if (++start >= len) return;
    }

    int dirOnly = 0;
    if (line[len - 1] == '/') {
        dirOnly = 1;
        while (len > start && line[len - 1] == '/') len--;
        if (start >= len) return;
    }

    /* A leading '/' only says "anchored"; it is not part of the path. */
    int anchored = 0;
    if (line[start] == '/') {
        anchored = 1;
        if (++start >= len) return;
    }

    /* Like .gitignore, a pattern with a '/' in the middle is a path from the
     * root. Without one it is a name that can appear at any depth. */
    size_t plen = len - start;
    if (memchr(line + start, '/', plen)) anchored = 1;

    if (list->count == list->capacity) {
        list->capacity = list->capacity ? list->capacity * 2 : 16;
        list->rules = xrealloc(list->rules, list->capacity * sizeof(IgnoreRule));
    }

    IgnoreRule *r = &list->rules[list->count++];
    r->pattern = xmalloc(plen + 1);
    memcpy(r->pattern, line + start, plen);
    r->pattern[plen] = '\0';
    r->dirOnly = dirOnly;
    r->anchored = anchored;
    r->negated = negated;
}

/* Load an ignore file. Return 0 on success, 1 if the file does not exist,
 * -1 on a read error. "Does not exist" is separate from "error" because the
 * default .ianusignore is optional, while a file named with --ignore-file
 * must be there: the caller decides which case is fatal. */
int ignoreLoad(IgnoreList *list, const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) return 1;

    char buf[1024];
    while (fgets(buf, (int)sizeof(buf), fp)) {
        /* A line longer than the buffer would come back in two pieces,
         * and the second piece would become a pattern nobody wrote. Drop
         * such lines whole instead: no real pattern is that long. */
        size_t n = strlen(buf);
        if (n == sizeof(buf) - 1 && buf[n - 1] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {}
            continue;
        }
        ignoreAddLine(list, buf);
    }

    int err = ferror(fp) ? -1 : 0;
    fclose(fp);
    return err;
}

/* Return 1 if 'path', relative to the scan root, is ignored. When this
 * returns 1 for a directory, the walker skips the whole subtree without
 * opening it, which is the point: vendored trees can be huge. */
int ignoreMatch(const IgnoreList *list, const char *path, int isDir) {
    if (list == NULL || list->count == 0 || path == NULL) return 0;

    while (path[0] == '.' && path[1] == '/') path += 2;
    while (path[0] == '/') path++;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;

    int ignored = 0;
    for (size_t i = 0; i < list->count; i++) {
        const IgnoreRule *r = &list->rules[i];
        if (r->dirOnly && !isDir) continue;
        if (globMatch(r->pattern, r->anchored ? path : base))
            ignored = !r->negated;
    }
    return ignored;
}
