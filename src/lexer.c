/* lexer.c -- find crypto in C, C++ and Objective-C source.
 *
 * Why a lexer, and not grep or a real parser?
 *
 * grep finds "MD5_Init" in comments, in log messages and inside longer
 * names like my_MD5_Init. On real projects about two thirds of its matches
 * are of that kind (see docs/benchmarks.md). To tell code from comments and
 * strings we must at least tokenize the source.
 *
 * A real parser (libclang, tree-sitter) would understand more, but it needs
 * the code to compile, or at least to parse, and macro-heavy C often does
 * not: in our benchmark Semgrep silently lost real calls in such files.
 * It is also a large dependency. A lexer needs nothing: it does not care
 * whether the code compiles, it never gives up on a file, and it is fast.
 * The price is that we see names, not data flow. That is a deliberate trade.
 *
 * How it works: one left to right pass over the buffer. At every position we
 * decide what starts there (newline, comment, string, number, identifier),
 * skip over it as a unit, and only look closely at identifiers. There is no
 * backtracking, so the time is linear in the size of the file.
 *
 * The buffer is never copied and never assumed to be NUL terminated: every
 * access is checked against 'len'. A "source" file can contain anything,
 * including binary junk, and the fuzzer makes sure we survive it. */

#include <ctype.h>
#include <string.h>

#include "ianus.h"

/* Bound on how far we look past a dispatch API name for its arguments.
 * Without it, a file with thousands of unclosed '(' would make each call
 * scan to the end of the file, turning a linear pass into a quadratic one. */
#define DISPATCH_MAX_SCAN 1024

/* Dispatch calls rarely nest deeper than a few levels. Past this we stop:
 * it is cheaper than being clever, and real code never gets there. */
#define DISPATCH_MAX_DEPTH 32

static int isIdentChar(unsigned char c) {
    return isalnum(c) || c == '_';
}

/* Separators between entries of an OpenSSL cipher or group list. */
static int isListSeparator(char c) {
    return c == ':' || c == ',' || c == ';' || c == ' ';
}

/* Short rules like MD5 must be followed by '(' (see rules.c). Whitespace,
 * newlines included, may sit between the name and the parenthesis. */
static int isFollowedByParen(const char *buf, size_t len, size_t pos) {
    while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' ||
                         buf[pos] == '\r' || buf[pos] == '\n')) pos++;
    return pos < len && buf[pos] == '(';
}

/* ============================ C++ raw strings ============================= */

/* C++11 raw strings, R"delim( ... )delim", may contain quotes and
 * backslashes freely. Lexed as normal strings, the first inner '"' would
 * end them early and we would read the rest as code. They start with one
 * of these prefixes glued to the quote. */
static int isRawStringPrefix(const char *tok, size_t len) {
    switch (len) {
    case 1: return tok[0] == 'R';
    case 2: return tok[1] == 'R' && (tok[0] == 'L' || tok[0] == 'u' || tok[0] == 'U');
    case 3: return tok[0] == 'u' && tok[1] == '8' && tok[2] == 'R';
    default: return 0;
    }
}

/* Skip a raw string whose opening quote is at 'i'. Return the index after
 * the literal, or 0 if this is not a well formed opener, in which case the
 * caller lexes the text as usual. The standard limits the delimiter to 16
 * characters, which also bounds how much we read before giving up. */
static size_t skipRawString(const char *buf, size_t len, size_t i,
                            size_t *line, size_t *lineStart) {
    size_t delimStart = i + 1;
    size_t d = delimStart;
    while (d < len && d - delimStart <= 16 && buf[d] != '(' && buf[d] != ' ' &&
           buf[d] != ')' && buf[d] != '\\' && buf[d] != '\n') d++;
    if (d >= len || buf[d] != '(' || d - delimStart > 16) return 0;
    size_t delimLen = d - delimStart;

    for (size_t j = d + 1; j < len; j++) {
        if (buf[j] == '\n') {
            (*line)++;
            *lineStart = j + 1;
        } else if (buf[j] == ')' && j + 1 + delimLen < len &&
                   memcmp(buf + j + 1, buf + delimStart, delimLen) == 0 &&
                   buf[j + 1 + delimLen] == '"') {
            return j + 2 + delimLen;
        }
    }
    return len;     /* Unterminated: the rest of the file is the string. */
}

/* ===================== Algorithms passed as strings ======================= */

/* Check one string literal passed to a dispatch API. For a single name the
 * whole literal is the name. For an OpenSSL list we split it into entries
 * and honor the list syntax: "!MD5" and "-MD5" *disable* MD5. A hardened
 * configuration like "HIGH:!aNULL:!MD5:!RC4" is good practice, and
 * reporting it as a use of MD5 would punish exactly the people doing the
 * right thing. A leading '+' only moves an entry, so we drop it. */
static void checkAlgorithmString(const char *lit, size_t litLen,
                                 DispatchKind kind, const char *file,
                                 size_t line, size_t col, FindingList *out) {
    if (kind == DISPATCH_ALGO_NAME) {
        const CryptoRule *r = ruleMatchAlgorithmName(lit, litLen);
        if (r) findingListAdd(out, file, line, col, r, FINDING_SOURCE);
        return;
    }

    size_t i = 0;
    while (i < litLen) {
        while (i < litLen && isListSeparator(lit[i])) i++;
        size_t start = i;
        while (i < litLen && !isListSeparator(lit[i])) i++;
        if (i == start) continue;

        const char *entry = lit + start;
        size_t entryLen = i - start;
        if (entry[0] == '!' || entry[0] == '-') continue;
        if (entry[0] == '+') {
            entry++;
            entryLen--;
        }

        const CryptoRule *r = ruleMatchAlgorithmName(entry, entryLen);
        if (r) findingListAdd(out, file, line, col, r, FINDING_SOURCE);
    }
}

/* What we saw inside the argument that names the algorithm. */
struct ArgShape {
    size_t literals;        /* String literals, at any depth. */
    size_t idents;          /* Identifiers. */
    size_t lowerIdents;     /* Identifiers with a lowercase letter. */
};

/* Decide whether the algorithm was fixed in the code or can be changed by
 * whoever configures the program, and count it once per call. Only dispatch
 * calls get here, see AgilityStats in ianus.h for why.
 *
 * Fixed: it holds a string literal ("SHA256", or cond ? "A" : "B": both
 * names are in the code), or only ALL_CAPS identifiers, which by convention
 * are constants (OSSL_DIGEST_NAME_SHA2_256, NULL).
 * Selectable: anything else, such as name, cfg->hash or pick(cfg).
 *
 * This is a guess made from spelling. A variable can hold a constant, and
 * a constant can hide behind a lowercase macro like SN_sha256, so the
 * result is a hint about crypto-agility, never a verdict. An argument that
 * has no identifier and no literal (a number, an empty slot) counts for
 * nothing: a missing figure is better than an invented one. */
static void recordChoice(const struct ArgShape *a, FindingList *out) {
    if (a->literals > 0 || (a->idents > 0 && a->lowerIdents == 0))
        out->agility.fixedSites++;
    else if (a->idents > 0)
        out->agility.selectableSites++;
}

/* Called right after the lexer meets a dispatch API name ending at 'pos'.
 * Walk the argument list and check every string literal in it, at any
 * nesting depth, so EVP_MD_fetch(ctx, cond ? "SHA1" : "SHA256", NULL)
 * reports SHA1 too.
 *
 * This is a small lexer of its own, with its own cursor, so the main loop
 * is not disturbed: after we return it continues from 'pos' as if nothing
 * happened. It tracks line and column itself because the finding must point
 * at the string, which may be several lines below the function name. */
static void scanDispatchCall(const char *buf, size_t len, size_t pos,
                             size_t line, size_t col, const DispatchApi *api,
                             const char *file, FindingList *out) {
    DispatchKind kind = api->kind;
    size_t i = pos;
    size_t limit = (len - pos > DISPATCH_MAX_SCAN) ? pos + DISPATCH_MAX_SCAN : len;

    /* No '(' after the name means it is not a call: a function pointer,
     * a declaration, a mention in a macro. Nothing to read. */
    while (i < limit && (buf[i] == ' ' || buf[i] == '\t' ||
                         buf[i] == '\r' || buf[i] == '\n')) {
        if (buf[i] == '\n') { line++; col = 1; } else { col++; }
        i++;
    }
    if (i >= limit || buf[i] != '(') return;
    i++; col++;

    /* Agility: while we walk the arguments we also watch the one that names
     * the algorithm, see recordChoice(). 'argIdx' counts the top level
     * commas, so a comma inside pick(a, b) does not move it. */
    int depth = 1;
    int argIdx = 0;
    int onTarget = (api->argIndex == 0);
    struct ArgShape shape = {0, 0, 0};

    while (i < limit && depth > 0) {
        char c = buf[i];

        if (c == '/' && i + 1 < limit && buf[i + 1] == '/') {
            i += 2; col += 2;
            while (i < limit && buf[i] != '\n') { i++; col++; }
            continue;
        }
        if (c == '/' && i + 1 < limit && buf[i + 1] == '*') {
            i += 2; col += 2;
            while (i + 1 < limit && !(buf[i] == '*' && buf[i + 1] == '/')) {
                if (buf[i] == '\n') { line++; col = 1; } else { col++; }
                i++;
            }
            if (i + 1 >= limit) break;
            i += 2; col += 2;
            continue;
        }
        /* Skip char literals so that ')' or '"' inside them, as in
         * strchr(s, '"'), is not taken for syntax. */
        if (c == '\'') {
            i++; col++;
            while (i < limit && buf[i] != '\'') {
                if (buf[i] == '\\' && i + 1 < limit) {
                    if (buf[i + 1] == '\n') { line++; col = 1; } else { col += 2; }
                    i += 2;
                } else {
                    if (buf[i] == '\n') { line++; col = 1; } else { col++; }
                    i++;
                }
            }
            if (i < limit) { i++; col++; }
            continue;
        }
        if (c == '"') {
            size_t litLine = line, litCol = col;
            i++; col++;
            size_t litStart = i;
            while (i < limit && buf[i] != '"') {
                if (buf[i] == '\\' && i + 1 < limit) {
                    if (buf[i + 1] == '\n') { line++; col = 1; } else { col += 2; }
                    i += 2;
                } else {
                    if (buf[i] == '\n') { line++; col = 1; } else { col++; }
                    i++;
                }
            }
            /* A string cut by the scan limit is not checked: half a name
             * could match the wrong rule. */
            if (i < limit && buf[i] == '"') {
                checkAlgorithmString(buf + litStart, i - litStart, kind, file,
                                     litLine, litCol, out);
                if (onTarget) shape.literals++;
                i++; col++;
            }
            continue;
        }

        /* Identifiers only matter inside the algorithm argument. They are
         * consumed whole so that "NAME" in "SN_NAME" is not seen twice. */
        if (isalpha((unsigned char)c) || c == '_') {
            int hasLower = 0;
            while (i < limit && isIdentChar((unsigned char)buf[i])) {
                if (islower((unsigned char)buf[i])) hasLower = 1;
                i++; col++;
            }
            if (onTarget) {
                shape.idents++;
                if (hasLower) shape.lowerIdents++;
            }
            continue;
        }

        if (c == ',' && depth == 1) {
            if (onTarget) recordChoice(&shape, out);
            argIdx++;
            onTarget = (argIdx == api->argIndex);
            shape.literals = shape.idents = shape.lowerIdents = 0;
        }

        if (c == '(') {
            if (++depth > DISPATCH_MAX_DEPTH) break;
        } else if (c == ')') {
            if (depth == 1 && onTarget) recordChoice(&shape, out);
            depth--;
        }
        if (c == '\n') { line++; col = 1; } else { col++; }
        i++;
    }
}

/* ================================ The lexer =============================== */

/* Skip a backslash-newline (LF or CRLF) at 'i', if there is one, updating
 * the line count. Return how many bytes were skipped, 0 if none. Callers
 * test for the backslash before calling, so that ordinary characters, by
 * far the common case inside comments and strings, cost no call. In C a
 * backslash at the end of a line glues it to the next one, so a "//"
 * comment or a string can continue on the following line. */
static size_t skipLineSplice(const char *buf, size_t len, size_t i,
                             size_t *line, size_t *lineStart) {
    if (buf[i] != '\\' || i + 1 >= len) return 0;
    size_t n = 0;
    if (buf[i + 1] == '\n') n = 2;
    else if (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n') n = 3;
    if (n) {
        (*line)++;
        *lineStart = i + n;
    }
    return n;
}

/* Scan one file already in memory and append what we find to 'out'.
 * Lines and columns are 1-based, like compilers report them, so the output
 * can be clicked in an editor. */
void lexScan(const char *buf, size_t len, const char *file, FindingList *out) {
    size_t i = 0;
    size_t line = 1;
    size_t lineStart = 0;   /* Offset where the current line begins. */

    while (i < len) {
        unsigned char c = (unsigned char)buf[i];

        if (c == '\n') {
            line++;
            lineStart = ++i;
            continue;
        }

        /* "//" comment: up to the end of the line, splices included. */
        if (c == '/' && i + 1 < len && buf[i + 1] == '/') {
            i += 2;
            while (i < len) {
                if (buf[i] == '\\') {
                    size_t n = skipLineSplice(buf, len, i, &line, &lineStart);
                    if (n) { i += n; continue; }
                }
                if (buf[i] == '\n') break;
                i++;
            }
            continue;
        }

        /* Block comment. An unterminated one swallows the rest of the file,
         * which is what the compiler would do too. */
        if (c == '/' && i + 1 < len && buf[i + 1] == '*') {
            i += 2;
            while (i < len) {
                if (buf[i] == '*' && i + 1 < len && buf[i + 1] == '/') {
                    i += 2;
                    break;
                }
                if (buf[i] == '\n') {
                    line++;
                    lineStart = i + 1;
                }
                i++;
            }
            continue;
        }

        /* String or char literal. Escapes are skipped two bytes at a time,
         * so "\"" and '\'' do not end the literal. A raw newline also does
         * not end it: that is invalid C, but stopping there would make us
         * read the rest of a broken string as code. */
        if (c == '"' || c == '\'') {
            char quote = (char)c;
            i++;
            while (i < len) {
                if (buf[i] == '\\') {
                    size_t n = skipLineSplice(buf, len, i, &line, &lineStart);
                    if (n) { i += n; continue; }
                    if (i + 1 < len) { i += 2; continue; }
                }
                if (buf[i] == quote) { i++; break; }
                if (buf[i] == '\n') {
                    line++;
                    lineStart = i + 1;
                }
                i++;
            }
            continue;
        }

        /* Numbers are lexed as a whole "pp-number" (digits, letters, '.',
         * exponent signs) mostly for one reason: C++14 digit separators.
         * In 1'000'000 the quote is part of the number. Seen on its own it
         * would open a char literal that runs to the next quote in the file,
         * silently hiding the code in between. */
        if (isdigit(c) || (c == '.' && i + 1 < len && isdigit((unsigned char)buf[i + 1]))) {
            i++;
            while (i < len) {
                unsigned char n = (unsigned char)buf[i];
                if (isIdentChar(n) || n == '.') {
                    i++;
                } else if (n == '\'' && i + 1 < len && isIdentChar((unsigned char)buf[i + 1])) {
                    i += 2;
                } else if ((n == '+' || n == '-') &&
                           (buf[i - 1] == 'e' || buf[i - 1] == 'E' ||
                            buf[i - 1] == 'p' || buf[i - 1] == 'P')) {
                    i++;
                } else {
                    break;
                }
            }
            continue;
        }

        /* Identifier. This is the only token we actually look at. */
        if (isalpha(c) || c == '_') {
            size_t start = i;
            size_t col = start - lineStart + 1;
            while (i < len && isIdentChar((unsigned char)buf[i])) i++;

            if (i < len && buf[i] == '"' && isRawStringPrefix(buf + start, i - start)) {
                size_t end = skipRawString(buf, len, i, &line, &lineStart);
                if (end) {
                    i = end;
                    continue;
                }
            }

            const Symbol *sym = ruleLookup(buf + start, i - start);
            if (sym == NULL) continue;      /* The common case. */

            const CryptoRule *rule = sym->rule;
            if (rule && (!rule->requireCall || isFollowedByParen(buf, len, i)))
                findingListAdd(out, file, line, col, rule, FINDING_SOURCE);
            if (sym->disp)
                scanDispatchCall(buf, len, i, line, col + (i - start),
                                 sym->disp, file, out);
            continue;
        }

        i++;    /* Punctuation, whitespace, anything else. */
    }
}
