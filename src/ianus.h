/* ianus.h -- types shared by every module, and the interface of each one.
 *
 * ianus answers one question about a C/C++ code base or a compiled binary:
 * where is the cryptography that a quantum computer would break, and how
 * urgently should each use be replaced?
 *
 * The program is a pipeline of small modules, each one a short story that
 * can be read on its own:
 *
 *   walk.c    finds the files to look at (directories, ignore rules).
 *   lexer.c   reads C source and spots crypto identifiers and the algorithm
 *             names passed as strings to APIs like EVP_MD_fetch().
 *   binary.c  reads the symbol tables of ELF and Mach-O files.
 *   rules.c   knows what we are looking for, and finds it fast.
 *   report.c  writes the results as text, JSON, CycloneDX CBOM or SARIF.
 *   util.c    memory helpers and the list of findings.
 *   ianus.c   the command line.
 *
 * Every module talks to the others only through this header. There are no
 * build flags that change what gets compiled: the tests and the fuzzer link
 * the same files the program does. */

#ifndef IANUS_H
#define IANUS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define IANUS_VERSION "1.3.2"

/* Exit codes follow grep: 0 nothing found, 1 something found, 2 trouble.
 * CI scripts already know this convention, so they can tell "the build
 * should fail" apart from "the scanner could not run". */
#define EXIT_CLEAN    0
#define EXIT_FINDINGS 1
#define EXIT_IO_ERROR 2

/* ------------------------------- Rules ---------------------------------- */

/* Risk tiers, ordered by how soon the code should change. The order is
 * part of the design: --fail-on compares tiers with '<=', so a smaller
 * value must always mean "more urgent".
 *
 * BROKEN_CLASSIC  Broken today, no quantum computer needed (MD5, DES...).
 * HNDL_CRITICAL   Key exchange and encryption. An attacker can record the
 *                 traffic now and decrypt it once a large quantum computer
 *                 exists: "Harvest Now, Decrypt Later". This is why these
 *                 come before signatures.
 * QUANTUM_SIG     Signatures. Shor's algorithm can forge them, but only
 *                 from the day the machine exists, not retroactively.
 * PQC_READY       NIST post-quantum primitives. Reported for the inventory,
 *                 never a failure. */
typedef enum {
    RISK_BROKEN_CLASSIC = 0,
    RISK_HNDL_CRITICAL  = 1,
    RISK_QUANTUM_SIG    = 2,
    RISK_PQC_READY      = 3
} RiskTier;

/* The shape of a post-quantum key exchange, a second axis next to the risk
 * tier. It is deliberately not a tier: --fail-on compares tiers with '<=',
 * and a form is not "more urgent" than another, it is a different question.
 *
 * HYBRID      Names a classical + ML-KEM combination (X25519MLKEM768). It
 *             stays safe if either of the two mathematical problems holds.
 * STANDALONE  Names ML-KEM alone. Quantum safe, but it rests on one
 *             assumption only, and some guidance asks for a hybrid during
 *             the transition. --require-hybrid turns this into a failure.
 * DRAFT       A pre-standard name (Kyber draft). Not FIPS 203: it must be
 *             replaced even though it is hybrid.
 * NONE        Unknown or not applicable. API calls such as
 *             crypto_kem_mlkem768_enc() stay here on purpose: the call alone
 *             cannot tell whether the library mixes in a classical secret,
 *             and guessing would give false comfort. */
typedef enum {
    PQ_NONE = 0,
    PQ_HYBRID,
    PQ_STANDALONE,
    PQ_DRAFT
} PqForm;

typedef struct {
    const char *symbol;     /* Identifier or algorithm name to match. */
    size_t symbolLen;       /* strlen(symbol), computed at compile time. */
    const char *algorithm;  /* Normalized name, e.g. "SHA-1". */
    RiskTier risk;
    int requireCall;        /* Match only if followed by '('. See rules.c. */
    const char *migration;  /* One line telling the reader what to do. */
    PqForm form;            /* Only meaningful for PQC_READY rules. */
} CryptoRule;

/* Some APIs take the algorithm as a string, so the identifier alone tells
 * us nothing: EVP_MD_fetch(NULL, "MD5", NULL). The lexer must look inside
 * the call, and how it reads the string depends on the API. */
typedef enum {
    DISPATCH_ALGO_NAME   = 0,  /* One name: "MD5", "ML-KEM-768". */
    DISPATCH_CIPHER_LIST = 1   /* OpenSSL list: "HIGH:!MD5:X25519". */
} DispatchKind;

typedef struct {
    const char *func;
    size_t funcLen;
    DispatchKind kind;
    int argIndex;       /* 0-based position of the argument that names the
                           algorithm. Needed for the agility count. */
} DispatchApi;

/* What an identifier means to us. The same name can be both a rule and a
 * dispatch API, so one lookup answers both questions. */
typedef struct {
    const char *name;
    size_t len;
    const CryptoRule *rule;     /* NULL if the identifier is not a rule. */
    const DispatchApi *disp;    /* NULL if it is not a dispatch API. */
} Symbol;

const Symbol *ruleLookup(const char *name, size_t len);
const CryptoRule *ruleFind(const char *name, size_t len);
const CryptoRule *ruleMatchAlgorithmName(const char *name, size_t len);
size_t ruleCount(void);
size_t ruleIndex(const CryptoRule *rule);
const CryptoRule *ruleAt(size_t index);
const DispatchApi *dispatchApiAt(size_t index);

/* ------------------------------ Findings -------------------------------- */

typedef enum {
    FINDING_SOURCE        = 0,  /* A line in a source file. */
    FINDING_BINARY_IMPORT = 1,  /* The binary calls the symbol. */
    FINDING_BINARY_EXPORT = 2   /* The binary implements the symbol. */
} FindingKind;

typedef struct {
    char *file;              /* Owned by the list. */
    size_t line;             /* 1-based. 0 for binaries, which have no lines. */
    size_t col;              /* 1-based. 0 for binaries. */
    const CryptoRule *rule;  /* Points into a static table, never freed. */
    FindingKind kind;
} Finding;

/* How the algorithm was chosen in the calls that take it by name, such as
 * EVP_MD_fetch(ctx, "SHA256", NULL). Source code only.
 *
 * "Fixed" means the name is written in the code: a string literal or an
 * ALL_CAPS constant. "Selectable" means the argument is a variable, a field
 * or a function result, so it can change without touching the call.
 *
 * Calls whose function name carries the algorithm (MD5_Init, EVP_sha256)
 * are not counted at all. The scanner only knows the vulnerable ones, and a
 * ratio over half the picture would flatter the code. It is a hint about
 * crypto-agility, not a proof: a variable may well hold a constant. */
typedef struct {
    size_t fixedSites;
    size_t selectableSites;
} AgilityStats;

typedef struct {
    Finding *items;
    size_t count;
    size_t capacity;
    AgilityStats agility;
    int scanIncomplete;     /* Detected scan error, not a coverage guarantee. */
} FindingList;

void *xmalloc(size_t size);
void *xrealloc(void *ptr, size_t size);
char *xstrdup(const char *s);

void findingListInit(FindingList *list);
void findingListFree(FindingList *list);
void findingListAdd(FindingList *list, const char *file, size_t line,
                    size_t col, const CryptoRule *rule, FindingKind kind);
int findingListFails(const FindingList *list, RiskTier failOn);
int findingListHasStandalone(const FindingList *list);

/* -------------------------------- Lexer --------------------------------- */

void lexScan(const char *buf, size_t len, const char *file, FindingList *out);

/* ------------------------------- Binaries ------------------------------- */

typedef enum {
    BIN_NONE = 0,
    BIN_ELF64,
    BIN_MACHO64,
    BIN_MACHO_FAT,
    BIN_UNSUPPORTED
} BinFormat;

/* Called once for every named symbol. isImport is 1 when the binary uses
 * the symbol without defining it, 0 when the binary defines it. */
typedef void binSymbolCallback(const char *sym, size_t len, int isImport,
                               void *privdata);

BinFormat binDetect(const uint8_t *buf, size_t len);
int binScan(const uint8_t *buf, size_t len, binSymbolCallback *cb,
            void *privdata);

/* --------------------------- Ignore patterns ---------------------------- */

typedef struct {
    char *pattern;
    int dirOnly;    /* Pattern ended with '/': directories only. */
    int anchored;   /* Pattern contains '/': match from the scan root. */
    int negated;    /* Pattern started with '!': re-include. */
} IgnoreRule;

typedef struct {
    IgnoreRule *rules;
    size_t count;
    size_t capacity;
} IgnoreList;

void ignoreInit(IgnoreList *list);
void ignoreFree(IgnoreList *list);
void ignoreAddLine(IgnoreList *list, const char *line);
int ignoreLoad(IgnoreList *list, const char *path);
int ignoreMatch(const IgnoreList *list, const char *path, int isDir);

/* ---------------------------- Directory walk ---------------------------- */

typedef struct {
    int includeExports;         /* Also report symbols a binary defines. */
    const IgnoreList *ignore;   /* NULL means ignore nothing. */
} ScanOptions;

int walkPath(const char *path, const ScanOptions *opt, FindingList *out,
             size_t *filesScanned);
int walkBinary(const char *path, const uint8_t *buf, size_t len,
                int includeExports, FindingList *out);

/* ------------------------------- Reports -------------------------------- */

void reportText(FILE *out, const FindingList *list, size_t filesScanned,
                int quiet);
void reportJson(FILE *out, const FindingList *list, size_t filesScanned);
void reportCbom(FILE *out, const FindingList *list, size_t filesScanned);
void reportSarif(FILE *out, const FindingList *list);

#endif
