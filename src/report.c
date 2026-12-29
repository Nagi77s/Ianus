/* report.c -- write the findings for people and for machines.
 *
 * Four formats, one per audience:
 *
 *   text   For a terminal. file:line:col first, so editors can jump to it.
 *   JSON   For scripts. A flat, stable list.
 *   CBOM   For compliance. OWASP CycloneDX 1.6 "Cryptography Bill of
 *          Materials", the format post-quantum migration programs ask for.
 *   SARIF  For GitHub code scanning, which turns each finding into an alert
 *          on the exact line of a pull request.
 *
 * Every writer streams straight to a FILE*. Building a JSON tree in memory
 * first would need a JSON library, and we never read JSON, we only write it.
 * The price is that each writer must get commas and brackets right by hand,
 * which is why the CI validates CBOM and SARIF output against the official
 * schemas. */

#define _POSIX_C_SOURCE 200809L     /* gmtime_r(), getpid(). */

#include <ctype.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ianus.h"

static const char *riskTierName(RiskTier risk) {
    switch (risk) {
    case RISK_BROKEN_CLASSIC: return "BROKEN-CLASSIC";
    case RISK_HNDL_CRITICAL:  return "HNDL-CRITICAL";
    case RISK_QUANTUM_SIG:    return "QUANTUM-SIGNATURE";
    case RISK_PQC_READY:      return "PQC-READY";
    }
    return "UNKNOWN";
}

static const char *findingKindName(FindingKind kind) {
    switch (kind) {
    case FINDING_SOURCE:        return "source";
    case FINDING_BINARY_IMPORT: return "binary-import";
    case FINDING_BINARY_EXPORT: return "binary-export";
    }
    return "unknown";
}

/* The form is omitted for rules that have none, so output for classical
 * findings stays exactly as it was. */
static const char *pqFormName(PqForm form) {
    switch (form) {
    case PQ_HYBRID:     return "hybrid";
    case PQ_STANDALONE: return "standalone";
    case PQ_DRAFT:      return "draft";
    case PQ_NONE:       break;
    }
    return NULL;
}

/* Write 's' as a JSON string, quotes included. File names are the only
 * text that does not come from our own tables, and on Unix they may hold
 * any byte but '/' and NUL, so every control character must be escaped. */
static void jsonString(FILE *out, const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out); break;
        case '\f': fputs("\\f", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
            if (*p < 0x20) fprintf(out, "\\u%04x", (unsigned int)*p);
            else fputc(*p, out);
            break;
        }
    }
    fputc('"', out);
}

/* Count findings per risk tier. The tier is the index into 'n'. */
static void countByRisk(const FindingList *list, size_t n[4]) {
    n[0] = n[1] = n[2] = n[3] = 0;
    for (size_t i = 0; i < list->count; i++) n[list->items[i].rule->risk]++;
}

/* ================================== Text ================================== */

/* One line per finding, then a summary. Sources print as file:line:col,
 * the format compilers use, so editors and terminals make it clickable. */
void reportText(FILE *out, const FindingList *list, size_t filesScanned,
                int quiet) {
    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        const char *form = pqFormName(f->rule->form);
        char tag[24] = "";
        if (form) snprintf(tag, sizeof(tag), " [%s]", form);
        if (f->kind == FINDING_SOURCE) {
            fprintf(out, "[%s] %s:%zu:%zu: %s (%s)%s -> %s\n",
                    riskTierName(f->rule->risk), f->file, f->line, f->col,
                    f->rule->symbol, f->rule->algorithm, tag, f->rule->migration);
        } else {
            fprintf(out, "[%s] %s: %s %s (%s)%s -> %s\n",
                    riskTierName(f->rule->risk), f->file,
                    f->kind == FINDING_BINARY_IMPORT ? "imports" : "exports",
                    f->rule->symbol, f->rule->algorithm, tag, f->rule->migration);
        }
    }

    if (list->scanIncomplete) fprintf(out, "ianus: incomplete scan; findings are partial\n");
    if (quiet) return;
    size_t n[4];
    countByRisk(list, n);
    fprintf(out, "%sianus %s: scanned %zu file(s), %zu finding(s) "
            "[broken-classic: %zu, hndl-critical: %zu, quantum-signature: %zu, pqc-ready: %zu]\n",
            list->count > 0 ? "\n" : "", IANUS_VERSION, filesScanned, list->count,
            n[RISK_BROKEN_CLASSIC], n[RISK_HNDL_CRITICAL], n[RISK_QUANTUM_SIG], n[RISK_PQC_READY]);

    /* Only when there is something to say: with no lookup by name in the
     * source, a ratio would be 0/0 and any number we printed would be made up. */
    size_t sites = list->agility.fixedSites + list->agility.selectableSites;
    if (sites > 0)
        fprintf(out, "agility (heuristic): %zu of %zu algorithm lookups by name take a value "
                "chosen at run time\n", list->agility.selectableSites, sites);
}

/* ================================== JSON ================================== */

/* A summary object and a flat array of findings. Binary findings have no
 * line or column, so those keys are omitted rather than set to 0, which a
 * script could mistake for a real position. */
void reportJson(FILE *out, const FindingList *list, size_t filesScanned) {
    size_t n[4];
    countByRisk(list, n);

    fprintf(out, "{\n");
    fprintf(out, "  \"tool\": \"ianus\",\n");
    fprintf(out, "  \"version\": \"%s\",\n", IANUS_VERSION);
    fprintf(out, "  \"summary\": {\n");
    fprintf(out, "    \"files_scanned\": %zu,\n", filesScanned);
    fprintf(out, "    \"scan_complete\": %s,\n", list->scanIncomplete ? "false" : "true");
    fprintf(out, "    \"total_findings\": %zu,\n", list->count);
    fprintf(out, "    \"broken_classic\": %zu,\n", n[RISK_BROKEN_CLASSIC]);
    fprintf(out, "    \"hndl_critical\": %zu,\n", n[RISK_HNDL_CRITICAL]);
    fprintf(out, "    \"quantum_signature\": %zu,\n", n[RISK_QUANTUM_SIG]);
    fprintf(out, "    \"pqc_ready\": %zu,\n", n[RISK_PQC_READY]);
    fprintf(out, "    \"agility\": { \"fixed\": %zu, \"selectable\": %zu }\n",
            list->agility.fixedSites, list->agility.selectableSites);
    fprintf(out, "  },\n");
    fprintf(out, "  \"findings\": [\n");

    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"file\": ");
        jsonString(out, f->file);
        fprintf(out, ",\n");
        fprintf(out, "      \"kind\": \"%s\",\n", findingKindName(f->kind));
        if (f->kind == FINDING_SOURCE) {
            fprintf(out, "      \"line\": %zu,\n", f->line);
            fprintf(out, "      \"column\": %zu,\n", f->col);
        }
        fprintf(out, "      \"symbol\": ");
        jsonString(out, f->rule->symbol);
        fprintf(out, ",\n");
        fprintf(out, "      \"algorithm\": ");
        jsonString(out, f->rule->algorithm);
        fprintf(out, ",\n");
        fprintf(out, "      \"risk_tier\": \"%s\",\n", riskTierName(f->rule->risk));
        if (pqFormName(f->rule->form))
            fprintf(out, "      \"pq_form\": \"%s\",\n", pqFormName(f->rule->form));
        fprintf(out, "      \"migration\": ");
        jsonString(out, f->rule->migration);
        fprintf(out, "\n    }%s\n", (i + 1 < list->count) ? "," : "");
    }

    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
}

/* ============================ CycloneDX CBOM ============================== */

/* What CycloneDX wants to know about each algorithm. An OID is given only
 * where one well known OID exists. Families like ML-KEM, or TLS group names
 * like X25519MLKEM768, have none, and an invented OID would be worse than
 * no OID: tools would trust it. */
typedef struct {
    const char *algorithm;
    const char *primitive;      /* CycloneDX 1.6 algorithmProperties.primitive */
    const char *oid;            /* NULL when no single OID applies */
    int classicalBits;          /* classicalSecurityLevel */
    int nistQuantumLevel;       /* nistQuantumSecurityLevel (0, 1, 3, 5) */
} CbomAlgoMeta;

static const CbomAlgoMeta cbomAlgoTable[] = {
    /* Broken classic */
    { "MD5",              "hash",          "1.2.840.113549.2.5",   0, 0 },
    { "MD4",              "hash",          "1.2.840.113549.2.4",   0, 0 },
    { "SHA-1",            "hash",          "1.3.14.3.2.26",        0, 0 },
    { "DES",              "block-cipher",  "1.3.14.3.2.7",        56, 0 },
    { "3DES",             "block-cipher",  "1.2.840.113549.3.7", 112, 0 },
    { "RC4",              "stream-cipher", "1.2.840.113549.3.4",   0, 0 },
    { "Blowfish",         "block-cipher",  "1.3.6.1.4.1.3029.1.2",64, 0 },
    { "Export-Cipher",    "other",         NULL,                  40, 0 },

    /* HNDL-critical key exchange / public-key encryption */
    { "RSA",              "pke",           "1.2.840.113549.1.1.1",112, 0 },
    { "DH",               "key-agree",     "1.2.840.113549.1.3.1",112, 0 },
    { "ECDH",             "key-agree",     "1.2.840.10045.2.1",   128, 0 },
    { "ECC",              "other",         "1.2.840.10045.2.1",   128, 0 },
    { "ECDH-P256",        "key-agree",     "1.2.840.10045.3.1.7", 128, 0 },
    { "ECDH-P384",        "key-agree",     "1.3.132.0.34",        192, 0 },
    { "X25519",           "key-agree",     "1.3.101.110",         128, 0 },
    { "X448",             "key-agree",     "1.3.101.111",         224, 0 },

    /* Quantum-vulnerable digital signatures */
    { "RSA-SIG",          "signature",     "1.2.840.113549.1.1.11",112, 0 },
    { "ECDSA",            "signature",     "1.2.840.10045.4.3.2", 128, 0 },
    { "Ed25519",          "signature",     "1.3.101.112",         128, 0 },
    { "Ed448",            "signature",     "1.3.101.113",         224, 0 },
    { "DSA",              "signature",     "1.2.840.10040.4.1",   112, 0 },

    /* Post-quantum standardized primitives (NIST FIPS 203/204/205 & TLS 1.3 hybrids) */
    { "X25519MLKEM768",   "kem",           NULL,                  128, 3 },
    { "SecP256r1MLKEM768","kem",           NULL,                  128, 3 },
    { "SecP384r1MLKEM1024","kem",          NULL,                  192, 5 },
    { "ML-KEM",           "kem",           NULL,                  192, 3 },
    { "ML-DSA",           "signature",     NULL,                  192, 3 },
    { "SLH-DSA",          "signature",     NULL,                  192, 3 },
    { "ML-DSA/SLH-DSA",   "signature",     NULL,                  192, 3 },
    { NULL, NULL, NULL, 0, 0 }
};

/* Metadata for an algorithm name. Unknown names get a neutral entry rather
 * than an error: a missing table row should not break the whole CBOM. */
static const CbomAlgoMeta *cbomMeta(const char *algorithm) {
    static const CbomAlgoMeta fallback = { "unknown", "other", NULL, 0, 0 };
    for (size_t i = 0; cbomAlgoTable[i].algorithm != NULL; i++) {
        if (strcmp(cbomAlgoTable[i].algorithm, algorithm) == 0) {
            return &cbomAlgoTable[i];
        }
    }
    return &fallback;
}

/* CNSA 2.0 is the NSA timeline for moving to post-quantum crypto. Teams
 * that follow it filter on this property. */
static const char *cnsa2Status(RiskTier risk) {
    switch (risk) {
    case RISK_BROKEN_CLASSIC: return "non-compliant-critical";
    case RISK_HNDL_CRITICAL:  return "transition-required-hndl";
    case RISK_QUANTUM_SIG:    return "transition-required-quantum-signature";
    case RISK_PQC_READY:      return "pqc-ready";
    }
    return "unknown";
}

/* A random RFC 4122 version 4 UUID for the CBOM serialNumber, so two scans
 * of the same code are still two distinct documents. */
static void uuidV4(char out[48]) {
    uint8_t b[16];
    int filled = 0;

    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < sizeof(b)) {
            ssize_t r = read(fd, b + got, sizeof(b) - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == sizeof(b)) filled = 1;
    }

    if (!filled) {
        /* No /dev/urandom (some sandboxes). The serial number must be unique,
         * not secret, so a xorshift seeded with time and pid is enough. */
        uint64_t seed = (uint64_t)time(NULL) ^
                        ((uint64_t)getpid() << 32) ^
                        (uint64_t)(uintptr_t)out;
        for (size_t i = 0; i < sizeof(b); i++) {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            b[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
        }
    }

    /* Stamp version 4 and the RFC 4122 variant bits (10xxxxxx). */
    b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);

    snprintf(out, 48,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

static void utcTimestamp(char out[32]) {
    time_t now = time(NULL);
    struct tm tmUtc;
    if (gmtime_r(&now, &tmUtc) != NULL) {
        strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tmUtc);
    } else {
        snprintf(out, 32, "1970-01-01T00:00:00Z");
    }
}

/* Write a complete CBOM document. */
void reportCbom(FILE *out, const FindingList *list, size_t filesScanned) {
    char uuid[48];
    char timestamp[32];
    uuidV4(uuid);
    utcTimestamp(timestamp);

    fprintf(out, "{\n");
    fprintf(out, "  \"$schema\": \"http://cyclonedx.org/schema/bom-1.6.schema.json\",\n");
    fprintf(out, "  \"bomFormat\": \"CycloneDX\",\n");
    fprintf(out, "  \"specVersion\": \"1.6\",\n");
    fprintf(out, "  \"serialNumber\": \"urn:uuid:%s\",\n", uuid);
    fprintf(out, "  \"version\": 1,\n");
    fprintf(out, "  \"metadata\": {\n");
    fprintf(out, "    \"timestamp\": \"%s\",\n", timestamp);
    fprintf(out, "    \"tools\": {\n");
    fprintf(out, "      \"components\": [\n");
    fprintf(out, "        {\n");
    fprintf(out, "          \"type\": \"application\",\n");
    fprintf(out, "          \"name\": \"ianus\",\n");
    fprintf(out, "          \"version\": \"%s\"\n", IANUS_VERSION);
    fprintf(out, "        }\n");
    fprintf(out, "      ]\n");
    fprintf(out, "    },\n");
    fprintf(out, "    \"properties\": [\n");
    fprintf(out, "      { \"name\": \"ianus:files-scanned\", \"value\": \"%zu\" },\n", filesScanned);
    fprintf(out, "      { \"name\": \"ianus:scan-complete\", \"value\": \"%s\" },\n", list->scanIncomplete ? "false" : "true");
    fprintf(out, "      { \"name\": \"ianus:total-occurrences\", \"value\": \"%zu\" },\n", list->count);
    fprintf(out, "      { \"name\": \"ianus:agility-fixed\", \"value\": \"%zu\" },\n", list->agility.fixedSites);
    fprintf(out, "      { \"name\": \"ianus:agility-selectable\", \"value\": \"%zu\" }\n", list->agility.selectableSites);
    fprintf(out, "    ]\n");
    fprintf(out, "  },\n");
    fprintf(out, "  \"components\": [\n");

    /* One component per distinct (algorithm, risk) pair, in the order they
     * first appear. 'firsts' remembers the first finding of each pair; there
     * cannot be more pairs than findings, so it never overflows. */
    const Finding **firsts = xmalloc((list->count + 1) * sizeof(*firsts));
    size_t nfirsts = 0;
    size_t emittedComponents = 0;

    for (size_t i = 0; i < list->count; i++) {
        const CryptoRule *baseRule = list->items[i].rule;
        int seen = 0;
        for (size_t s = 0; s < nfirsts && !seen; s++) {
            seen = firsts[s]->rule->risk == baseRule->risk &&
                   strcmp(firsts[s]->rule->algorithm, baseRule->algorithm) == 0;
        }
        if (seen) continue;
        firsts[nfirsts++] = &list->items[i];

        const CbomAlgoMeta *meta = cbomMeta(baseRule->algorithm);
        if (emittedComponents > 0) fprintf(out, ",\n");
        emittedComponents++;

        fprintf(out, "    {\n");
        fprintf(out, "      \"type\": \"cryptographic-asset\",\n");
        fprintf(out, "      \"bom-ref\": \"crypto-%zu\",\n", emittedComponents);
        fprintf(out, "      \"name\": ");
        jsonString(out, baseRule->algorithm);
        fprintf(out, ",\n");
        fprintf(out, "      \"cryptoProperties\": {\n");
        fprintf(out, "        \"assetType\": \"algorithm\",\n");
        fprintf(out, "        \"algorithmProperties\": {\n");
        fprintf(out, "          \"primitive\": \"%s\",\n", meta->primitive);
        fprintf(out, "          \"classicalSecurityLevel\": %d,\n", meta->classicalBits);
        fprintf(out, "          \"nistQuantumSecurityLevel\": %d\n", meta->nistQuantumLevel);
        fprintf(out, "        }");
        if (meta->oid != NULL) {
            fprintf(out, ",\n        \"oid\": \"%s\"\n", meta->oid);
        } else {
            fprintf(out, "\n");
        }
        fprintf(out, "      },\n");

        fprintf(out, "      \"evidence\": {\n");
        fprintf(out, "        \"occurrences\": [\n");
        size_t occCount = 0;
        for (size_t k = i; k < list->count; k++) {
            const Finding *f = &list->items[k];
            if (f->rule->risk != baseRule->risk ||
                strcmp(f->rule->algorithm, baseRule->algorithm) != 0) {
                continue;
            }
            if (occCount > 0) fprintf(out, ",\n");
            occCount++;

            /* CycloneDX requires line >= 1, so binary occurrences omit the
             * line and say what they are in additionalContext instead. */
            fprintf(out, "          {\n");
            fprintf(out, "            \"location\": ");
            jsonString(out, f->file);
            if (f->kind == FINDING_SOURCE && f->line > 0) {
                fprintf(out, ",\n            \"line\": %zu", f->line);
            }
            fprintf(out, ",\n            \"symbol\": ");
            jsonString(out, f->rule->symbol);
            fprintf(out, ",\n            \"additionalContext\": ");
            char ctx[64];
            if (f->kind == FINDING_SOURCE) {
                snprintf(ctx, sizeof(ctx), "source;column=%zu", f->col);
            } else {
                snprintf(ctx, sizeof(ctx), "%s", findingKindName(f->kind));
            }
            jsonString(out, ctx);
            fprintf(out, "\n          }");
        }
        fprintf(out, "\n        ]\n");
        fprintf(out, "      },\n");

        fprintf(out, "      \"properties\": [\n");
        fprintf(out, "        { \"name\": \"ianus:risk-tier\", \"value\": \"%s\" },\n",
                riskTierName(baseRule->risk));
        fprintf(out, "        { \"name\": \"ianus:cnsa2-status\", \"value\": \"%s\" },\n",
                cnsa2Status(baseRule->risk));
        fprintf(out, "        { \"name\": \"ianus:migration\", \"value\": ");
        jsonString(out, baseRule->migration);
        fprintf(out, " }\n");
        fprintf(out, "      ]\n");
        fprintf(out, "    }");
    }

    free(firsts);
    if (emittedComponents > 0) fprintf(out, "\n");
    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
}

/* ================================= SARIF ================================== */

/* One SARIF rule per risk tier, not per algorithm. GitHub keys alerts by
 * rule id, so a stable, short list of rules keeps alerts stable across
 * versions of ianus; the algorithm and the hint go in the message.
 * security-severity (0-10) is what GitHub uses to rank security alerts. */
typedef struct {
    RiskTier risk;
    const char *id;
    const char *name;
    const char *level;              /* SARIF level: error | warning | note */
    const char *securitySeverity;   /* GitHub: 0.0-10.0, drives alert severity */
    const char *shortDesc;
    const char *fullDesc;
} SarifRuleMeta;

static const SarifRuleMeta sarifRules[] = {
    { RISK_BROKEN_CLASSIC, "IANUS001", "BrokenClassicalCrypto", "error", "8.0",
      "Classically broken or deprecated cryptographic primitive",
      "MD5, SHA-1, DES, 3DES, RC4, Blowfish, DSA and similar primitives are broken "
      "or deprecated today, independent of quantum computing. Replace them first." },
    { RISK_HNDL_CRITICAL, "IANUS002", "HarvestNowDecryptLater", "warning", "6.5",
      "Quantum-vulnerable key exchange or public-key encryption",
      "RSA, DH, ECDH, X25519 and X448 key establishment can be broken by Shor's algorithm. "
      "Ciphertext recorded today can be decrypted later (Harvest Now, Decrypt Later). "
      "Migrate to hybrid ML-KEM (FIPS 203)." },
    { RISK_QUANTUM_SIG, "IANUS003", "QuantumVulnerableSignature", "warning", "4.0",
      "Quantum-vulnerable digital signature",
      "RSA, ECDSA, Ed25519 and Ed448 signatures can be forged with Shor's algorithm. "
      "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)." },
    { RISK_PQC_READY, "IANUS004", "PostQuantumPrimitive", "note", "0.0",
      "Post-quantum cryptographic primitive (inventory only)",
      "NIST post-quantum primitive or hybrid group detected. Reported for the "
      "cryptographic inventory; no action required." },
};

static const SarifRuleMeta *sarifRuleFor(RiskTier risk) {
    for (size_t i = 0; i < sizeof(sarifRules) / sizeof(sarifRules[0]); i++) {
        if (sarifRules[i].risk == risk) return &sarifRules[i];
    }
    return &sarifRules[0];
}

/* Write a path as a relative URI, as SARIF requires: drop a leading "./"
 * and percent-encode every byte outside the RFC 3986 unreserved set and
 * '/'. A path with a space would otherwise break GitHub's file links. */
static void sarifWriteUri(FILE *out, const char *path) {
    while (path[0] == '.' && path[1] == '/') path += 2;
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/') {
            fputc((int)c, out);
        } else {
            fprintf(out, "%%%02X", (unsigned int)c);
        }
    }
    fputc('"', out);
}

void reportSarif(FILE *out, const FindingList *list) {
    fprintf(out, "{\n");
    fprintf(out, "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    fprintf(out, "  \"version\": \"2.1.0\",\n");
    fprintf(out, "  \"runs\": [\n    {\n");
    fprintf(out, "      \"tool\": {\n        \"driver\": {\n");
    fprintf(out, "          \"name\": \"ianus\",\n");
    fprintf(out, "          \"version\": \"%s\",\n", IANUS_VERSION);
    fprintf(out, "          \"informationUri\": \"https://github.com/Nagi77s/Ianus\",\n");
    fprintf(out, "          \"rules\": [\n");

    size_t nRules = sizeof(sarifRules) / sizeof(sarifRules[0]);
    for (size_t i = 0; i < nRules; i++) {
        const SarifRuleMeta *r = &sarifRules[i];
        fprintf(out, "            {\n");
        fprintf(out, "              \"id\": \"%s\",\n", r->id);
        fprintf(out, "              \"name\": \"%s\",\n", r->name);
        fprintf(out, "              \"shortDescription\": { \"text\": ");
        jsonString(out, r->shortDesc);
        fprintf(out, " },\n");
        fprintf(out, "              \"fullDescription\": { \"text\": ");
        jsonString(out, r->fullDesc);
        fprintf(out, " },\n");
        fprintf(out, "              \"defaultConfiguration\": { \"level\": \"%s\" },\n", r->level);
        fprintf(out, "              \"properties\": {\n");
        fprintf(out, "                \"tags\": [\"security\", \"cryptography\", \"post-quantum\"],\n");
        fprintf(out, "                \"security-severity\": \"%s\"\n", r->securitySeverity);
        fprintf(out, "              }\n");
        fprintf(out, "            }%s\n", (i + 1 < nRules) ? "," : "");
    }

    fprintf(out, "          ]\n        }\n      },\n");
    fprintf(out, "      \"invocations\": [{ \"executionSuccessful\": %s }],\n", list->scanIncomplete ? "false" : "true");
    fprintf(out, "      \"results\": [");

    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        const SarifRuleMeta *r = sarifRuleFor(f->rule->risk);
        char msg[512];

        if (f->kind == FINDING_SOURCE) {
            snprintf(msg, sizeof(msg), "%s (%s): %s",
                     f->rule->symbol, f->rule->algorithm, f->rule->migration);
        } else {
            snprintf(msg, sizeof(msg), "Binary %s %s (%s): %s",
                     f->kind == FINDING_BINARY_IMPORT ? "imports" : "exports",
                     f->rule->symbol, f->rule->algorithm, f->rule->migration);
        }

        fprintf(out, "%s\n        {\n", i > 0 ? "," : "");
        fprintf(out, "          \"ruleId\": \"%s\",\n", r->id);
        fprintf(out, "          \"ruleIndex\": %zu,\n", (size_t)(r - sarifRules));
        fprintf(out, "          \"level\": \"%s\",\n", r->level);
        fprintf(out, "          \"message\": { \"text\": ");
        jsonString(out, msg);
        fprintf(out, " },\n");
        fprintf(out, "          \"locations\": [\n            {\n");
        fprintf(out, "              \"physicalLocation\": {\n");
        fprintf(out, "                \"artifactLocation\": { \"uri\": ");
        sarifWriteUri(out, f->file);
        fprintf(out, " }");
        if (f->kind == FINDING_SOURCE && f->line > 0) {
            fprintf(out, ",\n                \"region\": { \"startLine\": %zu, \"startColumn\": %zu }",
                    f->line, f->col);
        }
        fprintf(out, "\n              }\n            }\n          ],\n");
        fprintf(out, "          \"properties\": {\n");
        fprintf(out, "            \"algorithm\": ");
        jsonString(out, f->rule->algorithm);
        fprintf(out, ",\n            \"symbol\": ");
        jsonString(out, f->rule->symbol);
        if (pqFormName(f->rule->form))
            fprintf(out, ",\n            \"pqForm\": \"%s\"", pqFormName(f->rule->form));
        fprintf(out, ",\n            \"kind\": \"%s\"\n", findingKindName(f->kind));
        fprintf(out, "          }\n        }");
    }

    fprintf(out, "%s],\n", list->count > 0 ? "\n      " : "");
    fprintf(out, "      \"properties\": { \"agilityFixed\": %zu, \"agilitySelectable\": %zu }\n",
            list->agility.fixedSites, list->agility.selectableSites);
    fprintf(out, "    }\n  ]\n}\n");
}
