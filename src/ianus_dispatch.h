/*
 * ianus_dispatch.h - Zero-copy, bounded call-argument string scanner.
 *
 * Scelte architetturali (stile antirez):
 * 1. Nessun AST, nessuna regex, nessuna malloc(): lavora esclusivamente su
 *    slice (ptr, len) del buffer già mappato in memoria.
 * 2. Lookahead rigorosamente limitato (IANUS_DISPATCH_MAX_SCAN byte): impedisce
 *    degrado quadratico O(N^2) su sorgenti patologici o input libFuzzer con
 *    migliaia di parentesi aperte senza chiusura.
 * 3. Confronto ASCII case-insensitive locale-independent: evitiamo tolower() di
 *    <ctype.h> sia per immunità da UB su char con segno, sia per non dipendere
 *    da LC_CTYPE (es. il noto bug turco su 'I'/'i').
 * 4. Consapevolezza della negazione OpenSSL ('!' e '-'): una stringa di
 *    hardening come "HIGH:!aNULL:!MD5:!RC4" disabilita MD5/RC4 e non deve mai
 *    generare falsi positivi.
 */

#ifndef IANUS_DISPATCH_H
#define IANUS_DISPATCH_H

#include <stddef.h>

#define IANUS_DISPATCH_MAX_SCAN 1024u

typedef enum {
    DISPATCH_ALGO_NAME   = 0, /* Argomento = nome singolo algoritmo ("MD5", "ML-KEM-768") */
    DISPATCH_CIPHER_LIST = 1  /* Argomento = lista separata da ':'/' '/',' con supporto '!'/'-' */
} DispatchKind;

typedef struct {
    const char *func;
    size_t funcLen;
    DispatchKind kind;
} DispatchApi;

typedef struct {
    CryptoRule rule;  /* Incorporato per valore: &entry->rule è un puntatore statico valido */
    int prefixMatch;  /* 1 = accetta prefisso seguito da '-', '_', '/' o fine token */
} StringCryptoRule;

#define DISPATCH_API(name, kind) { (name), sizeof(name) - 1, (kind) }
#define STR_RULE(sym, alg, risk, pref, mig) \
    { { (sym), sizeof(sym) - 1, (alg), (risk), 0, (mig) }, (pref) }

/* Funzioni C che risolvono algoritmi crittografici a runtime tramite stringa. */
static const DispatchApi dispatchApis[] = {
    /* OpenSSL 3.x / 3.5+ EVP & Provider API */
    DISPATCH_API("EVP_MD_fetch",                 DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_CIPHER_fetch",             DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_get_digestbyname",         DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_get_cipherbyname",         DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_PKEY_CTX_new_from_name",   DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_PKEY_Q_keygen",            DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_Q_digest",                 DISPATCH_ALGO_NAME),
    DISPATCH_API("EVP_Q_mac",                    DISPATCH_ALGO_NAME),
    /* OpenSSL TLS cipher suites & key-exchange groups (inclusi gruppi ibridi 3.5+) */
    DISPATCH_API("SSL_CTX_set_cipher_list",      DISPATCH_CIPHER_LIST),
    DISPATCH_API("SSL_set_cipher_list",          DISPATCH_CIPHER_LIST),
    DISPATCH_API("SSL_CTX_set1_groups_list",     DISPATCH_CIPHER_LIST),
    DISPATCH_API("SSL_set1_groups_list",         DISPATCH_CIPHER_LIST),
    DISPATCH_API("SSL_CTX_set1_curves_list",     DISPATCH_CIPHER_LIST),
    DISPATCH_API("SSL_set1_curves_list",         DISPATCH_CIPHER_LIST),
    /* mbedTLS string lookup */
    DISPATCH_API("mbedtls_md_info_from_string",     DISPATCH_ALGO_NAME),
    DISPATCH_API("mbedtls_cipher_info_from_string", DISPATCH_ALGO_NAME),
    /* wolfSSL TLS cipher list */
    DISPATCH_API("wolfSSL_CTX_set_cipher_list",  DISPATCH_CIPHER_LIST),
    DISPATCH_API("wolfSSL_set_cipher_list",      DISPATCH_CIPHER_LIST),
    /* liboqs (Open Quantum Safe) */
    DISPATCH_API("OQS_KEM_new",                  DISPATCH_ALGO_NAME),
    DISPATCH_API("OQS_SIG_new",                  DISPATCH_ALGO_NAME),
    { NULL, 0, DISPATCH_ALGO_NAME }
};

/*
 * Tabella delle stringhe algoritmo.
 * Ordine significativo: le regole più specifiche ("DES-EDE3", "X25519MLKEM768")
 * precedono i prefissi più generici ("DES", "X25519") così il primo match è
 * sempre il più preciso.
 */
static const StringCryptoRule stringRules[] = {
    /* 1. Primitive post-quantum standardizzate NIST (FIPS 203/204/205) e gruppi ibridi TLS 1.3 */
    STR_RULE("X25519MLKEM768",    "X25519MLKEM768", RISK_PQC_READY, 0, "Hybrid PQC key exchange (FIPS 203 ML-KEM-768 + X25519)"),
    STR_RULE("SecP256r1MLKEM768", "SecP256r1MLKEM768", RISK_PQC_READY, 0, "Hybrid PQC key exchange (FIPS 203 ML-KEM-768 + P-256)"),
    STR_RULE("SecP384r1MLKEM1024","SecP384r1MLKEM1024", RISK_PQC_READY, 0, "Hybrid PQC key exchange (FIPS 203 ML-KEM-1024 + P-384)"),
    STR_RULE("ML-KEM",            "ML-KEM",         RISK_PQC_READY, 1, "Post-quantum KEM compliant with NIST FIPS 203"),
    STR_RULE("MLKEM",             "ML-KEM",         RISK_PQC_READY, 1, "Post-quantum KEM compliant with NIST FIPS 203"),
    STR_RULE("ML-DSA",            "ML-DSA",         RISK_PQC_READY, 1, "Post-quantum signature compliant with NIST FIPS 204"),
    STR_RULE("SLH-DSA",           "SLH-DSA",        RISK_PQC_READY, 1, "Stateless hash-based signature compliant with NIST FIPS 205"),

    /* 2. Primitive classiche compromesse */
    STR_RULE("MD5",               "MD5",            RISK_BROKEN_CLASSIC, 1, "Replace MD5 with SHA-256 or SHA3-256"),
    STR_RULE("MD4",               "MD4",            RISK_BROKEN_CLASSIC, 1, "Replace MD4 with SHA-256 or SHA3-256"),
    STR_RULE("SHA1",              "SHA-1",          RISK_BROKEN_CLASSIC, 1, "Replace SHA-1 with SHA-256 or SHA3-256"),
    STR_RULE("SHA-1",             "SHA-1",          RISK_BROKEN_CLASSIC, 1, "Replace SHA-1 with SHA-256 or SHA3-256"),
    STR_RULE("RC4",               "RC4",            RISK_BROKEN_CLASSIC, 1, "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305"),
    STR_RULE("ARC4",              "RC4",            RISK_BROKEN_CLASSIC, 1, "Replace ARC4 with AES-256-GCM or ChaCha20-Poly1305"),
    STR_RULE("DES-EDE3",          "3DES",           RISK_BROKEN_CLASSIC, 1, "Replace 3DES with AES-256-GCM"),
    STR_RULE("3DES",              "3DES",           RISK_BROKEN_CLASSIC, 1, "Replace 3DES with AES-256-GCM"),
    STR_RULE("DES",               "DES",            RISK_BROKEN_CLASSIC, 1, "Replace DES with AES-256-GCM"),
    STR_RULE("BF",                "Blowfish",       RISK_BROKEN_CLASSIC, 1, "Replace 64-bit block cipher Blowfish with AES-256-GCM"),
    STR_RULE("BLOWFISH",          "Blowfish",       RISK_BROKEN_CLASSIC, 1, "Replace 64-bit block cipher Blowfish with AES-256-GCM"),
    STR_RULE("EXP",               "Export-Cipher",  RISK_BROKEN_CLASSIC, 1, "Remove weakened export-grade cipher suites"),

    /* 3. Scambio chiavi / crittografia asimmetrica esposta ad HNDL */
    STR_RULE("RSA",               "RSA",            RISK_HNDL_CRITICAL, 1, "Migrate RSA key transport to hybrid ML-KEM (FIPS 203)"),
    STR_RULE("DH",                "DH",             RISK_HNDL_CRITICAL, 1, "Migrate classic DH to hybrid X25519MLKEM768"),
    STR_RULE("ECDH",              "ECDH",           RISK_HNDL_CRITICAL, 1, "Migrate ECDH to hybrid X25519MLKEM768"),
    STR_RULE("X25519",            "X25519",         RISK_HNDL_CRITICAL, 0, "Upgrade standalone X25519 group to hybrid X25519MLKEM768"),
    STR_RULE("X448",              "X448",           RISK_HNDL_CRITICAL, 0, "Plan hybrid ML-KEM-1024 migration for X448 key exchange"),
    STR_RULE("P-256",             "ECDH-P256",      RISK_HNDL_CRITICAL, 0, "Upgrade P-256 group to hybrid SecP256r1MLKEM768"),
    STR_RULE("P-384",             "ECDH-P384",      RISK_HNDL_CRITICAL, 0, "Upgrade P-384 group to hybrid SecP384r1MLKEM1024"),
    STR_RULE("prime256v1",        "ECDH-P256",      RISK_HNDL_CRITICAL, 0, "Upgrade prime256v1 group to hybrid SecP256r1MLKEM768"),

    /* 4. Firme digitali vulnerabili all'algoritmo di Shor */
    STR_RULE("ECDSA",             "ECDSA",          RISK_QUANTUM_SIG, 1, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    STR_RULE("ED25519",           "Ed25519",        RISK_QUANTUM_SIG, 0, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    STR_RULE("ED448",             "Ed448",          RISK_QUANTUM_SIG, 0, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    STR_RULE("DSA",               "DSA",            RISK_QUANTUM_SIG, 1, "Replace DSA with NIST FIPS 204 ML-DSA"),
    { { NULL, 0, NULL, RISK_BROKEN_CLASSIC, 0, NULL }, 0 }
};

static unsigned char dispAsciiLower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static int dispAsciiCaseEqN(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (dispAsciiLower((unsigned char)a[i]) != dispAsciiLower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

static const DispatchApi *matchDispatchApi(const char *tok, size_t tokLen) {
    for (size_t i = 0; dispatchApis[i].func != NULL; i++) {
        if (dispatchApis[i].funcLen == tokLen &&
            memcmp(dispatchApis[i].func, tok, tokLen) == 0) {
            return &dispatchApis[i];
        }
    }
    return NULL;
}

static const CryptoRule *matchStringToken(const char *tok, size_t tokLen) {
    if (tokLen == 0) return NULL;
    for (size_t i = 0; stringRules[i].rule.symbol != NULL; i++) {
        const StringCryptoRule *sr = &stringRules[i];
        size_t rlen = sr->rule.symbolLen;
        if (!sr->prefixMatch) {
            if (tokLen == rlen && dispAsciiCaseEqN(tok, sr->rule.symbol, rlen)) {
                return &sr->rule;
            }
        } else {
            if (tokLen >= rlen && dispAsciiCaseEqN(tok, sr->rule.symbol, rlen)) {
                if (tokLen == rlen) return &sr->rule;
                char sep = tok[rlen];
                if (sep == '-' || sep == '_' || sep == '/') return &sr->rule;
            }
        }
    }
    return NULL;
}

static void evalDispatchLiteral(const char *lit, size_t litLen, DispatchKind kind,
                                const char *file, size_t line, size_t col,
                                FindingList *out) {
    if (kind == DISPATCH_ALGO_NAME) {
        const CryptoRule *r = matchStringToken(lit, litLen);
        if (r != NULL) findingListPush(out, file, line, col, r);
        return;
    }

    /* Modalità DISPATCH_CIPHER_LIST: tokenizza su ':', ',', ';', ' '. */
    size_t i = 0;
    while (i < litLen) {
        while (i < litLen && (lit[i] == ':' || lit[i] == ',' ||
                              lit[i] == ';' || lit[i] == ' ')) {
            i++;
        }
        size_t start = i;
        while (i < litLen && lit[i] != ':' && lit[i] != ',' &&
               lit[i] != ';' && lit[i] != ' ') {
            i++;
        }
        size_t tlen = i - start;
        if (tlen == 0) continue;

        const char *t = lit + start;
        /* Prefissi OpenSSL '!' (esclusione permanente) e '-' (rimozione):
         * disabilitano il cifrario -> saltiamo per evitare falsi positivi. */
        if (t[0] == '!' || t[0] == '-') continue;
        if (t[0] == '+') {
            t++;
            tlen--;
        }

        const CryptoRule *r = matchStringToken(t, tlen);
        if (r != NULL) findingListPush(out, file, line, col, r);
    }
}

/*
 * Scansiona gli argomenti racchiusi tra '(' e ')' immediatamente dopo una
 * funzione dispatch, senza mutare lo stato del lexer chiamante.
 */
static void scanDispatchCallArgs(const char *buf, size_t len, size_t posAfterIdent,
                                 size_t line, size_t col, DispatchKind kind,
                                 const char *file, FindingList *out) {
    size_t i = posAfterIdent;
    size_t limit = (len - posAfterIdent > IANUS_DISPATCH_MAX_SCAN)
                       ? posAfterIdent + IANUS_DISPATCH_MAX_SCAN
                       : len;

    /* Cerca '(' saltando spazi/newline */
    while (i < limit && (buf[i] == ' ' || buf[i] == '\t' ||
                         buf[i] == '\r' || buf[i] == '\n')) {
        if (buf[i] == '\n') { line++; col = 1; } else { col++; }
        i++;
    }
    if (i >= limit || buf[i] != '(') return;
    i++; col++;

    int parenDepth = 1;
    while (i < limit && parenDepth > 0) {
        char c = buf[i];

        /* Commento // */
        if (c == '/' && i + 1 < limit && buf[i + 1] == '/') {
            i += 2; col += 2;
            while (i < limit && buf[i] != '\n') { i++; col++; }
            continue;
        }
        /* Commento block */
        if (c == '/' && i + 1 < limit && buf[i + 1] == '*') {
            i += 2; col += 2;
            while (i + 1 < limit && !(buf[i] == '*' && buf[i + 1] == '/')) {
                if (buf[i] == '\n') { line++; col = 1; } else { col++; }
                i++;
            }
            if (i + 1 < limit) { i += 2; col += 2; } else { break; }
            continue;
        }
        /* Char literal '...' */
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
        /* String literal "...": valutato solo al livello argomenti diretto */
        if (c == '"') {
            size_t litLine = line;
            size_t litCol  = col;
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
            size_t litEnd = i;
            if (i < limit && buf[i] == '"') {
                evalDispatchLiteral(buf + litStart, litEnd - litStart, kind,
                                    file, litLine, litCol, out);
                i++; col++;
            }
            continue;
        }

        if (c == '(') {
            parenDepth++;
            if (parenDepth > 32) break;
        } else if (c == ')') {
            parenDepth--;
        }

        if (c == '\n') { line++; col = 1; } else { col++; }
        i++;
    }
}

#endif /* IANUS_DISPATCH_H */
