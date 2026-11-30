/*
 * ianus - zero-dependency C99 scanner for classical and quantum-vulnerable
 * cryptography in C/C++/Objective-C sources and ELF64 / Mach-O binaries.
 *
 * Layout of this file:
 *   1. Rule table          symbol -> algorithm, risk tier, migration hint
 *   2. Memory helpers      fail-fast xmalloc / xrealloc / xstrdup
 *   3. FindingList         growable array of results
 *   4. Lexer               length-bounded, zero-copy C/C++ tokenizer
 *   5. Filesystem walk     recursive traversal, binary detection, ignore rules
 *   6. Output + CLI        text, JSON, CycloneDX CBOM, SARIF
 *
 * Build guards (used by tests and the fuzz harness):
 *   IANUS_NO_MAIN     drop the CLI entry point and formatters
 *   IANUS_LEXER_ONLY  additionally drop all filesystem code
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef IANUS_LEXER_ONLY
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#endif

#define IANUS_VERSION   "1.2.0"
#include "ianus_bin.h"
#define MAX_FILE_SIZE   (64UL * 1024UL * 1024UL) /* skip files larger than 64 MiB */
#define MAX_DIR_DEPTH   128

/* Exit codes follow the grep convention so CI can tell findings from errors. */
#define EXIT_CLEAN      0
#define EXIT_FINDINGS   1
#define EXIT_IO_ERROR   2

/* ============================ 1. Data Structures ============================ */

/*
 * Risk tiers are ordered by migration urgency:
 *   BROKEN_CLASSIC  already broken (or deprecated) on classical hardware
 *   HNDL_CRITICAL   key exchange / encryption: traffic recorded today can be
 *                   decrypted once a large quantum computer exists
 *                   ("Harvest Now, Decrypt Later")
 *   QUANTUM_SIG     signatures: forgeable by Shor, but not retroactively
 *   PQC_READY       NIST FIPS 203/204/205 primitives or hybrid groups
 */
typedef enum {
    RISK_BROKEN_CLASSIC = 0,
    RISK_HNDL_CRITICAL  = 1,
    RISK_QUANTUM_SIG    = 2,
    RISK_PQC_READY      = 3
} RiskTier;

typedef struct {
    const char *symbol;
    size_t symbolLen;        /* computed at compile time by RULE() */
    const char *algorithm;
    RiskTier risk;
    int requireCall;         /* 1 = only match when followed by '(' */
    const char *migration;
} CryptoRule;

/* Where a finding came from. Binary findings have no line/column. */
typedef enum {
    FINDING_SOURCE        = 0,
    FINDING_BINARY_IMPORT = 1,  /* undefined symbol: the binary calls it */
    FINDING_BINARY_EXPORT = 2   /* defined symbol: the binary implements it */
} FindingKind;

typedef struct {
    char *file;              /* owned by the list */
    size_t line;             /* 1-based, 0 for binaries */
    size_t col;              /* 1-based, 0 for binaries */
    const CryptoRule *rule;  /* points into a static table, never freed */
    FindingKind kind;
} Finding;

typedef struct {
    Finding *items;
    size_t count;
    size_t capacity;
} FindingList;

#define RULE(sym, alg, risk, call, mig) \
    { (sym), sizeof(sym) - 1, (alg), (risk), (call), (mig) }

#define MIG_SHA2      "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"
#define MIG_AEAD      "Migrate to AES-256-GCM or ChaCha20-Poly1305 via EVP"
#define MIG_MLKEM     "Migrate key establishment to hybrid ML-KEM (FIPS 203), e.g. X25519MLKEM768"
#define MIG_MLDSA     "Plan signature migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"
#define MIG_EC_AUDIT  "EC key: audit role; key exchange -> hybrid ML-KEM, signatures -> ML-DSA"

static const CryptoRule rules[] = {
    /* --- OpenSSL: legacy low-level APIs ---------------------------------- */
    RULE("MD4_Init",             "MD4",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("MD5_Init",             "MD5",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("MD5_Update",           "MD5",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("MD5_Final",            "MD5",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("MD5",                  "MD5",      RISK_BROKEN_CLASSIC, 1, MIG_SHA2),
    RULE("SHA1_Init",            "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SHA1_Update",          "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SHA1_Final",           "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SHA1",                 "SHA-1",    RISK_BROKEN_CLASSIC, 1, MIG_SHA2),
    RULE("DES_set_key",          "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_ecb_encrypt",      "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_cbc_encrypt",      "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_ede3_cbc_encrypt", "3DES",     RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("RC4_set_key",          "RC4",      RISK_BROKEN_CLASSIC, 0, MIG_AEAD),
    RULE("RC4",                  "RC4",      RISK_BROKEN_CLASSIC, 1, MIG_AEAD),
    RULE("BF_set_key",           "Blowfish", RISK_BROKEN_CLASSIC, 0, "Replace 64-bit block cipher Blowfish with AES-256-GCM"),
    RULE("DSA_generate_key",     "DSA",      RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),
    RULE("DSA_sign",             "DSA",      RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),
    RULE("DSA_verify",           "DSA",      RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),

    RULE("RSA_new",                  "RSA",  RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("RSA_generate_key",         "RSA",  RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("RSA_generate_key_ex",      "RSA",  RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("RSA_public_encrypt",       "RSA",  RISK_HNDL_CRITICAL, 0, "Replace RSA encryption with hybrid ML-KEM + AES-256-GCM"),
    RULE("RSA_private_decrypt",      "RSA",  RISK_HNDL_CRITICAL, 0, "Replace RSA decryption with hybrid ML-KEM + AES-256-GCM"),
    RULE("DH_new",                   "DH",   RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("DH_generate_key",          "DH",   RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("DH_compute_key",           "DH",   RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("ECDH_compute_key",         "ECDH", RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("EC_KEY_new",               "ECC",  RISK_HNDL_CRITICAL, 0, MIG_EC_AUDIT),
    RULE("EC_KEY_new_by_curve_name", "ECC",  RISK_HNDL_CRITICAL, 0, MIG_EC_AUDIT),
    RULE("EC_KEY_generate_key",      "ECC",  RISK_HNDL_CRITICAL, 0, MIG_EC_AUDIT),

    RULE("RSA_sign",         "RSA-SIG", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("RSA_verify",       "RSA-SIG", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("ECDSA_sign",       "ECDSA",   RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("ECDSA_verify",     "ECDSA",   RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("ECDSA_do_sign",    "ECDSA",   RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("ECDSA_do_verify",  "ECDSA",   RISK_QUANTUM_SIG, 0, MIG_MLDSA),

    /* --- RFC 1321 / BSD libmd style APIs (bundled in many projects) ------ */
    RULE("MD5Init",              "MD5",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("MD5Update",            "MD5",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("MD5Final",             "MD5",      RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SHA1Init",             "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SHA1Update",           "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SHA1Final",            "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),

    /* --- OpenSSL 1.1 / 3.x EVP layer --------------------------------------
     * EVP_PKEY_* key-type IDs are how OpenSSL 3 code usually selects an
     * asymmetric algorithm (EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL)), so the
     * constant itself is the reliable signal. */
    RULE("EVP_md4",              "MD4",      RISK_BROKEN_CLASSIC, 0, "Replace EVP_md4() with EVP_sha256() or EVP_sha3_256()"),
    RULE("EVP_md5",              "MD5",      RISK_BROKEN_CLASSIC, 0, "Replace EVP_md5() with EVP_sha256() or EVP_sha3_256()"),
    RULE("EVP_md5_sha1",         "MD5",      RISK_BROKEN_CLASSIC, 0, "Legacy TLS 1.0/1.1 digest; require TLS 1.2+ with SHA-256"),
    RULE("EVP_sha1",             "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Replace EVP_sha1() with EVP_sha256() or EVP_sha3_256()"),
    RULE("EVP_des_ecb",          "DES",      RISK_BROKEN_CLASSIC, 0, "Replace with EVP_aes_256_gcm()"),
    RULE("EVP_des_cbc",          "DES",      RISK_BROKEN_CLASSIC, 0, "Replace with EVP_aes_256_gcm()"),
    RULE("EVP_des_ede3",         "3DES",     RISK_BROKEN_CLASSIC, 0, "Replace with EVP_aes_256_gcm()"),
    RULE("EVP_des_ede3_cbc",     "3DES",     RISK_BROKEN_CLASSIC, 0, "Replace with EVP_aes_256_gcm()"),
    RULE("EVP_rc4",              "RC4",      RISK_BROKEN_CLASSIC, 0, "Replace with EVP_chacha20_poly1305() or EVP_aes_256_gcm()"),
    RULE("EVP_bf_cbc",           "Blowfish", RISK_BROKEN_CLASSIC, 0, "Replace 64-bit block cipher Blowfish with EVP_aes_256_gcm()"),
    RULE("EVP_PKEY_DSA",         "DSA",      RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),

    RULE("EVP_PKEY_RSA",         "RSA",      RISK_HNDL_CRITICAL,  0, "RSA key: audit role; encryption -> hybrid ML-KEM, signatures -> ML-DSA"),
    RULE("EVP_RSA_gen",          "RSA",      RISK_HNDL_CRITICAL,  0, "RSA key: audit role; encryption -> hybrid ML-KEM, signatures -> ML-DSA"),
    RULE("EVP_PKEY_DH",          "DH",       RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("EVP_PKEY_DHX",         "DH",       RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("EVP_PKEY_EC",          "ECC",      RISK_HNDL_CRITICAL,  0, MIG_EC_AUDIT),
    RULE("EVP_EC_gen",           "ECC",      RISK_HNDL_CRITICAL,  0, MIG_EC_AUDIT),
    RULE("EVP_PKEY_X25519",      "X25519",   RISK_HNDL_CRITICAL,  0, "Upgrade standalone X25519 to hybrid X25519MLKEM768"),
    RULE("EVP_PKEY_X448",        "X448",     RISK_HNDL_CRITICAL,  0, "Plan hybrid ML-KEM-1024 migration for X448 key exchange"),
    RULE("EVP_PKEY_RSA_PSS",     "RSA-SIG",  RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("EVP_PKEY_ED25519",     "Ed25519",  RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("EVP_PKEY_ED448",       "Ed448",    RISK_QUANTUM_SIG,    0, MIG_MLDSA),

    /* --- Apple CommonCrypto ---------------------------------------------- */
    RULE("CC_MD5",               "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256 or CryptoKit SHA256"),
    RULE("CC_MD5_Init",          "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256_Init or CryptoKit SHA256"),
    RULE("CC_SHA1",              "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256 or CryptoKit SHA256"),
    RULE("CC_SHA1_Init",         "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256_Init or CryptoKit SHA256"),
    RULE("kCCAlgorithmDES",      "DES",      RISK_BROKEN_CLASSIC, 0, "Use kCCAlgorithmAES with GCM via CryptoKit"),
    RULE("kCCAlgorithm3DES",     "3DES",     RISK_BROKEN_CLASSIC, 0, "Use kCCAlgorithmAES with GCM via CryptoKit"),
    RULE("kCCAlgorithmRC4",      "RC4",      RISK_BROKEN_CLASSIC, 0, "Use kCCAlgorithmAES with GCM via CryptoKit"),

    /* --- mbedTLS (legacy API and PSA Crypto) ----------------------------- */
    RULE("mbedtls_md5_init",            "MD5",   RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA_ALG_SHA_256"),
    RULE("mbedtls_md5_starts",          "MD5",   RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA_ALG_SHA_256"),
    RULE("mbedtls_md5",                 "MD5",   RISK_BROKEN_CLASSIC, 1, "Migrate to mbedtls_sha256_* or PSA_ALG_SHA_256"),
    RULE("mbedtls_sha1_init",           "SHA-1", RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA_ALG_SHA_256"),
    RULE("mbedtls_sha1_starts",         "SHA-1", RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA_ALG_SHA_256"),
    RULE("mbedtls_sha1",                "SHA-1", RISK_BROKEN_CLASSIC, 1, "Migrate to mbedtls_sha256_* or PSA_ALG_SHA_256"),
    RULE("mbedtls_des_init",            "DES",   RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_gcm_* (AES-256-GCM) or PSA Crypto"),
    RULE("mbedtls_des3_crypt_ecb",      "3DES",  RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_gcm_* (AES-256-GCM) or PSA Crypto"),
    RULE("mbedtls_des3_crypt_cbc",      "3DES",  RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_gcm_* (AES-256-GCM) or PSA Crypto"),
    RULE("mbedtls_arc4_setup",          "RC4",   RISK_BROKEN_CLASSIC, 0, "Replace ARC4 with AES-256-GCM or ChaCha20-Poly1305"),
    RULE("PSA_ALG_MD5",                 "MD5",   RISK_BROKEN_CLASSIC, 0, "Use PSA_ALG_SHA_256"),
    RULE("PSA_ALG_SHA_1",               "SHA-1", RISK_BROKEN_CLASSIC, 0, "Use PSA_ALG_SHA_256"),
    RULE("mbedtls_rsa_init",            "RSA",   RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("mbedtls_rsa_pkcs1_encrypt",   "RSA",   RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("mbedtls_ecdh_gen_public",     "ECDH",  RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("mbedtls_ecdh_compute_shared", "ECDH",  RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("mbedtls_dhm_make_public",     "DH",    RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("PSA_ALG_RSA_OAEP",            "RSA",   RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("PSA_ALG_RSA_PKCS1V15_CRYPT",  "RSA",   RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("PSA_ALG_ECDH",                "ECDH",  RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("PSA_ALG_FFDH",                "DH",    RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("mbedtls_ecdsa_sign",          "ECDSA", RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("mbedtls_ecdsa_write_signature","ECDSA",RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("PSA_ALG_ECDSA",               "ECDSA", RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("PSA_ALG_RSA_PSS",             "RSA-SIG",RISK_QUANTUM_SIG,   0, MIG_MLDSA),

    /* --- libsodium -------------------------------------------------------- */
    RULE("crypto_box_keypair",   "X25519",  RISK_HNDL_CRITICAL, 0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_box_easy",      "X25519",  RISK_HNDL_CRITICAL, 0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_box_seal",      "X25519",  RISK_HNDL_CRITICAL, 0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_scalarmult",    "X25519",  RISK_HNDL_CRITICAL, 0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_kx_keypair",    "X25519",  RISK_HNDL_CRITICAL, 0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_sign_keypair",  "Ed25519", RISK_QUANTUM_SIG,   0, "Classically strong Ed25519, but forgeable with Shor; plan ML-DSA migration"),
    RULE("crypto_sign_detached", "Ed25519", RISK_QUANTUM_SIG,   0, "Classically strong Ed25519, but forgeable with Shor; plan ML-DSA migration"),
    RULE("crypto_sign",          "Ed25519", RISK_QUANTUM_SIG,   1, "Classically strong Ed25519, but forgeable with Shor; plan ML-DSA migration"),

    /* --- wolfSSL / wolfCrypt --------------------------------------------- */
    RULE("wc_InitMd5",              "MD5",     RISK_BROKEN_CLASSIC, 0, "Migrate to wc_InitSha256 / wc_InitSha3_256"),
    RULE("wc_InitSha",              "SHA-1",   RISK_BROKEN_CLASSIC, 0, "Migrate to wc_InitSha256 / wc_InitSha3_256"),
    RULE("wc_RsaPublicEncrypt",     "RSA",     RISK_HNDL_CRITICAL,  0, "Migrate RSA encryption to hybrid ML-KEM (wolfSSL ML-KEM)"),
    RULE("wc_ecc_shared_secret",    "ECDH",    RISK_HNDL_CRITICAL,  0, MIG_MLKEM),
    RULE("wc_ecc_sign_hash",        "ECDSA",   RISK_QUANTUM_SIG,    0, "Plan signature migration to wolfSSL ML-DSA (FIPS 204)"),
    RULE("wc_ed25519_sign_msg",     "Ed25519", RISK_QUANTUM_SIG,    0, "Plan signature migration to wolfSSL ML-DSA (FIPS 204)"),
    RULE("wc_MlKemKey_Init",        "ML-KEM",  RISK_PQC_READY,      0, "Post-quantum KEM (NIST FIPS 203)"),
    RULE("wc_MlKemKey_Encapsulate", "ML-KEM",  RISK_PQC_READY,      0, "Post-quantum KEM (NIST FIPS 203)"),
    RULE("wc_dilithium_sign_msg",   "ML-DSA",  RISK_PQC_READY,      0, "Post-quantum signature (NIST FIPS 204)"),

    /* --- SUPERCOP / NaCl naming (OpenSSH, embedded stacks) -------------- */
    RULE("crypto_sign_ed25519",            "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("crypto_sign_ed25519_keypair",    "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("crypto_kem_mlkem768_keypair",    "ML-KEM",  RISK_PQC_READY,   0, "Post-quantum KEM (NIST FIPS 203, ML-KEM-768)"),
    RULE("crypto_kem_mlkem768_enc",        "ML-KEM",  RISK_PQC_READY,   0, "Post-quantum KEM (NIST FIPS 203, ML-KEM-768)"),
    RULE("crypto_kem_mlkem768_dec",        "ML-KEM",  RISK_PQC_READY,   0, "Post-quantum KEM (NIST FIPS 203, ML-KEM-768)"),

    /* --- liboqs ----------------------------------------------------------- */
    RULE("OQS_KEM_encaps",  "ML-KEM",         RISK_PQC_READY, 0, "Post-quantum KEM via liboqs (verify FIPS 203 parameter set)"),
    RULE("OQS_SIG_sign",    "ML-DSA/SLH-DSA", RISK_PQC_READY, 0, "Post-quantum signature via liboqs (verify FIPS 204/205 parameter set)"),

    {NULL, 0, NULL, RISK_BROKEN_CLASSIC, 0, NULL}
};

/* External linkage so unit tests and the fuzz harness can call them. */
void findingListInit(FindingList *list);
void findingListFree(FindingList *list);
void scanBuffer(const char *buf, size_t len, const char *filename, FindingList *out);

/* ========================= 2. Memory & Utilities ============================ */

/* A CLI scanner has no meaningful way to recover from OOM: exit immediately. */
static void *xmalloc(size_t size) {
    void *ptr = malloc(size);
    if (ptr == NULL) {
        fprintf(stderr, "ianus: out of memory allocating %zu bytes\n", size);
        exit(EXIT_IO_ERROR);
    }
    return ptr;
}

static void *xrealloc(void *ptr, size_t size) {
    void *newPtr = realloc(ptr, size);
    if (newPtr == NULL) {
        fprintf(stderr, "ianus: out of memory reallocating %zu bytes\n", size);
        exit(EXIT_IO_ERROR);
    }
    return newPtr;
}

static char *xstrdup(const char *s) {   /* strdup() is not C99 */
    size_t len = strlen(s);
    char *copy = xmalloc(len + 1);
    memcpy(copy, s, len + 1);
    return copy;
}

/* ============================ 3. Finding List =============================== */

void findingListInit(FindingList *list) {
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

void findingListFree(FindingList *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].file);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static void findingListPushKind(FindingList *list, const char *file, size_t line,
                                size_t col, const CryptoRule *rule, FindingKind kind) {
    if (list->count == list->capacity) {
        size_t newCap = (list->capacity == 0) ? 32 : list->capacity * 2;
        if (newCap < list->capacity || newCap > SIZE_MAX / sizeof(Finding)) {
            fprintf(stderr, "ianus: finding list capacity overflow\n");
            exit(EXIT_IO_ERROR);
        }
        list->items = xrealloc(list->items, newCap * sizeof(Finding));
        list->capacity = newCap;
    }

    Finding *f = &list->items[list->count++];
    f->file = xstrdup(file);
    f->line = line;
    f->col = col;
    f->rule = rule;
    f->kind = kind;
}

static void findingListPush(FindingList *list, const char *file,
                            size_t line, size_t col, const CryptoRule *rule) {
    findingListPushKind(list, file, line, col, rule, FINDING_SOURCE);
}

/* ========================== 4. Zero-Copy C Lexer ============================ */

#include "ianus_dispatch.h"

/*
 * Symbol lookup. Every identifier in every scanned file is looked up, so this
 * is the hot path: a linear walk over ~140 entries took 90 % of the scan
 * time. The rule table and the dispatch API table are indexed once into a
 * fixed-size open-addressing hash table (FNV-1a, linear probing). Most
 * identifiers then cost one hash and one empty-slot check. No allocation:
 * the table is static and filled on first use.
 */
#define SYM_TABLE_SIZE 512u     /* power of two, kept under 50 % load */

typedef struct {
    const char *name;           /* NULL = empty slot */
    size_t len;
    const CryptoRule *rule;     /* identifier rule, if any */
    const DispatchApi *disp;    /* dispatch API, if any */
} SymSlot;

static SymSlot gSymTable[SYM_TABLE_SIZE];
static int gSymTableReady = 0;

static uint32_t symHash(const char *s, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return h;
}

static SymSlot *symSlotFor(const char *name, size_t len) {
    uint32_t idx = symHash(name, len) & (SYM_TABLE_SIZE - 1u);
    for (;;) {
        SymSlot *slot = &gSymTable[idx];
        if (slot->name == NULL ||
            (slot->len == len && memcmp(slot->name, name, len) == 0)) {
            return slot;
        }
        idx = (idx + 1u) & (SYM_TABLE_SIZE - 1u);
    }
}

static void symTableBuild(void) {
    size_t nRules = sizeof(rules) / sizeof(rules[0]) - 1u;
    size_t nDisp = sizeof(dispatchApis) / sizeof(dispatchApis[0]) - 1u;
    if (2u * (nRules + nDisp) > SYM_TABLE_SIZE) {
        fprintf(stderr, "ianus: symbol table too small, raise SYM_TABLE_SIZE\n");
        exit(EXIT_IO_ERROR);
    }
    for (size_t i = 0; i < nRules; i++) {
        SymSlot *slot = symSlotFor(rules[i].symbol, rules[i].symbolLen);
        slot->name = rules[i].symbol;
        slot->len = rules[i].symbolLen;
        if (slot->rule == NULL) slot->rule = &rules[i];   /* first rule wins */
    }
    for (size_t i = 0; i < nDisp; i++) {
        SymSlot *slot = symSlotFor(dispatchApis[i].func, dispatchApis[i].funcLen);
        slot->name = dispatchApis[i].func;
        slot->len = dispatchApis[i].funcLen;
        slot->disp = &dispatchApis[i];
    }
    gSymTableReady = 1;
}

/* Returns the slot for an identifier, or NULL if it is not a known symbol. */
static const SymSlot *lookupSymbol(const char *tok, size_t tokLen) {
    if (!gSymTableReady) symTableBuild();
    const SymSlot *slot = symSlotFor(tok, tokLen);
    return slot->name != NULL ? slot : NULL;
}

static const CryptoRule *matchRule(const char *tok, size_t tokLen) {
    const SymSlot *slot = lookupSymbol(tok, tokLen);
    return slot != NULL ? slot->rule : NULL;
}

/* Short symbols such as MD5 or RC4 are also common enum values; only count
 * them when the next non-blank character is '('. */
static int isFollowedByParen(const char *buf, size_t len, size_t pos) {
    while (pos < len && (buf[pos] == ' '  || buf[pos] == '\t' ||
                         buf[pos] == '\r' || buf[pos] == '\n')) {
        pos++;
    }
    return (pos < len && buf[pos] == '(');
}

static int isIdentChar(unsigned char c) {
    return isalnum(c) || c == '_';
}

/* C++11 raw string prefixes: R, LR, uR, UR, u8R. */
static int isRawStringPrefix(const char *tok, size_t len) {
    switch (len) {
    case 1: return tok[0] == 'R';
    case 2: return tok[1] == 'R' && (tok[0] == 'L' || tok[0] == 'u' || tok[0] == 'U');
    case 3: return tok[0] == 'u' && tok[1] == '8' && tok[2] == 'R';
    default: return 0;
    }
}

/*
 * Skips a raw string literal R"delim( ... )delim" starting at the opening
 * quote. Returns the index just past the literal, or 0 if the text at `i`
 * is not a well-formed raw string opener (caller then lexes it normally).
 */
static size_t skipRawString(const char *buf, size_t len, size_t i,
                            size_t *line, size_t *lineStart) {
    size_t d = i + 1;
    size_t delimStart = d;
    while (d < len && d - delimStart <= 16 && buf[d] != '(' &&
           buf[d] != ' ' && buf[d] != ')' && buf[d] != '\\' && buf[d] != '\n') {
        d++;
    }
    if (d >= len || buf[d] != '(' || d - delimStart > 16) return 0;
    size_t delimLen = d - delimStart;

    size_t j = d + 1;
    while (j < len) {
        if (buf[j] == '\n') {
            (*line)++;
            *lineStart = j + 1;
        } else if (buf[j] == ')' && j + 1 + delimLen < len &&
                   memcmp(buf + j + 1, buf + delimStart, delimLen) == 0 &&
                   buf[j + 1 + delimLen] == '"') {
            return j + 2 + delimLen;
        }
        j++;
    }
    return len;
}

/*
 * Length-bounded, zero-copy lexer. It never relies on a NUL terminator, skips
 * comments, string/char literals (including C++ raw strings), pp-numbers
 * (so C++14 digit separators like 1'000 are not read as char literals) and
 * runs in a single linear pass with no backtracking.
 */
void scanBuffer(const char *buf, size_t len, const char *filename, FindingList *out) {
    size_t i = 0;
    size_t line = 1;
    size_t lineStart = 0;

    while (i < len) {
        unsigned char c = (unsigned char)buf[i];

        if (c == '\n') {
            line++;
            i++;
            lineStart = i;
            continue;
        }

        /* Line comment, honouring backslash-newline continuations (LF / CRLF). */
        if (c == '/' && i + 1 < len && buf[i + 1] == '/') {
            i += 2;
            while (i < len) {
                if (buf[i] == '\\' && i + 1 < len) {
                    if (buf[i + 1] == '\n') {
                        line++;
                        i += 2;
                        lineStart = i;
                        continue;
                    }
                    if (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n') {
                        line++;
                        i += 3;
                        lineStart = i;
                        continue;
                    }
                }
                if (buf[i] == '\n') break;
                i++;
            }
            continue;
        }

        /* Block comment. */
        if (c == '/' && i + 1 < len && buf[i + 1] == '*') {
            i += 2;
            while (i < len) {
                if (buf[i] == '*' && i + 1 < len && buf[i + 1] == '/') {
                    i += 2;
                    break;
                }
                if (buf[i] == '\n') {
                    line++;
                    i++;
                    lineStart = i;
                    continue;
                }
                i++;
            }
            continue;
        }

        /* String and character literals; escapes are consumed in pairs. */
        if (c == '"' || c == '\'') {
            char quote = (char)c;
            i++;
            while (i < len) {
                if (buf[i] == '\\' && i + 1 < len) {
                    if (buf[i + 1] == '\n') {
                        line++;
                        i += 2;
                        lineStart = i;
                        continue;
                    }
                    if (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n') {
                        line++;
                        i += 3;
                        lineStart = i;
                        continue;
                    }
                    i += 2;
                    continue;
                }
                if (buf[i] == quote) {
                    i++;
                    break;
                }
                if (buf[i] == '\n') {
                    line++;
                    i++;
                    lineStart = i;
                    continue;
                }
                i++;
            }
            continue;
        }

        /* pp-number: digits, letters, '.', digit separators and exponent signs. */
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

        /* Identifier: [A-Za-z_][A-Za-z0-9_]* */
        if (isalpha(c) || c == '_') {
            size_t start = i;
            size_t col = (start - lineStart) + 1;
            i++;
            while (i < len && isIdentChar((unsigned char)buf[i])) {
                i++;
            }

            if (i < len && buf[i] == '"' && isRawStringPrefix(buf + start, i - start)) {
                size_t end = skipRawString(buf, len, i, &line, &lineStart);
                if (end != 0) {
                    i = end;
                    continue;
                }
            }

            const SymSlot *sym = lookupSymbol(buf + start, i - start);
            if (sym == NULL) continue;
            const CryptoRule *rule = sym->rule;
            if (rule != NULL &&
                (!rule->requireCall || isFollowedByParen(buf, len, i))) {
                findingListPush(out, filename, line, col, rule);
            }
            if (sym->disp != NULL) {
                scanDispatchCallArgs(buf, len, i, line, col + (i - start),
                                     sym->disp->kind, filename, out);
            }
            continue;
        }

        i++;
    }
}

/* ========================= 5. File & Directory I/O ========================== */

#ifndef IANUS_LEXER_ONLY

/* C, C++ and Objective-C translation units and headers. */
static int hasSourceExtension(const char *name) {
    static const char *const exts[] = {
        ".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++",
        ".ipp", ".inl", ".tpp", ".m", ".mm", NULL
    };
    const char *dot = strrchr(name, '.');
    if (dot == NULL) return 0;
    for (size_t i = 0; exts[i] != NULL; i++) {
        if (strcmp(dot, exts[i]) == 0) return 1;
    }
    return 0;
}

static int hasBinExtension(const char *name) {
    const char *dot = strrchr(name, '.');
    if (dot == NULL) return 0;
    if (strcmp(dot, ".so") == 0 || strcmp(dot, ".dylib") == 0 ||
        strcmp(dot, ".bundle") == 0 || strcmp(dot, ".o") == 0) {
        return 1;
    }
    /* Versioned shared objects: libfoo.so.3, libfoo.so.1.1 */
    return strstr(name, ".so.") != NULL;
}

/* When set, binary findings also include symbols the binary *defines*.
 * Useful to audit a crypto library itself; off by default because a library
 * that merely exports MD5 is not a consumer of MD5. */
static int gIncludeExports = 0;

typedef struct {
    const char *path;
    FindingList *out;
    unsigned char seen[sizeof(rules) / sizeof(rules[0])][2];
} BinScanCtx;

static void onBinarySymbol(const char *sym, size_t symLen, IanusBinFormat fmt,
                           int isImport, void *userdata) {
    (void)fmt;
    BinScanCtx *ctx = (BinScanCtx *)userdata;
    if (!isImport && !gIncludeExports) return;

    const CryptoRule *rule = matchRule(sym, symLen);
    if (rule == NULL) return;

    /* .dynsym and .symtab (or several Fat slices) list the same symbol more
     * than once: report each (rule, import/export) pair once per file. */
    size_t idx = (size_t)(rule - rules);
    int slot = isImport ? 0 : 1;
    if (ctx->seen[idx][slot]) return;
    ctx->seen[idx][slot] = 1;

    findingListPushKind(ctx->out, ctx->path, 0, 0, rule,
                        isImport ? FINDING_BINARY_IMPORT : FINDING_BINARY_EXPORT);
}

/*
 * Reads a whole regular file. Type and size are checked with fstat() on the
 * already-open descriptor to avoid a stat()/open() TOCTOU race.
 * Returns 0 on success (empty file -> NULL/0), 1 if skipped, -1 on error.
 */
static int readFile(const char *path, char **outBuf, size_t *outLen) {
    FILE *fp = NULL;
    char *buf = NULL;
    struct stat st;
    int rc = -1;

    *outBuf = NULL;
    *outLen = 0;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "ianus: cannot open '%s': %s\n", path, strerror(errno));
        goto cleanup;
    }

    if (fstat(fileno(fp), &st) != 0) {
        fprintf(stderr, "ianus: fstat failed on '%s': %s\n", path, strerror(errno));
        goto cleanup;
    }

    if (!S_ISREG(st.st_mode)) {
        rc = 1;
        goto cleanup;
    }

    if (st.st_size < 0) {
        goto cleanup;
    }

    if (st.st_size == 0) {
        rc = 0;
        goto cleanup;
    }

    if ((uintmax_t)st.st_size > (uintmax_t)MAX_FILE_SIZE) {
        fprintf(stderr, "ianus: skipping oversized file '%s' (> %lu MiB)\n",
                path, (unsigned long)(MAX_FILE_SIZE / (1024UL * 1024UL)));
        rc = 1;
        goto cleanup;
    }

    size_t fileSize = (size_t)st.st_size;
    buf = xmalloc(fileSize);

    size_t nread = fread(buf, 1, fileSize, fp);
    if (ferror(fp)) {
        fprintf(stderr, "ianus: read error on '%s': %s\n", path, strerror(errno));
        goto cleanup;
    }

    *outBuf = buf;
    *outLen = nread;
    buf = NULL;
    rc = 0;

cleanup:
    free(buf);
    if (fp != NULL) fclose(fp);
    return rc;
}

static int scanFile(const char *path, FindingList *out,
                    size_t *filesScanned, int allowText) {
    char *buf = NULL;
    size_t len = 0;

    int rc = readFile(path, &buf, &len);
    if (rc < 0) return -1;
    if (rc > 0) return 0;

    if (buf != NULL && len > 0 &&
        ianus_bin_detect((const uint8_t *)buf, len) != IANUS_BIN_NONE) {
        (*filesScanned)++;
        BinScanCtx *ctx = xmalloc(sizeof(*ctx));
        memset(ctx, 0, sizeof(*ctx));
        ctx->path = path;
        ctx->out = out;
        ianus_bin_scan((const uint8_t *)buf, len, onBinarySymbol, ctx);
        free(ctx);
        free(buf);
        return 0;
    }

    if (!allowText) {
        free(buf);
        return 0;
    }

    (*filesScanned)++;

    if (buf != NULL) {
        if (len > 0) scanBuffer(buf, len, path, out);
        free(buf);
    }
    return 0;
}

#if !defined(IANUS_NO_MAIN) || defined(IANUS_TESTING)
static const char *riskTierToString(RiskTier risk) {
    switch (risk) {
    case RISK_BROKEN_CLASSIC: return "BROKEN-CLASSIC";
    case RISK_HNDL_CRITICAL:  return "HNDL-CRITICAL";
    case RISK_QUANTUM_SIG:    return "QUANTUM-SIGNATURE";
    case RISK_PQC_READY:      return "PQC-READY";
    }
    return "UNKNOWN";
}

static const char *findingKindToString(FindingKind kind) {
    switch (kind) {
    case FINDING_SOURCE:        return "source";
    case FINDING_BINARY_IMPORT: return "binary-import";
    case FINDING_BINARY_EXPORT: return "binary-export";
    }
    return "unknown";
}

#include "ianus_ignore.h"
#include "ianus_cbom.h"
#include "ianus_sarif.h"
#endif

/* Active ignore list and the length of the current scan root, so that
 * anchored patterns ("src/vendor/") match paths relative to that root. */
static const IgnoreList *gActiveIgnore = NULL;
static size_t gRootLen = 0;

static const char *relativeToRoot(const char *path) {
    const char *rel = path + gRootLen;
    while (*rel == '/') rel++;
    return rel;
}

/*
 * Recursive traversal. The path given on the command line (depth 0) is
 * resolved with stat() so an explicit symlink is followed; below it lstat()
 * is used and symlinks are skipped, which rules out symlink loops.
 */
static int scanPath(const char *path, int depth, FindingList *out, size_t *filesScanned) {
    if (depth > MAX_DIR_DEPTH) {
        fprintf(stderr, "ianus: max directory depth (%d) exceeded at '%s'\n",
                MAX_DIR_DEPTH, path);
        return -1;
    }

    if (depth == 0) gRootLen = strlen(path);

    struct stat st;
    int stRc = (depth == 0) ? stat(path, &st) : lstat(path, &st);
    if (stRc != 0) {
        fprintf(stderr, "ianus: cannot stat '%s': %s\n", path, strerror(errno));
        return -1;
    }

    if (depth > 0 && S_ISLNK(st.st_mode)) return 0;

    /* Prune ignored entries before opening them; never ignore an explicit target. */
    if (depth > 0 && gActiveIgnore != NULL &&
        ianusIgnoreMatch(gActiveIgnore, relativeToRoot(path), S_ISDIR(st.st_mode))) {
        return 0;
    }

    if (S_ISREG(st.st_mode)) {
        if (depth == 0 || hasSourceExtension(path)) {
            return scanFile(path, out, filesScanned, 1);
        }
        if (hasBinExtension(path) || (st.st_mode & 0111) != 0) {
            return scanFile(path, out, filesScanned, 0);
        }
        return 0;
    }

    if (!S_ISDIR(st.st_mode)) return 0;

    DIR *dir = opendir(path);
    if (dir == NULL) {
        fprintf(stderr, "ianus: cannot open dir '%s': %s\n", path, strerror(errno));
        return -1;
    }

    int hadError = 0;
    struct dirent *ent;
    size_t dirLen = strlen(path);
    int needSlash = (dirLen > 0 && path[dirLen - 1] != '/');

    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 ||
            strcmp(ent->d_name, "..") == 0 ||
            strcmp(ent->d_name, ".git") == 0) {
            continue;
        }

        /* Heap-allocated child path keeps deep recursion off the stack. */
        size_t nameLen = strlen(ent->d_name);
        size_t fullLen = dirLen + (size_t)needSlash + nameLen + 1;
        char *child = xmalloc(fullLen);
        snprintf(child, fullLen, "%s%s%s", path, needSlash ? "/" : "", ent->d_name);

        if (scanPath(child, depth + 1, out, filesScanned) != 0) {
            hadError = 1;
        }
        free(child);
    }

    closedir(dir);
    return hadError ? -1 : 0;
}

#endif /* IANUS_LEXER_ONLY */

/* ======================= 6. Output Formatters & CLI ========================= */

#if !defined(IANUS_NO_MAIN) || defined(IANUS_TESTING)
/* A finding fails CI when it is vulnerable and at least as severe as the
 * threshold (tiers are ordered: lower value = more urgent). */
static int failsThreshold(const Finding *f, RiskTier failOn) {
    return f->rule->risk != RISK_PQC_READY && f->rule->risk <= failOn;
}

static int hasFailingFindings(const FindingList *list, RiskTier failOn) {
    for (size_t i = 0; i < list->count; i++) {
        if (failsThreshold(&list->items[i], failOn)) return 1;
    }
    return 0;
}

#endif

#ifdef IANUS_TESTING
static int hasVulnerableFindings(const FindingList *list) {
    return hasFailingFindings(list, RISK_QUANTUM_SIG);
}
#endif

#ifndef IANUS_NO_MAIN

static void countByRisk(const FindingList *list, size_t *broken,
                        size_t *hndl, size_t *sig, size_t *pqc) {
    *broken = 0;
    *hndl = 0;
    *sig = 0;
    *pqc = 0;

    for (size_t i = 0; i < list->count; i++) {
        switch (list->items[i].rule->risk) {
        case RISK_BROKEN_CLASSIC: (*broken)++; break;
        case RISK_HNDL_CRITICAL:  (*hndl)++;   break;
        case RISK_QUANTUM_SIG:    (*sig)++;    break;
        case RISK_PQC_READY:      (*pqc)++;    break;
        }
    }
}

/* Minimal RFC 8259 string encoder: output-only JSON does not need a library. */
static void printJsonString(FILE *out, const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out);  break;
        case '\f': fputs("\\f", out);  break;
        case '\n': fputs("\\n", out);  break;
        case '\r': fputs("\\r", out);  break;
        case '\t': fputs("\\t", out);  break;
        default:
            if (*p < 0x20) {
                fprintf(out, "\\u%04x", (unsigned int)*p);
            } else {
                fputc((int)*p, out);
            }
            break;
        }
    }
    fputc('"', out);
}

static void printJson(const FindingList *list, size_t filesScanned) {
    size_t broken, hndl, sig, pqc;
    countByRisk(list, &broken, &hndl, &sig, &pqc);

    printf("{\n");
    printf("  \"tool\": \"ianus\",\n");
    printf("  \"version\": \"%s\",\n", IANUS_VERSION);
    printf("  \"summary\": {\n");
    printf("    \"files_scanned\": %zu,\n", filesScanned);
    printf("    \"total_findings\": %zu,\n", list->count);
    printf("    \"broken_classic\": %zu,\n", broken);
    printf("    \"hndl_critical\": %zu,\n", hndl);
    printf("    \"quantum_signature\": %zu,\n", sig);
    printf("    \"pqc_ready\": %zu\n", pqc);
    printf("  },\n");
    printf("  \"findings\": [\n");

    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        printf("    {\n");
        printf("      \"file\": ");
        printJsonString(stdout, f->file);
        printf(",\n");
        printf("      \"kind\": \"%s\",\n", findingKindToString(f->kind));
        if (f->kind == FINDING_SOURCE) {
            printf("      \"line\": %zu,\n", f->line);
            printf("      \"column\": %zu,\n", f->col);
        }
        printf("      \"symbol\": ");
        printJsonString(stdout, f->rule->symbol);
        printf(",\n");
        printf("      \"algorithm\": ");
        printJsonString(stdout, f->rule->algorithm);
        printf(",\n");
        printf("      \"risk_tier\": \"%s\",\n", riskTierToString(f->rule->risk));
        printf("      \"migration\": ");
        printJsonString(stdout, f->rule->migration);
        printf("\n    }%s\n", (i + 1 < list->count) ? "," : "");
    }

    printf("  ]\n");
    printf("}\n");
}

static void printText(const FindingList *list, size_t filesScanned, int quiet) {
    size_t broken, hndl, sig, pqc;
    countByRisk(list, &broken, &hndl, &sig, &pqc);

    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        if (f->kind == FINDING_SOURCE) {
            printf("[%s] %s:%zu:%zu: %s (%s) -> %s\n",
                   riskTierToString(f->rule->risk), f->file, f->line, f->col,
                   f->rule->symbol, f->rule->algorithm, f->rule->migration);
        } else {
            printf("[%s] %s: %s %s (%s) -> %s\n",
                   riskTierToString(f->rule->risk), f->file,
                   f->kind == FINDING_BINARY_IMPORT ? "imports" : "exports",
                   f->rule->symbol, f->rule->algorithm, f->rule->migration);
        }
    }

    if (quiet) return;
    printf("%sianus %s: scanned %zu file(s), %zu finding(s) "
           "[broken-classic: %zu, hndl-critical: %zu, quantum-signature: %zu, pqc-ready: %zu]\n",
           list->count > 0 ? "\n" : "",
           IANUS_VERSION, filesScanned, list->count, broken, hndl, sig, pqc);
}

typedef enum {
    OUT_TEXT = 0,
    OUT_JSON = 1,
    OUT_CBOM = 2,
    OUT_SARIF = 3
} OutputFormat;

static void printUsage(FILE *out) {
    fprintf(out,
            "Usage: ianus [options] [--] <path> [path ...]\n"
            "\n"
            "Scans C/C++/Objective-C sources and ELF64/Mach-O binaries for classical\n"
            "and quantum-vulnerable cryptography.\n"
            "\n"
            "Output:\n"
            "  --json               JSON report\n"
            "  --cbom               OWASP CycloneDX 1.6 CBOM\n"
            "  --sarif              SARIF 2.1.0 (GitHub code scanning)\n"
            "  -q, --quiet          Text mode: omit the summary line\n"
            "\n"
            "Scanning:\n"
            "  --include-exports    Also report crypto symbols a binary defines\n"
            "                       (default: only symbols it imports/uses)\n"
            "  --ignore-file <file> Read ignore patterns from <file> (default: .ianusignore)\n"
            "  --no-ignore          Do not read any ignore file\n"
            "\n"
            "CI:\n"
            "  --fail-on <tier>     Lowest tier that makes ianus exit 1:\n"
            "                       broken | hndl | signature (default) | never\n"
            "\n"
            "  -v, --version        Show version\n"
            "  -h, --help           Show this help\n"
            "\n"
            "Exit codes:\n"
            "  0  No finding at or above the --fail-on tier\n"
            "  1  Vulnerable cryptographic primitives found\n"
            "  2  I/O or usage error\n");
}

/* Returns 0 and sets *tier, or -1 for an unknown name. "never" -> -2 marker. */
static int parseFailOn(const char *s, int *tier) {
    if (strcmp(s, "broken") == 0)    { *tier = RISK_BROKEN_CLASSIC; return 0; }
    if (strcmp(s, "hndl") == 0)      { *tier = RISK_HNDL_CRITICAL;  return 0; }
    if (strcmp(s, "signature") == 0) { *tier = RISK_QUANTUM_SIG;    return 0; }
    if (strcmp(s, "never") == 0)     { *tier = -1;                  return 0; }
    return -1;
}

int main(int argc, char **argv) {
    OutputFormat outFmt = OUT_TEXT;
    int endOfOpts = 0;
    int noIgnore = 0;
    int quiet = 0;
    int failOn = RISK_QUANTUM_SIG;
    const char *ignoreFile = NULL;
    const char **paths = xmalloc((size_t)argc * sizeof(*paths));
    size_t pathCount = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (endOfOpts || a[0] != '-' || a[1] == '\0') {
            paths[pathCount++] = a;
        } else if (strcmp(a, "--") == 0) {
            endOfOpts = 1;
        } else if (strcmp(a, "--json") == 0) {
            outFmt = OUT_JSON;
        } else if (strcmp(a, "--cbom") == 0) {
            outFmt = OUT_CBOM;
        } else if (strcmp(a, "--sarif") == 0) {
            outFmt = OUT_SARIF;
        } else if (strcmp(a, "-q") == 0 || strcmp(a, "--quiet") == 0) {
            quiet = 1;
        } else if (strcmp(a, "--include-exports") == 0) {
            gIncludeExports = 1;
        } else if (strcmp(a, "--no-ignore") == 0) {
            noIgnore = 1;
        } else if (strcmp(a, "--ignore-file") == 0 || strcmp(a, "--fail-on") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ianus: %s requires an argument\n", a);
                free(paths);
                return EXIT_IO_ERROR;
            }
            if (a[2] == 'i') {
                ignoreFile = argv[++i];
            } else if (parseFailOn(argv[++i], &failOn) != 0) {
                fprintf(stderr, "ianus: unknown --fail-on tier '%s' "
                                "(expected broken, hndl, signature or never)\n", argv[i]);
                free(paths);
                return EXIT_IO_ERROR;
            }
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            free(paths);
            printUsage(stdout);
            return EXIT_CLEAN;
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--version") == 0) {
            free(paths);
            printf("ianus %s\n", IANUS_VERSION);
            return EXIT_CLEAN;
        } else {
            fprintf(stderr, "ianus: unknown option '%s'\n", a);
            free(paths);
            printUsage(stderr);
            return EXIT_IO_ERROR;
        }
    }

    if (pathCount == 0) {
        free(paths);
        printUsage(stderr);
        return EXIT_IO_ERROR;
    }

    IgnoreList ignoreList;
    ianusIgnoreInit(&ignoreList);
    if (!noIgnore) {
        int rc = ianusIgnoreLoadFile(&ignoreList, ignoreFile != NULL ? ignoreFile : ".ianusignore");
        if (rc < 0 || (rc > 0 && ignoreFile != NULL)) {
            fprintf(stderr, "ianus: cannot read ignore file '%s'\n",
                    ignoreFile != NULL ? ignoreFile : ".ianusignore");
            ianusIgnoreFree(&ignoreList);
            free(paths);
            return EXIT_IO_ERROR;
        }
        if (ignoreList.count > 0) {
            gActiveIgnore = &ignoreList;
        }
    }

    FindingList findings;
    findingListInit(&findings);
    size_t filesScanned = 0;
    int hadError = 0;

    for (size_t i = 0; i < pathCount; i++) {
        if (scanPath(paths[i], 0, &findings, &filesScanned) != 0) {
            hadError = 1;
        }
    }
    gActiveIgnore = NULL;

    switch (outFmt) {
    case OUT_CBOM:  ianusCbomWrite(stdout, &findings, filesScanned); break;
    case OUT_SARIF: ianusSarifWrite(stdout, &findings); break;
    case OUT_JSON:  printJson(&findings, filesScanned); break;
    case OUT_TEXT:  printText(&findings, filesScanned, quiet); break;
    }

    int exitCode = EXIT_CLEAN;
    if (hadError) {
        exitCode = EXIT_IO_ERROR;
    } else if (failOn >= 0 && hasFailingFindings(&findings, (RiskTier)failOn)) {
        exitCode = EXIT_FINDINGS;
    }

    findingListFree(&findings);
    ianusIgnoreFree(&ignoreList);
    free(paths);
    return exitCode;
}

#endif /* IANUS_NO_MAIN */
