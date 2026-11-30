/*
 * ============================================================================
 * ianus — Scanner C99 a zero dipendenze per Crittografia Post-Quantum e CBOM
 * ============================================================================
 *
 * OBIETTIVO DI QUESTA FASE (Fase 1 / v0.1 — Scanner Deterministico):
 *   Analizzare intere codebase C/H ad altissima velocità, senza dipendenze
 *   esterne, per rilevare primitive crittografiche classiche vulnerabili o
 *   obsolete, classificarle per urgenza reale (Broken-Classic, HNDL-Critical,
 *   Quantum-Signature) e produrre un report testuale o JSON (CBOM) pronto
 *   per pipeline CI/CD.
 *
 * OBIETTIVO DELLA PROSSIMA FASE (Fase 2 / v0.2 — Loop Neuro-Simbolico):
 *   Collegare l'output JSON strutturato di questo scanner a un modulo di
 *   migrazione guidato da LLM locale (Ollama) o API: l'IA riscriverà i blocchi
 *   vulnerabili verso OpenSSL 3.5+ EVP / liboqs (ML-KEM, ML-DSA), mentre una
 *   gabbia deterministica (compilatore Clang + AddressSanitizer + test
 *   funzionali) validerà o respingerà ogni patch in loop automatico.
 *
 * PANORAMICA DELLE SEZIONI DEL FILE:
 *   1. Strutture dati e Tabella Regole (Data-Driven + lunghezze a compile-time)
 *      Associa ogni simbolo vulnerabile a livello di rischio e target NIST.
 *   2. Gestione Memoria (xmalloc / xrealloc / xstrdup)
 *      Wrapper fail-fast: in un tool CLI l'esaurimento RAM termina subito.
 *   3. Array Dinamico Risultati (FindingList)
 *      Contenitore contiguo nello Heap con raddoppio geometrico e controllo
 *      di overflow sugli interi.
 *   4. Mini-Lexer C Zero-Copy e Length-Bounded (scanBuffer / matchRule)
 *      Scansiona byte per byte usando (buf, len) senza fidarsi di '\0',
 *      saltando commenti e stringhe e disambiguando simboli corti (MD5/RC4).
 *   5. I/O File e Attraversamento Ricorsivo POSIX (readFile / scanPath)
 *      Lettura sicura anti-TOCTOU con fstat(), cap 64 MiB e protezione da
 *      symlink circolari tramite lstat().
 *   6. Formatter Output (Testo / JSON) e Entry Point CLI (main)
 *      Serializzazione JSON fatta a mano (zero dipendenze) e exit code UNIX
 *      standard (0 = pulito, 1 = rilevamenti, 2 = errore I/O o d'uso).
 *
 * GUARDIE DI COMPILAZIONE (per test e fuzzing senza warning -Wunused-function):
 *   - IANUS_NO_MAIN    : esclude CLI e formatter (usata in tests/test_ianus.c)
 *   - IANUS_LEXER_ONLY : esclude anche l'I/O filesystem (usata nel libFuzzer)
 */

/* Sblocca le API POSIX.1-2008 (opendir, lstat, fstat, fileno) mantenendo il
 * controllo rigoroso dello standard -std=c99 -pedantic su macOS e Linux. */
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

#define IANUS_VERSION   "1.0.0"
#include "ianus_bin.h"
#define MAX_FILE_SIZE   (64UL * 1024UL * 1024UL) /* Limite 64 MiB: evita OOM su file enormi */
#define MAX_DIR_DEPTH   128                      /* Limite ricorsione: protegge lo Stack */

/* Exit code convenzione UNIX/CI (come grep): permettono a GitHub Actions di
 * distinguere tra codice pulito, vulnerabilità trovate ed errori di sistema. */
#define EXIT_CLEAN      0
#define EXIT_FINDINGS   1
#define EXIT_IO_ERROR   2

/* ============================ 1. Data Structures ============================ */

/* Perché 3 livelli di rischio invece di un semplice HIGH/CRITICAL generico?
 * In PQC la priorità operativa dipende dalla minaccia:
 * - BROKEN_CLASSIC: rotto già oggi con computer classici (fix immediato).
 * - HNDL_CRITICAL : cifratura/scambio chiavi attaccabile con "Harvest Now,
 *                   Decrypt Later" (dati intercettati oggi, decifrati domani).
 * - QUANTUM_SIG   : firme digitali (non soffrono di HNDL retroattivo, migrabili
 *                   dopo la confidenzialità). */
typedef enum {
    RISK_BROKEN_CLASSIC = 0,
    RISK_HNDL_CRITICAL  = 1,
    RISK_QUANTUM_SIG    = 2,
    RISK_PQC_READY      = 3
} RiskTier;

typedef struct {
    const char *symbol;
    size_t symbolLen;        /* Calcolata a compile-time: evita strlen() nel hot-loop */
    const char *algorithm;
    RiskTier risk;
    int requireCall;         /* 1 = richiede '(' dopo il nome (evita falsi positivi su enum/var) */
    const char *migration;
} CryptoRule;

typedef struct {
    char *file;              /* Copia allocata nello Heap (posseduta da FindingList) */
    size_t line;             /* 1-based */
    size_t col;              /* 1-based */
    const CryptoRule *rule;  /* Punta alla tabella statica: NON va mai liberato con free() */
} Finding;

typedef struct {
    Finding *items;
    size_t count;
    size_t capacity;
} FindingList;

/* Macro che calcola la lunghezza della stringa letterale a tempo di compilazione
 * con sizeof(sym) - 1, eliminando milioni di chiamate strlen() a runtime. */
#define RULE(sym, alg, risk, call, mig) \
    { (sym), sizeof(sym) - 1, (alg), (risk), (call), (mig) }

/* Tabella statica data-driven con sentinella finale a NULL:
 * separa completamente i dati dalla logica del lexer e risiede nel segmento
 * dati in sola lettura del binario (zero allocazioni sullo Heap). */
static const CryptoRule rules[] = {
    /* Primitive classiche già compromesse */
    RULE("MD5_Init",             "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("MD5_Update",           "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("MD5_Final",            "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("MD5",                  "MD5",      RISK_BROKEN_CLASSIC, 1, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("EVP_md5",              "MD5",      RISK_BROKEN_CLASSIC, 0, "Replace EVP_md5() with EVP_sha256() or EVP_sha3_256()"),
    RULE("SHA1_Init",            "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("SHA1_Update",          "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("SHA1_Final",           "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("SHA1",                 "SHA-1",    RISK_BROKEN_CLASSIC, 1, "Migrate to SHA-256/SHA-3 via OpenSSL EVP_Digest*"),
    RULE("CC_MD5",               "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256 or CryptoKit SHA256"),
    RULE("CC_MD5_Init",          "MD5",      RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256_Init or CryptoKit SHA256"),
    RULE("CC_SHA1",              "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256 or CryptoKit SHA256"),
    /* mbedTLS (embedded / IoT) */
    RULE("mbedtls_md5_init",            "MD5",           RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA Crypto PSA_ALG_SHA_256"),
    RULE("mbedtls_md5_starts",          "MD5",           RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA Crypto PSA_ALG_SHA_256"),
    RULE("mbedtls_md5",                 "MD5",           RISK_BROKEN_CLASSIC, 1, "Migrate to mbedtls_sha256_* or PSA Crypto PSA_ALG_SHA_256"),
    RULE("mbedtls_sha1_init",           "SHA-1",         RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA Crypto PSA_ALG_SHA_256"),
    RULE("mbedtls_sha1_starts",         "SHA-1",         RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_sha256_* or PSA Crypto PSA_ALG_SHA_256"),
    RULE("mbedtls_sha1",                "SHA-1",         RISK_BROKEN_CLASSIC, 1, "Migrate to mbedtls_sha256_* or PSA Crypto PSA_ALG_SHA_256"),
    RULE("mbedtls_des_init",            "DES",           RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_gcm_* (AES-256-GCM) or PSA Crypto"),
    RULE("mbedtls_des3_crypt_ecb",      "3DES",          RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_gcm_* (AES-256-GCM) or PSA Crypto"),
    RULE("mbedtls_des3_crypt_cbc",      "3DES",          RISK_BROKEN_CLASSIC, 0, "Migrate to mbedtls_gcm_* (AES-256-GCM) or PSA Crypto"),
    RULE("mbedtls_arc4_setup",          "RC4",           RISK_BROKEN_CLASSIC, 0, "Replace ARC4 with AES-256-GCM or ChaCha20-Poly1305"),
    RULE("mbedtls_rsa_init",            "RSA",           RISK_HNDL_CRITICAL,  0, "Migrate RSA key transport to hybrid ML-KEM (FIPS 203)"),
    RULE("mbedtls_rsa_pkcs1_encrypt",   "RSA",           RISK_HNDL_CRITICAL,  0, "Migrate RSA key transport to hybrid ML-KEM (FIPS 203)"),
    RULE("mbedtls_ecdh_gen_public",     "ECDH",          RISK_HNDL_CRITICAL,  0, "Migrate ECDH key exchange to hybrid ML-KEM (FIPS 203)"),
    RULE("mbedtls_ecdh_compute_shared", "ECDH",          RISK_HNDL_CRITICAL,  0, "Migrate ECDH key exchange to hybrid ML-KEM (FIPS 203)"),
    RULE("mbedtls_dhm_make_public",     "DH",            RISK_HNDL_CRITICAL,  0, "Migrate DH key exchange to hybrid ML-KEM (FIPS 203)"),
    RULE("mbedtls_ecdsa_sign",          "ECDSA",         RISK_QUANTUM_SIG,    0, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    RULE("mbedtls_ecdsa_write_signature","ECDSA",        RISK_QUANTUM_SIG,    0, "Plan signature migration to NIST FIPS 204 ML-DSA"),

    /* libsodium (classically strong X25519/Ed25519, exposed to HNDL / Shor) */
    RULE("crypto_box_keypair",          "X25519",        RISK_HNDL_CRITICAL,  0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_box_easy",             "X25519",        RISK_HNDL_CRITICAL,  0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_box_seal",             "X25519",        RISK_HNDL_CRITICAL,  0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_scalarmult",           "X25519",        RISK_HNDL_CRITICAL,  0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_kx_keypair",           "X25519",        RISK_HNDL_CRITICAL,  0, "Classically strong X25519, but exposed to HNDL; wrap with hybrid ML-KEM-768"),
    RULE("crypto_sign_keypair",         "Ed25519",       RISK_QUANTUM_SIG,    0, "Classically strong Ed25519, but vulnerable to Shor's algorithm; plan ML-DSA migration"),
    RULE("crypto_sign_detached",        "Ed25519",       RISK_QUANTUM_SIG,    0, "Classically strong Ed25519, but vulnerable to Shor's algorithm; plan ML-DSA migration"),
    RULE("crypto_sign",                 "Ed25519",       RISK_QUANTUM_SIG,    1, "Classically strong Ed25519, but vulnerable to Shor's algorithm; plan ML-DSA migration"),

    /* wolfSSL / wolfCrypt & liboqs (incluso PQC nativo) */
    RULE("wc_InitMd5",                  "MD5",           RISK_BROKEN_CLASSIC, 0, "Migrate to wc_InitSha256 / wc_InitSha3_256"),
    RULE("wc_InitSha",                  "SHA-1",         RISK_BROKEN_CLASSIC, 0, "Migrate to wc_InitSha256 / wc_InitSha3_256"),
    RULE("wc_RsaPublicEncrypt",         "RSA",           RISK_HNDL_CRITICAL,  0, "Migrate RSA encryption to hybrid ML-KEM (wolfSSL ML-KEM)"),
    RULE("wc_ecc_sign_hash",            "ECDSA",         RISK_QUANTUM_SIG,    0, "Plan signature migration to wolfSSL ML-DSA (FIPS 204)"),
    RULE("wc_ed25519_sign_msg",         "Ed25519",       RISK_QUANTUM_SIG,    0, "Plan signature migration to wolfSSL ML-DSA (FIPS 204)"),
    RULE("wc_MlKemKey_Init",            "ML-KEM",        RISK_PQC_READY,      0, "Post-quantum KEM compliant with NIST FIPS 203"),
    RULE("wc_MlKemKey_Encapsulate",     "ML-KEM",        RISK_PQC_READY,      0, "Post-quantum KEM compliant with NIST FIPS 203"),
    RULE("wc_dilithium_sign_msg",       "ML-DSA",        RISK_PQC_READY,      0, "Post-quantum signature compliant with NIST FIPS 204"),
    RULE("OQS_KEM_encaps",              "ML-KEM",        RISK_PQC_READY,      0, "Post-quantum KEM via liboqs (verify NIST FIPS 203 parameter set)"),
    RULE("OQS_SIG_sign",                "ML-DSA/SLH-DSA",RISK_PQC_READY,      0, "Post-quantum signature via liboqs (verify FIPS 204/205 parameter set)"),

    RULE("CC_SHA1_Init",         "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Migrate to CC_SHA256_Init or CryptoKit SHA256"),
    RULE("EVP_sha1",             "SHA-1",    RISK_BROKEN_CLASSIC, 0, "Replace EVP_sha1() with EVP_sha256() or EVP_sha3_256()"),
    RULE("DES_set_key",          "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_ecb_encrypt",      "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_cbc_encrypt",      "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_ede3_cbc_encrypt", "3DES",     RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("EVP_des_cbc",          "DES",      RISK_BROKEN_CLASSIC, 0, "Replace with EVP_aes_256_gcm()"),
    RULE("EVP_des_ede3_cbc",     "3DES",     RISK_BROKEN_CLASSIC, 0, "Replace with EVP_aes_256_gcm()"),
    RULE("RC4_set_key",          "RC4",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM or ChaCha20-Poly1305 via EVP"),
    RULE("RC4",                  "RC4",      RISK_BROKEN_CLASSIC, 1, "Migrate to AES-256-GCM or ChaCha20-Poly1305 via EVP"),
    RULE("EVP_rc4",              "RC4",      RISK_BROKEN_CLASSIC, 0, "Replace with EVP_chacha20_poly1305() or EVP_aes_256_gcm()"),
    RULE("DSA_generate_key",     "DSA",      RISK_BROKEN_CLASSIC, 0, "Deprecated; migrate to EVP_DigestSign* (Ed25519 / ML-DSA)"),
    RULE("DSA_sign",             "DSA",      RISK_BROKEN_CLASSIC, 0, "Deprecated; migrate to EVP_DigestSign* (Ed25519 / ML-DSA)"),
    RULE("DSA_verify",           "DSA",      RISK_BROKEN_CLASSIC, 0, "Deprecated; migrate to EVP_DigestVerify* (Ed25519 / ML-DSA)"),

    /* Scambio chiavi e confidenzialità: priorità HNDL */
    RULE("RSA_new",                  "RSA",  RISK_HNDL_CRITICAL, 0, "Migrate to OpenSSL 3.5+ EVP hybrid KEM (X25519MLKEM768)"),
    RULE("RSA_generate_key",         "RSA",  RISK_HNDL_CRITICAL, 0, "Migrate to OpenSSL 3.5+ EVP_PKEY* / FIPS 203 ML-KEM"),
    RULE("RSA_generate_key_ex",      "RSA",  RISK_HNDL_CRITICAL, 0, "Migrate to OpenSSL 3.5+ EVP_PKEY* / FIPS 203 ML-KEM"),
    RULE("RSA_public_encrypt",       "RSA",  RISK_HNDL_CRITICAL, 0, "Replace RSA encryption with hybrid ML-KEM + AES-256-GCM"),
    RULE("RSA_private_decrypt",      "RSA",  RISK_HNDL_CRITICAL, 0, "Replace RSA decryption with hybrid ML-KEM + AES-256-GCM"),
    RULE("DH_new",                   "DH",   RISK_HNDL_CRITICAL, 0, "Migrate key exchange to OpenSSL 3.5+ hybrid ML-KEM"),
    RULE("DH_generate_key",          "DH",   RISK_HNDL_CRITICAL, 0, "Migrate key exchange to OpenSSL 3.5+ hybrid ML-KEM"),
    RULE("DH_compute_key",           "DH",   RISK_HNDL_CRITICAL, 0, "Migrate key exchange to OpenSSL 3.5+ hybrid ML-KEM"),
    RULE("ECDH_compute_key",         "ECDH", RISK_HNDL_CRITICAL, 0, "Migrate to OpenSSL 3.5+ hybrid X25519MLKEM768 via EVP"),
    RULE("EC_KEY_new",               "ECC",  RISK_HNDL_CRITICAL, 0, "Audit role; migrate key exchange to hybrid ML-KEM via EVP"),
    RULE("EC_KEY_new_by_curve_name", "ECC",  RISK_HNDL_CRITICAL, 0, "Audit role; migrate key exchange to hybrid ML-KEM via EVP"),
    RULE("EC_KEY_generate_key",      "ECC",  RISK_HNDL_CRITICAL, 0, "Audit role; migrate key exchange to hybrid ML-KEM via EVP"),

    /* Firme vulnerabili a Shor (non soggette a HNDL retroattivo) */
    RULE("RSA_sign",         "RSA-SIG", RISK_QUANTUM_SIG, 0, "Migrate to EVP_DigestSign* targeting FIPS 204 ML-DSA"),
    RULE("RSA_verify",       "RSA-SIG", RISK_QUANTUM_SIG, 0, "Migrate to EVP_DigestVerify* targeting FIPS 204 ML-DSA"),
    RULE("ECDSA_sign",       "ECDSA",   RISK_QUANTUM_SIG, 0, "Migrate to EVP_DigestSign* targeting FIPS 204 ML-DSA"),
    RULE("ECDSA_verify",     "ECDSA",   RISK_QUANTUM_SIG, 0, "Migrate to EVP_DigestVerify* targeting FIPS 204 ML-DSA"),
    RULE("ECDSA_do_sign",    "ECDSA",   RISK_QUANTUM_SIG, 0, "Migrate to EVP_DigestSign* targeting FIPS 204 ML-DSA"),
    RULE("ECDSA_do_verify",  "ECDSA",   RISK_QUANTUM_SIG, 0, "Migrate to EVP_DigestVerify* targeting FIPS 204 ML-DSA"),

    {NULL, 0, NULL, RISK_BROKEN_CLASSIC, 0, NULL}
};

/* Prototipi con linkage esterno: richiamabili da unit test e libFuzzer. */
void findingListInit(FindingList *list);
void findingListFree(FindingList *list);
void scanBuffer(const char *buf, size_t len, const char *filename, FindingList *out);

/* ========================= 2. Memory & Utilities ============================ */

/* Perché wrapper fail-fast invece di propagare NULL ovunque?
 * In uno scanner CLI, se il sistema esaurisce la RAM non esiste alcun recupero
 * sensato: terminare subito mantiene pulite le funzioni core ed evita dereferenze
 * NULL accidentali. */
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

/* Implementiamo xstrdup a mano (usando memcpy perché conosciamo già len)
 * così non dipendiamo da estensioni non-C99 e gestiamo l'OOM in un punto solo. */
static char *xstrdup(const char *s) {
    size_t len = strlen(s);
    char *copy = xmalloc(len + 1);
    memcpy(copy, s, len + 1);
    return copy;
}

/* ============================ 3. Finding List =============================== */

/* Perché un array dinamico contiguo invece di una linked list?
 * 1) Località di cache: tutti i Finding stanno adiacenti in RAM.
 * 2) Meno frammentazione e un solo free() sul contenitore finale. */
void findingListInit(FindingList *list) {
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

void findingListFree(FindingList *list) {
    /* Liberiamo prima le stringhe interne possedute da ogni item, poi l'array.
     * Azzerare i campi alla fine elimina rischi di dangling pointer / double free. */
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].file);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static void findingListPush(FindingList *list, const char *file,
                            size_t line, size_t col, const CryptoRule *rule) {
    /* Raddoppio geometrico (32 -> 64 -> 128...): garantisce inserimento O(1)
     * ammortizzato invece di O(N^2). Verifichiamo esplicitamente che il prodotto
     * newCap * sizeof(Finding) non vada in integer overflow prima di realloc(). */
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
}

/* ========================== 4. Zero-Copy C Lexer ============================ */

/* Perché (tok, tokLen) + memcmp invece di copiare il token e usare strcmp?
 * Zero-copy: non esegue alcuna malloc durante la scansione e confronta prima
 * due interi (tokLen == symbolLen), chiamando memcmp solo quando le lunghezze
 * coincidono davvero. */
static const CryptoRule *matchRule(const char *tok, size_t tokLen) {
    for (size_t i = 0; rules[i].symbol != NULL; i++) {
        if (tokLen == rules[i].symbolLen &&
            memcmp(tok, rules[i].symbol, tokLen) == 0) {
            return &rules[i];
        }
    }
    return NULL;
}

/* Lookahead leggero per simboli ambigui (es. MD5, SHA1, RC4): verifica se il
 * primo carattere non-whitespace dopo il simbolo è '(', distinguendo una vera
 * chiamata di funzione da un valore di enum o una variabile locale. */
#include "ianus_dispatch.h"

static int isFollowedByParen(const char *buf, size_t len, size_t pos) {
    while (pos < len && (buf[pos] == ' '  || buf[pos] == '\t' ||
                         buf[pos] == '\r' || buf[pos] == '\n')) {
        pos++;
    }
    return (pos < len && buf[pos] == '(');
}

/* Perché un lexer length-bounded (buf, len) invece di scansionare fino a '\0'
 * o usare strstr()/regex?
 * 1) Sopravvive a byte NUL ('\0') incorporati in file binari o input del fuzzer.
 * 2) Salta commenti e literal C eliminando i falsi positivi di grep/strstr.
 * 3) È O(N) lineare senza backtracking (immune a ReDoS delle regex). */
void scanBuffer(const char *buf, size_t len, const char *filename, FindingList *out) {
    size_t i = 0;
    size_t line = 1;
    size_t lineStart = 0;

    while (i < len) {
        /* Cast a unsigned char obbligatorio: passare un char negativo (es. byte
         * UTF-8) alle macro di <ctype.h> è Undefined Behavior in C. */
        unsigned char c = (unsigned char)buf[i];

        if (c == '\n') {
            line++;
            i++;
            lineStart = i;
            continue;
        }

        /* Commento su riga singola //: gestisce anche il line-splicing C (\ a
         * fine riga, sia LF che CRLF) che estende il commento alla riga seguente. */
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

        /* Commento multi-riga (slash-asterisco): aggiorna sempre line/lineStart
         * così le coordinate dei rilevamenti successivi restano esatte. */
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

        /* Stringhe "..." e caratteri '...': consuma le sequenze di escape (\")
         * a coppie per non chiudere il literal su una virgoletta escapata. */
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

        /* Identificatore C: [A-Za-z_][A-Za-z0-9_]* */
        if (isalpha(c) || c == '_') {
            size_t start = i;
            size_t col = (start - lineStart) + 1;
            i++;
            while (i < len && (isalnum((unsigned char)buf[i]) || buf[i] == '_')) {
                i++;
            }
            const CryptoRule *rule = matchRule(buf + start, i - start);
            if (rule != NULL) {
                if (!rule->requireCall || isFollowedByParen(buf, len, i)) {
                    findingListPush(out, filename, line, col, rule);
                }
            }
            const DispatchApi *disp = matchDispatchApi(buf + start, i - start);
            if (disp != NULL) {
                scanDispatchCallArgs(buf, len, i, line, col + (i - start),
                                     disp->kind, filename, out);
            }
            continue;
        }

        i++;
    }
}

/* ========================= 5. File & Directory I/O ========================== */

#ifndef IANUS_LEXER_ONLY

static int hasCExtension(const char *name) {
    const char *dot = strrchr(name, '.');
    if (dot == NULL) return 0;
    return (strcmp(dot, ".c") == 0 || strcmp(dot, ".h") == 0);
}

static int hasBinExtension(const char *name) {
    const char *dot = strrchr(name, '.');
    if (dot == NULL) return 0;
    return (strcmp(dot, ".so") == 0 ||
            strcmp(dot, ".dylib") == 0 ||
            strcmp(dot, ".bundle") == 0);
}

typedef struct {
    const char *path;
    FindingList *out;
    unsigned char seenRule[sizeof(rules) / sizeof(rules[0])];
} BinScanCtx;

static void onBinarySymbol(const char *sym, size_t symLen,
                           IanusBinFormat fmt, void *userdata) {
    (void)fmt;
    BinScanCtx *ctx = (BinScanCtx *)userdata;
    const CryptoRule *rule = matchRule(sym, symLen);
    if (rule == NULL) return;

    size_t idx = (size_t)(rule - rules);
    if (idx < sizeof(ctx->seenRule) && ctx->seenRule[idx]) return;
    if (idx < sizeof(ctx->seenRule)) ctx->seenRule[idx] = 1;

    findingListPush(ctx->out, ctx->path, 0, 0, rule);
}

/*
 * Carica un intero file regolare in un unico buffer contiguo nello Heap.
 * Perché fopen() seguito da fstat(fileno(fp)) invece di stat() prima di fopen()?
 * Elimina la race condition TOCTOU (Time-Of-Check to Time-Of-Use): controlliamo
 * tipo e dimensione sullo stesso descrittore già aperto.
 * Perché pattern "goto cleanup"? Centralizza free() e fclose() in un unico punto
 * di uscita, evitando leak nei rami d'errore.
 *
 * Valori di ritorno:
 *   0  = file letto (anche se vuoto: *outBuf = NULL, *outLen = 0)
 *   1  = file saltato (non regolare o oltre MAX_FILE_SIZE) -> non va contato
 *  -1  = errore I/O
 */
static int readFile(const char *path, char **outBuf, size_t *outLen) {
    FILE *fp = NULL;
    char *buf = NULL;
    struct stat st;
    int rc = -1;

    *outBuf = NULL;
    *outLen = 0;

    /* Modalità binaria "rb": impedisce traduzioni CR/LF e garantisce coerenza
     * tra st.st_size e i byte letti da fread(). */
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
    buf = NULL; /* Trasferimento esplicito di ownership al chiamante */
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
    if (rc > 0) return 0; /* Saltato (oversized o non regolare): non incrementa il contatore */

    if (buf != NULL && len > 0 &&
        ianus_bin_detect((const uint8_t *)buf, len) != IANUS_BIN_NONE) {
        (*filesScanned)++;
        BinScanCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.path = path;
        ctx.out = out;
        ianus_bin_scan((const uint8_t *)buf, len, onBinarySymbol, &ctx);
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

/*
 * Attraversa file e directory ricorsivamente.
 * Perché stat() a depth == 0 e lstat() a depth > 0?
 * - Se l'utente passa esplicitamente un symlink da CLI (depth == 0), vuole che
 *   venga seguito e scansionato.
 * - Dentro le sottocartelle (depth > 0), lstat() intercetta i symlink e li
 *   ignora, bloccando alla radice i loop infiniti da symlink circolari.
 */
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

#include "ianus_ignore.h"
#include "ianus_cbom.h"
#endif

/* Puntatore non-owning alla lista .ianusignore attiva durante la scansione CLI.
 * Evita di alterare la firma di scanPath() mantenendo zero allocazioni nel traversal. */
static const IgnoreList *gActiveIgnore = NULL;

static int scanPath(const char *path, int depth, FindingList *out, size_t *filesScanned) {
    if (depth > MAX_DIR_DEPTH) {
        fprintf(stderr, "ianus: max directory depth (%d) exceeded at '%s'\n",
                MAX_DIR_DEPTH, path);
        return -1;
    }

    struct stat st;
    int stRc = (depth == 0) ? stat(path, &st) : lstat(path, &st);
    if (stRc != 0) {
        fprintf(stderr, "ianus: cannot stat '%s': %s\n", path, strerror(errno));
        return -1;
    }

    if (depth > 0 && S_ISLNK(st.st_mode)) return 0;

    /* Potatura anticipata .ianusignore: esclude file/directory prima di opendir()/open().
     * A depth == 0 rispettiamo sempre il target passato esplicitamente dall'utente. */
    if (depth > 0 && gActiveIgnore != NULL &&
        ianusIgnoreMatch(gActiveIgnore, path, S_ISDIR(st.st_mode))) {
        return 0;
    }

    if (S_ISREG(st.st_mode)) {
        if (depth == 0) {
            return scanFile(path, out, filesScanned, 1);
        }
        if (hasCExtension(path)) {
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

        /* Path allocato dinamicamente invece di char child[PATH_MAX] sullo stack:
         * evita di consumare centinaia di KB di stack in ricorsioni profonde. */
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

static int hasVulnerableFindings(const FindingList *list) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i].rule->risk != RISK_PQC_READY) return 1;
    }
    return 0;
}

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

/* Perché serializzare il JSON a mano invece di includere cJSON/jansson?
 * In Fase 1 emettiamo solo output (non facciamo parsing JSON): un encoder RFC
 * 8259 sicuro richiede 20 righe e preserva la nostra politica a zero dipendenze. */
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
        printf("      \"line\": %zu,\n", f->line);
        printf("      \"column\": %zu,\n", f->col);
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

static void printText(const FindingList *list, size_t filesScanned) {
    size_t broken, hndl, sig, pqc;
    countByRisk(list, &broken, &hndl, &sig, &pqc);

    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        printf("[%s] %s:%zu:%zu: %s (%s) -> %s\n",
               riskTierToString(f->rule->risk),
               f->file, f->line, f->col,
               f->rule->symbol, f->rule->algorithm,
               f->rule->migration);
    }

    printf("\nianus %s: scanned %zu file(s), %zu finding(s) "
           "[broken-classic: %zu, hndl-critical: %zu, quantum-signature: %zu, pqc-ready: %zu]\n",
           IANUS_VERSION, filesScanned, list->count, broken, hndl, sig, pqc);
}

typedef enum {
    OUT_TEXT = 0,
    OUT_JSON = 1,
    OUT_CBOM = 2
} OutputFormat;

static void printUsage(FILE *out) {
    fprintf(out,
            "Usage: ianus [--json | --cbom] [--ignore-file <file>] [--no-ignore] [--] <path> [path ...]\n"
            "\n"
            "Options:\n"
            "  --json               Output compact JSON report\n"
            "  --cbom               Output OWASP CycloneDX 1.6 CBOM JSON\n"
            "  --ignore-file <file> Load ignore patterns from <file> (default: .ianusignore)\n"
            "  --no-ignore          Disable automatic .ianusignore loading\n"
            "  -v, --version        Show version\n"
            "  -h, --help           Show this help message\n"
            "  --                   End of options (subsequent args are paths)\n"
            "\n"
            "Exit codes:\n"
            "  0  Clean (no vulnerable primitives; pqc-ready findings allowed)\n"
            "  1  Vulnerable cryptographic primitives found\n"
            "  2  I/O or usage error\n");
}

int main(int argc, char **argv) {
    OutputFormat outFmt = OUT_TEXT;
    int endOfOpts = 0;
    int noIgnore = 0;
    const char *ignoreFile = NULL;
    const char **paths = xmalloc((size_t)argc * sizeof(*paths));
    size_t pathCount = 0;

    /* Raccogliamo opzioni e percorsi in un array lineare: consente di passare
     * --json / --cbom / --ignore-file in qualsiasi posizione prima di '--'. */
    for (int i = 1; i < argc; i++) {
        if (!endOfOpts && strcmp(argv[i], "--") == 0) {
            endOfOpts = 1;
        } else if (!endOfOpts && strcmp(argv[i], "--json") == 0) {
            outFmt = OUT_JSON;
        } else if (!endOfOpts && strcmp(argv[i], "--cbom") == 0) {
            outFmt = OUT_CBOM;
        } else if (!endOfOpts && strcmp(argv[i], "--no-ignore") == 0) {
            noIgnore = 1;
        } else if (!endOfOpts && strcmp(argv[i], "--ignore-file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ianus: --ignore-file requires a path argument\n");
                free(paths);
                return EXIT_IO_ERROR;
            }
            ignoreFile = argv[++i];
        } else if (!endOfOpts && (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)) {
            free(paths);
            printUsage(stdout);
            return EXIT_CLEAN;
        } else if (!endOfOpts && (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0)) {
            free(paths);
            printf("ianus %s\n", IANUS_VERSION);
            return EXIT_CLEAN;
        } else if (!endOfOpts && argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "ianus: unknown option '%s'\n", argv[i]);
            free(paths);
            printUsage(stderr);
            return EXIT_IO_ERROR;
        } else {
            paths[pathCount++] = argv[i];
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
        if (ignoreFile != NULL) {
            if (ianusIgnoreLoadFile(&ignoreList, ignoreFile) != 0) {
                fprintf(stderr, "ianus: cannot read ignore file '%s'\n", ignoreFile);
                ianusIgnoreFree(&ignoreList);
                free(paths);
                return EXIT_IO_ERROR;
            }
        } else {
            int rc = ianusIgnoreLoadFile(&ignoreList, ".ianusignore");
            if (rc < 0) {
                fprintf(stderr, "ianus: error reading '.ianusignore'\n");
                ianusIgnoreFree(&ignoreList);
                free(paths);
                return EXIT_IO_ERROR;
            }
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

    if (outFmt == OUT_CBOM) {
        ianusCbomWrite(stdout, &findings, filesScanned);
    } else if (outFmt == OUT_JSON) {
        printJson(&findings, filesScanned);
    } else {
        printText(&findings, filesScanned);
    }

    int exitCode = hadError ? EXIT_IO_ERROR
                            : (hasVulnerableFindings(&findings) ? EXIT_FINDINGS : EXIT_CLEAN);

    findingListFree(&findings);
    ianusIgnoreFree(&ignoreList);
    free(paths);
    return exitCode;
}

#endif /* IANUS_NO_MAIN */
