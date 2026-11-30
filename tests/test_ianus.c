#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
/*
 * Suite di unit test ed edge-case per ianus v0.1.
 *
 * Perché includiamo direttamente ../src/ianus.c con IANUS_NO_MAIN invece di
 * creare header e file oggetto separati?
 * Mantiene l'architettura piatta a file singolo e permette ai test di accedere
 * direttamente alle funzioni statiche interne (es. scanPath) senza esporle
 * nell'API pubblica.
 */

#define IANUS_NO_MAIN
#define IANUS_TESTING
#include "../src/ianus.c"

#include <unistd.h>

static int testsRun = 0;
static int testsFailed = 0;

#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg)); \
        testsFailed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ(actual, expected, msg) do { \
    size_t _a = (size_t)(actual); \
    size_t _e = (size_t)(expected); \
    if (_a != _e) { \
        fprintf(stderr, "  FAIL [%s:%d]: %s (got %zu, expected %zu)\n", \
                __func__, __LINE__, (msg), _a, _e); \
        testsFailed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = testsFailed; \
    testsRun++; \
    fn(); \
    if (testsFailed == _before) { \
        printf("  PASS %s\n", #fn); \
    } \
} while (0)

/* 1. Verifica i 3 livelli di rischio e le coordinate esatte (riga/colonna) */
static void testRiskTiersAndCoords(void) {
    const char *src =
        "void f(void) {\n"
        "    MD5_Init(&ctx);\n"
        "    ECDH_compute_key(out, len, pub, key, NULL);\n"
        "    ECDSA_sign(0, d, dlen, sig, &slen, ec);\n"
        "}\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(src, strlen(src), "tiers.c", &list);

    ASSERT_EQ(list.count, 3, "expected 3 findings");
    ASSERT_EQ(list.items[0].rule->risk, RISK_BROKEN_CLASSIC, "MD5_Init tier");
    ASSERT_EQ(list.items[0].line, 2, "MD5_Init line");
    ASSERT_EQ(list.items[0].col, 5, "MD5_Init col");

    ASSERT_EQ(list.items[1].rule->risk, RISK_HNDL_CRITICAL, "ECDH tier");
    ASSERT_EQ(list.items[1].line, 3, "ECDH line");

    ASSERT_EQ(list.items[2].rule->risk, RISK_QUANTUM_SIG, "ECDSA tier");
    ASSERT_EQ(list.items[2].line, 4, "ECDSA line");

    findingListFree(&list);
}

/* 2. Verifica commenti //, multi-riga e line-splicing con backslash */
static void testCommentsAndLineSplicing(void) {
    const char *src =
        "// MD5_Init(&a);\n"
        "/* RSA_new(); \n"
        "   ECDSA_sign(); */\n"
        "// spliced comment \\\n"
        "SHA1_Init(&b);\n"
        "DES_set_key(&k, &s);\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(src, strlen(src), "comments.c", &list);

    ASSERT_EQ(list.count, 1, "only DES_set_key outside comments should match");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "DES_set_key") == 0, "symbol");
    ASSERT_EQ(list.items[0].line, 6, "line tracking across comments and splices");

    findingListFree(&list);
}

/* 3. Verifica virgolette e backslash escapati dentro stringhe e char literal */
static void testStringsAndEscapes(void) {
    const char *src =
        "const char *a = \"MD5_Init() \\\" RSA_new() \\\"\";\n"
        "const char *b = \"trailing backslash\\\\\"; RSA_public_encrypt(1,2,3,4,5);\n"
        "char c = '\\''; /* char literal with escaped quote */ DH_new();\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(src, strlen(src), "strings.c", &list);

    ASSERT_EQ(list.count, 2, "expected matches right after closed strings");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "RSA_public_encrypt") == 0, "first match");
    ASSERT_EQ(list.items[0].line, 2, "first match line");
    ASSERT_TRUE(strcmp(list.items[1].rule->symbol, "DH_new") == 0, "second match");
    ASSERT_EQ(list.items[1].line, 3, "second match line");

    findingListFree(&list);
}

/* 4. Simboli corti (MD5, SHA1, RC4): devono richiedere '(' per evitare falsi positivi */
static void testRequireCallDisambiguation(void) {
    const char *src =
        "enum Alg { MD5 = 1, SHA1 = 2, RC4 = 3 };\n"
        "int x = MD5 + SHA1 + RC4;\n"
        "MD5(buf, len, out);\n"
        "RC4  \n  (&key, len, in, out);\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(src, strlen(src), "calls.c", &list);

    ASSERT_EQ(list.count, 2, "only actual calls MD5(...) and RC4(...) should match");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "MD5") == 0, "MD5 call");
    ASSERT_TRUE(strcmp(list.items[1].rule->symbol, "RC4") == 0, "RC4 multiline call");

    findingListFree(&list);
}

/* 5. Confini identificatore: evita i falsi positivi da sottostringa di grep/strstr */
static void testIdentifierBoundaries(void) {
    const char *src =
        "void my_MD5_Init(void);\n"
        "void MD5_Init_ex2(void);\n"
        "void custom_RSA_new_wrapper(void);\n"
        "int EVP_sha1_disabled = 1;\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(src, strlen(src), "bounds.c", &list);

    ASSERT_EQ(list.count, 0, "partial identifier substrings must not match");
    findingListFree(&list);
}

/* 6. Buffer ostili: vuoto, byte NUL incorporati, token non chiusi e byte UTF-8/binari */
static void testHostileBuffers(void) {
    FindingList list;
    findingListInit(&list);

    scanBuffer("", 0, "empty.c", &list);
    ASSERT_EQ(list.count, 0, "empty buffer");

    static const char withNul[] = "MD5_Init();\0RSA_new();";
    scanBuffer(withNul, sizeof(withNul) - 1, "nul.c", &list);
    ASSERT_EQ(list.count, 2, "must scan past embedded NUL bytes");
    findingListFree(&list);

    static const unsigned char hostile[] =
        "/* \xC3\xA0\xFF\xFE */ SHA1_Init();\n"
        "\"unterminated string with \\";
    findingListInit(&list);
    scanBuffer((const char *)hostile, sizeof(hostile) - 1, "hostile.c", &list);
    ASSERT_EQ(list.count, 1, "must detect valid token and survive unterminated tail");
    findingListFree(&list);
}

/* 7. Filesystem POSIX: filtro .c/.h, skip .git, symlink circolare e symlink radice */
static int writeSmallFile(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    size_t len = strlen(content);
    int ok = (fwrite(content, 1, len, fp) == len);
    fclose(fp);
    return ok ? 0 : -1;
}

static void testFilesystemAndSymlinks(void) {
    /* Perché mkdtemp() invece di un path fisso /tmp/ianus_test_tree?
     * Genera una directory univoca per ogni esecuzione, evitando collisioni
     * tra run paralleli in CI o su macchine condivise. */
    char rootDir[] = "/tmp/ianus_test_XXXXXX";
    ASSERT_TRUE(mkdtemp(rootDir) != NULL, "mkdtemp root");

    char pGit[256], pVuln[256], pEmpty[256], pTxt[256], pHidden[256], pLoop[256], pRootLink[256];
    snprintf(pGit,      sizeof(pGit),      "%s/.git", rootDir);
    snprintf(pVuln,     sizeof(pVuln),     "%s/vuln.c", rootDir);
    snprintf(pEmpty,    sizeof(pEmpty),    "%s/empty.h", rootDir);
    snprintf(pTxt,      sizeof(pTxt),      "%s/ignored.txt", rootDir);
    snprintf(pHidden,   sizeof(pHidden),   "%s/.git/hidden.c", rootDir);
    snprintf(pLoop,     sizeof(pLoop),     "%s/loop", rootDir);
    snprintf(pRootLink, sizeof(pRootLink), "%s/root_link.c", rootDir);

    int setupOk =
        mkdir(pGit, 0700) == 0 &&
        writeSmallFile(pVuln, "EC_KEY_new();\n") == 0 &&
        writeSmallFile(pEmpty, "") == 0 &&
        writeSmallFile(pTxt, "MD5_Init();\n") == 0 &&
        writeSmallFile(pHidden, "SHA1_Init();\n") == 0 &&
        symlink(rootDir, pLoop) == 0 &&
        symlink(pVuln, pRootLink) == 0;

    FindingList treeList;
    FindingList linkList;
    findingListInit(&treeList);
    findingListInit(&linkList);
    size_t treeFiles = 0;
    size_t linkFiles = 0;
    int rcTree = -1;
    int rcLink = -1;

    if (setupOk) {
        rcTree = scanPath(rootDir, 0, &treeList, &treeFiles);
        rcLink = scanPath(pRootLink, 0, &linkList, &linkFiles);
    }

    /* Pulizia garantita del filesystem temporaneo prima degli ASSERT */
    unlink(pRootLink);
    unlink(pLoop);
    unlink(pVuln);
    unlink(pEmpty);
    unlink(pTxt);
    unlink(pHidden);
    rmdir(pGit);
    rmdir(rootDir);

    ASSERT_TRUE(setupOk, "temporary test tree setup");
    ASSERT_EQ(rcTree, 0, "scanPath must succeed despite circular symlink");
    ASSERT_EQ(treeFiles, 2, "only vuln.c and empty.h should be scanned");
    ASSERT_EQ(treeList.count, 1, "only EC_KEY_new() in vuln.c should be reported");
    ASSERT_TRUE(strcmp(treeList.items[0].rule->symbol, "EC_KEY_new") == 0, "detected symbol");

    ASSERT_EQ(rcLink, 0, "root symlink passed explicitly must be followed");
    ASSERT_EQ(linkFiles, 1, "root symlink must scan target file");
    ASSERT_EQ(linkList.count, 1, "root symlink must report target finding");

    findingListFree(&treeList);
    findingListFree(&linkList);
}

static void putLe16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void putLe32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void putLe64(uint8_t *p, uint64_t v) {
    putLe32(p, (uint32_t)(v & 0xFFFFFFFFu));
    putLe32(p + 4, (uint32_t)(v >> 32));
}

static void putBe32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void testBinCollect(const char *sym, size_t len,
                           IanusBinFormat fmt, void *ud) {
    (void)fmt;
    FindingList *out = (FindingList *)ud;
    const CryptoRule *r = matchRule(sym, len);
    if (r != NULL) findingListPush(out, "mem.bin", 0, 0, r);
}

static void testBinaryElfAndMacho(void) {
    /* 1. ELF64 sintetico (240 byte) con .dynsym + .dynstr e suffisso @EVP */
    uint8_t elf[240];
    memset(elf, 0, sizeof(elf));
    elf[0] = 0x7Fu; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2u; elf[5] = 1u; elf[6] = 1u;
    putLe64(elf + 40, 64u);
    putLe16(elf + 58, 64u);
    putLe16(elf + 60, 2u);

    putLe32(elf + 64 + 4, 11u);
    putLe64(elf + 64 + 24, 192u);
    putLe64(elf + 64 + 32, 24u);
    putLe32(elf + 64 + 40, 1u);
    putLe64(elf + 64 + 56, 24u);

    putLe32(elf + 128 + 4, 3u);
    putLe64(elf + 128 + 24, 216u);
    putLe64(elf + 128 + 32, 24u);

    putLe32(elf + 192, 1u);
    memcpy(elf + 216, "\0RSA_public_encrypt@EVP\0", 24);

    ASSERT_EQ(ianus_bin_detect(elf, sizeof(elf)), IANUS_BIN_ELF64, "detect ELF64");
    FindingList elfList;
    findingListInit(&elfList);
    ASSERT_EQ(ianus_bin_scan(elf, sizeof(elf), testBinCollect, &elfList), 1, "scan ELF64");
    ASSERT_EQ(elfList.count, 1, "ELF64 must strip @version and match RSA_public_encrypt");
    ASSERT_TRUE(strcmp(elfList.items[0].rule->symbol, "RSA_public_encrypt") == 0, "ELF64 symbol");
    findingListFree(&elfList);

    /* 2. Mach-O 64-bit sintetico (112 byte) con LC_SYMTAB, prefisso '_' e N_STAB */
    uint8_t macho[112];
    memset(macho, 0, sizeof(macho));
    putLe32(macho + 0, 0xFEEDFACFu);
    putLe32(macho + 16, 1u);
    putLe32(macho + 20, 24u);

    putLe32(macho + 32, 0x2u);
    putLe32(macho + 36, 24u);
    putLe32(macho + 40, 56u);
    putLe32(macho + 44, 2u);
    putLe32(macho + 48, 88u);
    putLe32(macho + 52, 24u);

    putLe32(macho + 56, 1u);
    macho[60] = 0x01u;

    putLe32(macho + 72, 9u);
    macho[76] = 0x20u;

    memcpy(macho + 88, "\0_CC_MD5\0_ECDSA_sign\0\0", 22);

    ASSERT_EQ(ianus_bin_detect(macho, sizeof(macho)), IANUS_BIN_MACHO64, "detect Mach-O 64");
    FindingList machoList;
    findingListInit(&machoList);
    ASSERT_EQ(ianus_bin_scan(macho, sizeof(macho), testBinCollect, &machoList), 1, "scan Mach-O 64");
    ASSERT_EQ(machoList.count, 1, "Mach-O must match _CC_MD5 and ignore N_STAB");
    ASSERT_TRUE(strcmp(machoList.items[0].rule->symbol, "CC_MD5") == 0, "Mach-O stripped symbol");
    findingListFree(&machoList);

    /* 3. Universal Fat Binary */
    uint8_t fat[28 + sizeof(macho)];
    memset(fat, 0, sizeof(fat));
    putBe32(fat + 0, 0xCAFEBABEu);
    putBe32(fat + 4, 1u);
    putBe32(fat + 16, 28u);
    putBe32(fat + 20, (uint32_t)sizeof(macho));
    memcpy(fat + 28, macho, sizeof(macho));

    ASSERT_EQ(ianus_bin_detect(fat, sizeof(fat)), IANUS_BIN_MACHO_FAT, "detect Mach-O Fat");
    FindingList fatList;
    findingListInit(&fatList);
    ASSERT_EQ(ianus_bin_scan(fat, sizeof(fat), testBinCollect, &fatList), 1, "scan Mach-O Fat");
    ASSERT_EQ(fatList.count, 1, "Fat slice must detect CC_MD5");
    findingListFree(&fatList);

    /* 4. Java .class non deve essere scambiato per Fat */
    uint8_t javaClass[8] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34 };
    ASSERT_EQ(ianus_bin_detect(javaClass, sizeof(javaClass)), IANUS_BIN_NONE, "ignore Java .class");

    /* 5. Buffer binari ostili/overflow: zero crash con ASan/UBSan */
    uint8_t badElf[64];
    memset(badElf, 0, sizeof(badElf));
    badElf[0] = 0x7Fu; badElf[1] = 'E'; badElf[2] = 'L'; badElf[3] = 'F';
    badElf[4] = 2u; badElf[5] = 1u;
    putLe64(badElf + 40, UINT64_MAX - 8u);
    putLe16(badElf + 58, 64u);
    putLe16(badElf + 60, 4u);
    FindingList badList;
    findingListInit(&badList);
    ASSERT_EQ(ianus_bin_scan(badElf, sizeof(badElf), testBinCollect, &badList), 0, "reject overflow ELF");
    findingListFree(&badList);
}

static void testMultiLibraryAndPqcDispatch(void) {
    const char *opensslCode =
        "void f(SSL_CTX *ctx) {\n"
        "  EVP_MD_fetch(NULL, \"MD5\", NULL);\n"
        "  EVP_PKEY_CTX_new_from_name(NULL, \"RSA\", NULL);\n"
        "  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\n"
        "  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-DSA-65\");\n"
        "  SSL_CTX_set_cipher_list(ctx, \"HIGH:!aNULL:!MD5:!RC4\");\n"
        "  SSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768:X25519\");\n"
        "  printf(\"MD5 RSA ML-KEM-768\");\n"
        "}\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(opensslCode, strlen(opensslCode), "evp.c", &list);

    ASSERT_EQ(list.count, 6, "OpenSSL EVP dispatch & hybrid groups count");
    ASSERT_EQ(list.items[0].rule->risk, RISK_BROKEN_CLASSIC, "EVP_MD_fetch MD5");
    ASSERT_EQ(list.items[1].rule->risk, RISK_HNDL_CRITICAL,  "EVP RSA");
    ASSERT_EQ(list.items[2].rule->risk, RISK_PQC_READY,      "EVP ML-KEM-768");
    ASSERT_EQ(list.items[3].rule->risk, RISK_PQC_READY,      "EVP ML-DSA-65");
    ASSERT_EQ(list.items[4].rule->risk, RISK_PQC_READY,      "Hybrid X25519MLKEM768");
    ASSERT_EQ(list.items[5].rule->risk, RISK_HNDL_CRITICAL,  "Standalone X25519");
    ASSERT_EQ(hasVulnerableFindings(&list), 1, "mixed codebase still has vulnerabilities");
    findingListFree(&list);

    const char *purePqc =
        "void pqc(void) {\n"
        "  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-1024\");\n"
        "  wc_MlKemKey_Encapsulate(NULL, NULL, NULL, NULL);\n"
        "  OQS_SIG_sign(NULL, NULL, NULL, NULL, 0, NULL);\n"
        "}\n";
    findingListInit(&list);
    scanBuffer(purePqc, strlen(purePqc), "pqc_only.c", &list);
    ASSERT_EQ(list.count, 3, "pure PQC findings recorded in CBOM");
    ASSERT_EQ(hasVulnerableFindings(&list), 0, "pure PQC codebase must exit 0 in CI");
    findingListFree(&list);

    const char *multiLib =
        "void libs(void) {\n"
        "  mbedtls_md5_starts(NULL);\n"
        "  crypto_box_easy(NULL, NULL, 0, NULL, NULL, NULL);\n"
        "  crypto_sign_detached(NULL, NULL, NULL, 0, NULL);\n"
        "  wc_ecc_sign_hash(NULL, 0, NULL, NULL, NULL, NULL);\n"
        "}\n";
    findingListInit(&list);
    scanBuffer(multiLib, strlen(multiLib), "libs.c", &list);
    ASSERT_EQ(list.count, 4, "mbedTLS + libsodium + wolfSSL rules");
    ASSERT_EQ(list.items[0].rule->risk, RISK_BROKEN_CLASSIC, "mbedtls_md5_starts");
    ASSERT_EQ(list.items[1].rule->risk, RISK_HNDL_CRITICAL,  "libsodium crypto_box_easy");
    ASSERT_EQ(list.items[2].rule->risk, RISK_QUANTUM_SIG,    "libsodium crypto_sign_detached");
    ASSERT_EQ(list.items[3].rule->risk, RISK_QUANTUM_SIG,    "wolfSSL wc_ecc_sign_hash");
    findingListFree(&list);
}

static void testIgnoreAndCbom(void) {
    IgnoreList ig;
    ianusIgnoreInit(&ig);
    ASSERT_EQ(ianusIgnoreLoadFile(&ig, "/nonexistent_ianusignore_file_12345"), 1,
              "missing ignore file returns 1");

    ianusIgnoreAddLine(&ig, "  # commento da ignorare");
    ianusIgnoreAddLine(&ig, "vendor/");
    ianusIgnoreAddLine(&ig, "*.min.c   ");
    ianusIgnoreAddLine(&ig, "**/generated/**");
    ianusIgnoreAddLine(&ig, "!keep.min.c");

    ASSERT_EQ(ianusIgnoreMatch(&ig, "./vendor", 1), 1, "vendor/ matches directory");
    ASSERT_EQ(ianusIgnoreMatch(&ig, "./vendor", 0), 0, "vendor/ does not match regular file");
    ASSERT_EQ(ianusIgnoreMatch(&ig, "src/bundle.min.c", 0), 1, "*.min.c matches file");
    ASSERT_EQ(ianusIgnoreMatch(&ig, "src/keep.min.c", 0), 0, "!keep.min.c re-includes file");
    ASSERT_EQ(ianusIgnoreMatch(&ig, "a/b/generated/proto.c", 0), 1, "**/generated/** recursive");
    ASSERT_EQ(ianusIgnoreMatch(&ig, "generated/proto.c", 0), 1, "**/ matches zero parent dirs");
    ASSERT_EQ(ianusIgnoreMatch(&ig, "src/core.c", 0), 0, "regular source file not ignored");
    ianusIgnoreFree(&ig);

    const char *sample =
        "void f(void) {\n"
        "  MD5_Init(NULL);\n"
        "  EVP_MD_fetch(NULL, \"MD5\", NULL);\n"
        "  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\n"
        "}\n";

    FindingList list;
    findingListInit(&list);
    scanBuffer(sample, strlen(sample), "crypto.c", &list);
    const CryptoRule *rsaRule = matchRule("RSA_public_encrypt", 18);
    ASSERT_EQ(rsaRule != NULL, 1, "RSA rule lookup for CBOM binary test");
    findingListPush(&list, "liblegacy.dylib", 0, 0, rsaRule);

    FILE *tmp = tmpfile();
    ASSERT_EQ(tmp != NULL, 1, "tmpfile() for CBOM output");
    ianusCbomWrite(tmp, &list, 2);
    rewind(tmp);

    char out[8192];
    size_t n = fread(out, 1, sizeof(out) - 1, tmp);
    out[n] = '\0';
    fclose(tmp);

    ASSERT_EQ(strstr(out, "\"bomFormat\": \"CycloneDX\"") != NULL, 1, "CBOM bomFormat");
    ASSERT_EQ(strstr(out, "\"specVersion\": \"1.6\"") != NULL, 1, "CBOM specVersion 1.6");
    ASSERT_EQ(strstr(out, "\"serialNumber\": \"urn:uuid:") != NULL, 1, "CBOM UUIDv4 serial");
    ASSERT_EQ(strstr(out, "\"oid\": \"1.2.840.113549.2.5\"") != NULL, 1, "MD5 verified OID");
    ASSERT_EQ(strstr(out, "\"nistQuantumSecurityLevel\": 3") != NULL, 1, "ML-KEM NIST level 3");
    ASSERT_EQ(strstr(out, "binary-symbol=RSA_public_encrypt") != NULL, 1, "binary symbol context");
    ASSERT_EQ(strstr(out, "\"line\": 0") == NULL, 1, "CycloneDX forbids line: 0");
    ASSERT_EQ(strstr(out, "\"bom-ref\": \"crypto-3\"") != NULL, 1, "3 deduplicated components");
    ASSERT_EQ(strstr(out, "\"bom-ref\": \"crypto-4\"") == NULL, 1, "MD5 deduplicated into single asset");

    findingListFree(&list);
}

int main(void) {
    printf("Running ianus v%s unit test suite...\n", IANUS_VERSION);

    RUN_TEST(testRiskTiersAndCoords);
    RUN_TEST(testCommentsAndLineSplicing);
    RUN_TEST(testStringsAndEscapes);
    RUN_TEST(testRequireCallDisambiguation);
    RUN_TEST(testIdentifierBoundaries);
    RUN_TEST(testHostileBuffers);
    RUN_TEST(testFilesystemAndSymlinks);
    RUN_TEST(testBinaryElfAndMacho);
    RUN_TEST(testMultiLibraryAndPqcDispatch);
    RUN_TEST(testIgnoreAndCbom);

    printf("\nSummary: %d run, %d failed\n", testsRun, testsFailed);
    return (testsFailed == 0) ? 0 : 1;
}
