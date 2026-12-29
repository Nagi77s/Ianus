#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
/* test_ianus.c -- unit and edge case tests.
 *
 * Linked against the same modules as the program (see the Makefile), and
 * run under AddressSanitizer and UndefinedBehaviorSanitizer, so a test that
 * passes also proves the code did not touch memory it should not. */

#define _POSIX_C_SOURCE 200809L     /* mkdtemp(), symlink(). */

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/ianus.h"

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

/* 1. Risk tiers and exact line/column coordinates */
static void testRiskTiersAndCoords(void) {
    const char *src =
        "void f(void) {\n"
        "    MD5_Init(&ctx);\n"
        "    ECDH_compute_key(out, len, pub, key, NULL);\n"
        "    ECDSA_sign(0, d, dlen, sig, &slen, ec);\n"
        "}\n";

    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "tiers.c", &list);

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

/* 2. Line comments, block comments and backslash-newline splicing */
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
    lexScan(src, strlen(src), "comments.c", &list);

    ASSERT_EQ(list.count, 1, "only DES_set_key outside comments should match");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "DES_set_key") == 0, "symbol");
    ASSERT_EQ(list.items[0].line, 6, "line tracking across comments and splices");

    findingListFree(&list);
}

/* 3. Escaped quotes and backslashes in string and char literals */
static void testStringsAndEscapes(void) {
    const char *src =
        "const char *a = \"MD5_Init() \\\" RSA_new() \\\"\";\n"
        "const char *b = \"trailing backslash\\\\\"; RSA_public_encrypt(1,2,3,4,5);\n"
        "char c = '\\''; /* char literal with escaped quote */ DH_new();\n";

    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "strings.c", &list);

    ASSERT_EQ(list.count, 2, "expected matches right after closed strings");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "RSA_public_encrypt") == 0, "first match");
    ASSERT_EQ(list.items[0].line, 2, "first match line");
    ASSERT_TRUE(strcmp(list.items[1].rule->symbol, "DH_new") == 0, "second match");
    ASSERT_EQ(list.items[1].line, 3, "second match line");

    findingListFree(&list);
}

/* 4. Short symbols (MD5, SHA1, RC4) only count when called */
static void testRequireCallDisambiguation(void) {
    const char *src =
        "enum Alg { MD5 = 1, SHA1 = 2, RC4 = 3 };\n"
        "int x = MD5 + SHA1 + RC4;\n"
        "MD5(buf, len, out);\n"
        "RC4  \n  (&key, len, in, out);\n";

    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "calls.c", &list);

    ASSERT_EQ(list.count, 2, "only actual calls MD5(...) and RC4(...) should match");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "MD5") == 0, "MD5 call");
    ASSERT_TRUE(strcmp(list.items[1].rule->symbol, "RC4") == 0, "RC4 multiline call");

    findingListFree(&list);
}

/* 5. Identifier boundaries: no substring matches */
static void testIdentifierBoundaries(void) {
    const char *src =
        "void my_MD5_Init(void);\n"
        "void MD5_Init_ex2(void);\n"
        "void custom_RSA_new_wrapper(void);\n"
        "int EVP_sha1_disabled = 1;\n";

    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "bounds.c", &list);

    ASSERT_EQ(list.count, 0, "partial identifier substrings must not match");
    findingListFree(&list);
}

/* 6. Hostile buffers: empty, embedded NULs, unterminated tokens, non-ASCII */
static void testHostileBuffers(void) {
    FindingList list;
    findingListInit(&list);

    lexScan("", 0, "empty.c", &list);
    ASSERT_EQ(list.count, 0, "empty buffer");

    static const char withNul[] = "MD5_Init();\0RSA_new();";
    lexScan(withNul, sizeof(withNul) - 1, "nul.c", &list);
    ASSERT_EQ(list.count, 2, "must scan past embedded NUL bytes");
    findingListFree(&list);

    static const unsigned char hostile[] =
        "/* \xC3\xA0\xFF\xFE */ SHA1_Init();\n"
        "\"unterminated string with \\";
    findingListInit(&list);
    lexScan((const char *)hostile, sizeof(hostile) - 1, "hostile.c", &list);
    ASSERT_EQ(list.count, 1, "must detect valid token and survive unterminated tail");
    findingListFree(&list);
}

/* 7. Filesystem: extension filter, .git skipped, symlink loop, root symlink */
static int writeSmallFile(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    size_t len = strlen(content);
    int ok = (fwrite(content, 1, len, fp) == len);
    fclose(fp);
    return ok ? 0 : -1;
}

static void testFilesystemAndSymlinks(void) {
    /* mkdtemp() gives each run its own directory (safe for parallel CI). */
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

    ScanOptions noOptions = {0, NULL};
    FindingList treeList;
    FindingList linkList;
    findingListInit(&treeList);
    findingListInit(&linkList);
    size_t treeFiles = 0;
    size_t linkFiles = 0;
    int rcTree = -1;
    int rcLink = -1;

    if (setupOk) {
        rcTree = walkPath(rootDir, &noOptions, &treeList, &treeFiles);
        rcLink = walkPath(pRootLink, &noOptions, &linkList, &linkFiles);
    }

    /* clean up before asserting so a failure does not leak files */
    unlink(pRootLink);
    unlink(pLoop);
    unlink(pVuln);
    unlink(pEmpty);
    unlink(pTxt);
    unlink(pHidden);
    rmdir(pGit);
    rmdir(rootDir);

    ASSERT_TRUE(setupOk, "temporary test tree setup");
    ASSERT_EQ(rcTree, 0, "walkPath must succeed despite circular symlink");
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

static void testBinCollect(const char *sym, size_t len, int isImport,
                           void *ud) {
    (void)isImport;
    FindingList *out = (FindingList *)ud;
    const CryptoRule *r = ruleFind(sym, len);
    if (r != NULL) findingListAdd(out, "mem.bin", 0, 0, r, FINDING_SOURCE);
}

static void testBinaryElfAndMacho(void) {
    /* 1. Synthetic 240-byte ELF64 with .dynsym/.dynstr and an @version suffix */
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

    ASSERT_EQ(binDetect(elf, sizeof(elf)), BIN_ELF64, "detect ELF64");
    FindingList elfList;
    findingListInit(&elfList);
    ASSERT_EQ(binScan(elf, sizeof(elf), testBinCollect, &elfList), 1, "scan ELF64");
    ASSERT_EQ(elfList.count, 1, "ELF64 must strip @version and match RSA_public_encrypt");
    ASSERT_TRUE(strcmp(elfList.items[0].rule->symbol, "RSA_public_encrypt") == 0, "ELF64 symbol");
    findingListFree(&elfList);

    /* 2. Synthetic 112-byte Mach-O 64 with LC_SYMTAB, '_' prefix and an N_STAB entry */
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

    ASSERT_EQ(binDetect(macho, sizeof(macho)), BIN_MACHO64, "detect Mach-O 64");
    FindingList machoList;
    findingListInit(&machoList);
    ASSERT_EQ(binScan(macho, sizeof(macho), testBinCollect, &machoList), 1, "scan Mach-O 64");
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

    ASSERT_EQ(binDetect(fat, sizeof(fat)), BIN_MACHO_FAT, "detect Mach-O Fat");
    FindingList fatList;
    findingListInit(&fatList);
    ASSERT_EQ(binScan(fat, sizeof(fat), testBinCollect, &fatList), 1, "scan Mach-O Fat");
    ASSERT_EQ(fatList.count, 1, "Fat slice must detect CC_MD5");
    findingListFree(&fatList);

    /* 4. A Java .class file must not be mistaken for a Fat binary */
    uint8_t javaClass[8] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34 };
    ASSERT_EQ(binDetect(javaClass, sizeof(javaClass)), BIN_NONE, "ignore Java .class");

    /* 5. Overflowing section offsets must be rejected without crashing */
    uint8_t badElf[64];
    memset(badElf, 0, sizeof(badElf));
    badElf[0] = 0x7Fu; badElf[1] = 'E'; badElf[2] = 'L'; badElf[3] = 'F';
    badElf[4] = 2u; badElf[5] = 1u;
    putLe64(badElf + 40, UINT64_MAX - 8u);
    putLe16(badElf + 58, 64u);
    putLe16(badElf + 60, 4u);
    FindingList badList;
    findingListInit(&badList);
    ASSERT_EQ(binScan(badElf, sizeof(badElf), testBinCollect, &badList), 0, "reject overflow ELF");
    findingListFree(&badList);

    /* Valid header alone is not a successful symbol inventory. */
    findingListInit(&badList);
    putLe64(elf + 64 + 24, UINT64_MAX);
    ASSERT_EQ(binScan(elf, sizeof(elf), testBinCollect, &badList), 0,
              "reject invalid ELF symbol table");
    putLe32(macho + 44, UINT32_MAX);
    ASSERT_EQ(binScan(macho, sizeof(macho), testBinCollect, &badList), 0,
              "reject invalid Mach-O symbol table");
    putBe32(fat + 4, 2u);
    ASSERT_EQ(binScan(fat, sizeof(fat), testBinCollect, &badList), 0,
              "reject incomplete Fat slice inventory");
    elf[4] = 1u;
    ASSERT_EQ(binDetect(elf, sizeof(elf)), BIN_UNSUPPORTED, "ELF32 is unsupported");
    ASSERT_EQ(binScan(elf, sizeof(elf), testBinCollect, &badList), 0,
              "unsupported ELF32 cannot be clean");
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
    lexScan(opensslCode, strlen(opensslCode), "evp.c", &list);

    ASSERT_EQ(list.count, 6, "OpenSSL EVP dispatch & hybrid groups count");
    ASSERT_EQ(list.items[0].rule->risk, RISK_BROKEN_CLASSIC, "EVP_MD_fetch MD5");
    ASSERT_EQ(list.items[1].rule->risk, RISK_HNDL_CRITICAL,  "EVP RSA");
    ASSERT_EQ(list.items[2].rule->risk, RISK_PQC_READY,      "EVP ML-KEM-768");
    ASSERT_EQ(list.items[3].rule->risk, RISK_PQC_READY,      "EVP ML-DSA-65");
    ASSERT_EQ(list.items[4].rule->risk, RISK_PQC_READY,      "Hybrid X25519MLKEM768");
    ASSERT_EQ(list.items[5].rule->risk, RISK_HNDL_CRITICAL,  "Standalone X25519");
    ASSERT_EQ(findingListFails(&list, RISK_QUANTUM_SIG), 1, "mixed codebase still has vulnerabilities");
    findingListFree(&list);

    const char *purePqc =
        "void pqc(void) {\n"
        "  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-1024\");\n"
        "  wc_MlKemKey_Encapsulate(NULL, NULL, NULL, NULL);\n"
        "  OQS_SIG_sign(NULL, NULL, NULL, NULL, 0, NULL);\n"
        "}\n";
    findingListInit(&list);
    lexScan(purePqc, strlen(purePqc), "pqc_only.c", &list);
    ASSERT_EQ(list.count, 3, "pure PQC findings recorded in CBOM");
    ASSERT_EQ(findingListFails(&list, RISK_QUANTUM_SIG), 0, "pure PQC codebase must exit 0 in CI");
    findingListFree(&list);

    const char *multiLib =
        "void libs(void) {\n"
        "  mbedtls_md5_starts(NULL);\n"
        "  crypto_box_easy(NULL, NULL, 0, NULL, NULL, NULL);\n"
        "  crypto_sign_detached(NULL, NULL, NULL, 0, NULL);\n"
        "  wc_ecc_sign_hash(NULL, 0, NULL, NULL, NULL, NULL);\n"
        "}\n";
    findingListInit(&list);
    lexScan(multiLib, strlen(multiLib), "libs.c", &list);
    ASSERT_EQ(list.count, 4, "mbedTLS + libsodium + wolfSSL rules");
    ASSERT_EQ(list.items[0].rule->risk, RISK_BROKEN_CLASSIC, "mbedtls_md5_starts");
    ASSERT_EQ(list.items[1].rule->risk, RISK_HNDL_CRITICAL,  "libsodium crypto_box_easy");
    ASSERT_EQ(list.items[2].rule->risk, RISK_QUANTUM_SIG,    "libsodium crypto_sign_detached");
    ASSERT_EQ(list.items[3].rule->risk, RISK_QUANTUM_SIG,    "wolfSSL wc_ecc_sign_hash");
    findingListFree(&list);
}

static void testIgnoreAndCbom(void) {
    IgnoreList ig;
    ignoreInit(&ig);
    ASSERT_EQ(ignoreLoad(&ig, "/nonexistent_ianusignore_file_12345"), 1,
              "missing ignore file returns 1");

    ignoreAddLine(&ig, "  # comment line");
    ignoreAddLine(&ig, "vendor/");
    ignoreAddLine(&ig, "*.min.c   ");
    ignoreAddLine(&ig, "**/generated/**");
    ignoreAddLine(&ig, "!keep.min.c");

    ASSERT_EQ(ignoreMatch(&ig, "./vendor", 1), 1, "vendor/ matches directory");
    ASSERT_EQ(ignoreMatch(&ig, "./vendor", 0), 0, "vendor/ does not match regular file");
    ASSERT_EQ(ignoreMatch(&ig, "src/bundle.min.c", 0), 1, "*.min.c matches file");
    ASSERT_EQ(ignoreMatch(&ig, "src/keep.min.c", 0), 0, "!keep.min.c re-includes file");
    ASSERT_EQ(ignoreMatch(&ig, "a/b/generated/proto.c", 0), 1, "**/generated/** recursive");
    ASSERT_EQ(ignoreMatch(&ig, "generated/proto.c", 0), 1, "**/ matches zero parent dirs");
    ASSERT_EQ(ignoreMatch(&ig, "src/core.c", 0), 0, "regular source file not ignored");
    ignoreFree(&ig);

    const char *sample =
        "void f(void) {\n"
        "  MD5_Init(NULL);\n"
        "  EVP_MD_fetch(NULL, \"MD5\", NULL);\n"
        "  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\n"
        "}\n";

    FindingList list;
    findingListInit(&list);
    lexScan(sample, strlen(sample), "crypto.c", &list);
    const CryptoRule *rsaRule = ruleFind("RSA_public_encrypt", 18);
    ASSERT_EQ(rsaRule != NULL, 1, "RSA rule lookup for CBOM binary test");
    findingListAdd(&list, "liblegacy.dylib", 0, 0, rsaRule, FINDING_BINARY_IMPORT);

    FILE *tmp = tmpfile();
    ASSERT_EQ(tmp != NULL, 1, "tmpfile() for CBOM output");
    reportCbom(tmp, &list, 2);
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
    ASSERT_EQ(strstr(out, "\"symbol\": \"RSA_public_encrypt\"") != NULL, 1, "binary symbol");
    ASSERT_EQ(strstr(out, "\"additionalContext\": \"binary-import\"") != NULL, 1, "binary import context");
    ASSERT_EQ(strstr(out, "\"line\": 0") == NULL, 1, "CycloneDX forbids line: 0");
    ASSERT_EQ(strstr(out, "\"bom-ref\": \"crypto-3\"") != NULL, 1, "3 deduplicated components");
    ASSERT_EQ(strstr(out, "\"bom-ref\": \"crypto-4\"") == NULL, 1, "MD5 deduplicated into single asset");

    findingListFree(&list);
}

/* 11. OpenSSL 3 selects asymmetric algorithms through EVP_PKEY_* key IDs */
static void testOpenSsl3KeyTypes(void) {
    const char *src =
        "EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\n"
        "EVP_PKEY_keygen(c, &pkey);\n"
        "EVP_PKEY *e = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, k, 32);\n"
        "EVP_PKEY *r = EVP_RSA_gen(3072);\n"
        "int EVP_PKEY_RSA_count = 0; /* different identifier: no match */\n";

    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "evp3.c", &list);

    ASSERT_EQ(list.count, 3, "EVP_PKEY_RSA, EVP_PKEY_ED25519, EVP_RSA_gen");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "EVP_PKEY_RSA") == 0, "RSA key id");
    ASSERT_EQ(list.items[0].rule->risk, RISK_HNDL_CRITICAL, "RSA key id tier");
    ASSERT_EQ(list.items[0].col, 39, "RSA key id column");
    ASSERT_EQ(list.items[1].rule->risk, RISK_QUANTUM_SIG, "Ed25519 key id tier");
    ASSERT_EQ(list.items[2].line, 4, "EVP_RSA_gen line");
    findingListFree(&list);
}

/* 12. C++: digit separators and raw string literals */
static void testCppLexing(void) {
    const char *src =
        "constexpr long n = 1'000'000;\n"                      /* 1 */
        "auto s = R\"(MD5_Init() \" RSA_new())\";\n"           /* 2: inside raw string */
        "auto t = R\"sql(\n"                                    /* 3 */
        "  SELECT ')' FROM x; ECDSA_sign()\n"                   /* 4: inside raw string */
        ")sql\";\n"                                             /* 5 */
        "double d = 0x1.8p+3 + 1e-5;\n"                         /* 6 */
        "SHA1_Init(&c);\n"                                      /* 7 */
        "char q = 'x'; DH_new();\n";                            /* 8 */

    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "modern.cpp", &list);

    ASSERT_EQ(list.count, 2, "only SHA1_Init and DH_new are real code");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "SHA1_Init") == 0, "SHA1_Init");
    ASSERT_EQ(list.items[0].line, 7, "line count survives raw strings");
    ASSERT_EQ(list.items[0].col, 1, "column after raw string");
    ASSERT_EQ(list.items[1].line, 8, "char literal still handled");
    findingListFree(&list);

    /* An identifier ending in R that is not a raw-string prefix is not special. */
    const char *notRaw = "BAR\"RSA_new()\"; MD5_Init(x);\n";
    findingListInit(&list);
    lexScan(notRaw, strlen(notRaw), "notraw.c", &list);
    ASSERT_EQ(list.count, 1, "BAR\"...\" is an ordinary string");
    findingListFree(&list);
}

/* Builds a minimal ELF64 with a .symtab holding one defined (exported)
 * symbol and the same undefined (imported) symbol twice, as happens when a
 * name is in both .symtab and .dynsym. */
static size_t buildImportExportElf(uint8_t *elf, size_t cap) {
    static const char strtab[] = "\0RSA_public_encrypt\0MD5_Init\0";
    size_t strOff = 192 + 4 * 24;
    size_t total = strOff + sizeof(strtab);
    if (total > cap) return 0;
    memset(elf, 0, total);

    elf[0] = 0x7Fu; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2u; elf[5] = 1u; elf[6] = 1u;
    putLe64(elf + 40, 64u);
    putLe16(elf + 58, 64u);
    putLe16(elf + 60, 2u);

    putLe32(elf + 64 + 4, 2u);                 /* SHT_SYMTAB */
    putLe64(elf + 64 + 24, 192u);
    putLe64(elf + 64 + 32, 4u * 24u);
    putLe32(elf + 64 + 40, 1u);
    putLe64(elf + 64 + 56, 24u);

    putLe32(elf + 128 + 4, 3u);                /* SHT_STRTAB */
    putLe64(elf + 128 + 24, (uint64_t)strOff);
    putLe64(elf + 128 + 32, sizeof(strtab));

    /* symbol 0 is the null entry */
    putLe32(elf + 192 + 24, 1u);               /* RSA_public_encrypt, shndx 0 = import */
    putLe32(elf + 192 + 48, 20u);              /* MD5_Init, defined in section 1 */
    putLe16(elf + 192 + 48 + 6, 1u);
    putLe32(elf + 192 + 72, 1u);               /* RSA_public_encrypt again */

    memcpy(elf + strOff, strtab, sizeof(strtab));
    return total;
}

typedef struct { int imports; int exports; } ImpExpCount;

static void countImpExp(const char *sym, size_t len, int isImport, void *ud) {
    (void)sym; (void)len;
    ImpExpCount *c = (ImpExpCount *)ud;
    if (isImport) c->imports++; else c->exports++;
}

/* 13. Binaries: only imported symbols are findings unless --include-exports */
static void testBinaryImportsVsExports(void) {
    uint8_t elf[512];
    size_t n = buildImportExportElf(elf, sizeof(elf));
    ASSERT_TRUE(n > 0, "build ELF");

    ImpExpCount c = { 0, 0 };
    ASSERT_EQ(binScan(elf, n, countImpExp, &c), 1, "scan ELF");
    ASSERT_EQ(c.imports, 2, "the undefined symbol is listed twice");
    ASSERT_EQ(c.exports, 1, "one defined symbol");

    FindingList list;
    findingListInit(&list);
    walkBinary("libapp.so", elf, n, 0, &list);
    ASSERT_EQ(list.count, 1, "default: imports only, reported once");
    ASSERT_EQ(list.items[0].kind, FINDING_BINARY_IMPORT, "kind is import");
    ASSERT_TRUE(strcmp(list.items[0].rule->symbol, "RSA_public_encrypt") == 0, "imported symbol");
    findingListFree(&list);

    findingListInit(&list);
    walkBinary("libapp.so", elf, n, 1, &list);
    ASSERT_EQ(list.count, 2, "--include-exports adds the defined symbol");
    ASSERT_EQ(list.items[1].kind, FINDING_BINARY_EXPORT, "kind is export");
    findingListFree(&list);
}

/* 14. Directory walk picks up C++/Objective-C files; anchored ignore patterns
 *     are matched relative to the scan root even when it is absolute. */
static void testCppFilesAndRootRelativeIgnore(void) {
    char root[] = "/tmp/ianus_cpp_XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL, "mkdtemp");

    char dSub[256], dVendor[256], fCpp[256], fMm[256], fHpp[256], fVend[256], fTxt[256];
    snprintf(dSub,    sizeof(dSub),    "%s/sub", root);
    snprintf(dVendor, sizeof(dVendor), "%s/sub/vendor", root);
    snprintf(fCpp,    sizeof(fCpp),    "%s/sub/a.cpp", root);
    snprintf(fMm,     sizeof(fMm),     "%s/b.mm", root);
    snprintf(fHpp,    sizeof(fHpp),    "%s/c.hpp", root);
    snprintf(fVend,   sizeof(fVend),   "%s/sub/vendor/v.c", root);
    snprintf(fTxt,    sizeof(fTxt),    "%s/notes.txt", root);

    int ok = mkdir(dSub, 0700) == 0 && mkdir(dVendor, 0700) == 0 &&
             writeSmallFile(fCpp, "auto k = 1'024; RSA_new();\n") == 0 &&
             writeSmallFile(fMm, "CC_MD5(d, l, out);\n") == 0 &&
             writeSmallFile(fHpp, "ECDSA_sign(0,0,0,0,0,0);\n") == 0 &&
             writeSmallFile(fVend, "MD5_Init(0);\n") == 0 &&
             writeSmallFile(fTxt, "MD5_Init(0);\n") == 0;

    IgnoreList ig;
    ignoreInit(&ig);
    ignoreAddLine(&ig, "sub/vendor/");

    FindingList list;
    findingListInit(&list);
    size_t files = 0;
    int rc = -1;
    if (ok) {
        ScanOptions opt = {0, &ig};
        rc = walkPath(root, &opt, &list, &files);
    }
    ignoreFree(&ig);

    unlink(fCpp); unlink(fMm); unlink(fHpp); unlink(fVend); unlink(fTxt);
    rmdir(dVendor); rmdir(dSub); rmdir(root);

    ASSERT_TRUE(ok, "setup");
    ASSERT_EQ(rc, 0, "scan ok");
    ASSERT_EQ(files, 3, ".cpp, .mm and .hpp scanned; vendor and .txt skipped");
    ASSERT_EQ(list.count, 3, "one finding per scanned file");
    findingListFree(&list);
}

/* 15. SARIF output for GitHub code scanning */
static void testSarif(void) {
    FindingList list;
    findingListInit(&list);
    const char *src = "MD5_Init(x);\n  ECDSA_sign(0,0,0,0,0,0);\n";
    lexScan(src, strlen(src), "./src/my file.c", &list);
    findingListAdd(&list, "build/app", 0, 0, ruleFind("RSA_new", 7),
                        FINDING_BINARY_IMPORT);

    FILE *tmp = tmpfile();
    ASSERT_TRUE(tmp != NULL, "tmpfile");
    reportSarif(tmp, &list);
    rewind(tmp);
    char out[16384];
    size_t n = fread(out, 1, sizeof(out) - 1, tmp);
    out[n] = '\0';
    fclose(tmp);

    ASSERT_TRUE(strstr(out, "\"version\": \"2.1.0\"") != NULL, "SARIF version");
    ASSERT_TRUE(strstr(out, "\"ruleId\": \"IANUS001\"") != NULL, "broken-classic rule");
    ASSERT_TRUE(strstr(out, "\"ruleId\": \"IANUS003\"") != NULL, "signature rule");
    ASSERT_TRUE(strstr(out, "\"uri\": \"src/my%20file.c\"") != NULL, "relative, percent-encoded URI");
    ASSERT_TRUE(strstr(out, "\"startLine\": 2, \"startColumn\": 3") != NULL, "region");
    ASSERT_TRUE(strstr(out, "Binary imports RSA_new") != NULL, "binary message");
    ASSERT_TRUE(strstr(out, "\"security-severity\": \"8.0\"") != NULL, "GitHub severity");
    findingListFree(&list);
}

/* 17. BSD-style hash APIs and SUPERCOP-style PQC names (OpenSSH) */
static void testBsdAndSupercopNames(void) {
    const char *src =
        "SHA1Init(&ctx); SHA1Update(&ctx, d, n);\n"
        "crypto_kem_mlkem768_enc(ct, ss, pk);\n"
        "crypto_sign_ed25519(sm, &smlen, m, mlen, sk);\n";
    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "kex.c", &list);
    ASSERT_EQ(list.count, 4, "two SHA-1 calls, one ML-KEM, one Ed25519");
    ASSERT_EQ(list.items[2].rule->risk, RISK_PQC_READY, "ML-KEM-768 is PQC-ready");
    ASSERT_EQ(list.items[3].rule->risk, RISK_QUANTUM_SIG, "Ed25519 signature");
    findingListFree(&list);
}

/* 18. Hash-table lookup finds every rule and dispatch API, and nothing else */
static void testSymbolTableIntegrity(void) {
    for (size_t i = 0; ruleAt(i) != NULL; i++) {
        const CryptoRule *rule = ruleAt(i);
        const CryptoRule *r = ruleFind(rule->symbol, rule->symbolLen);
        ASSERT_TRUE(r != NULL, rule->symbol);
        ASSERT_TRUE(strcmp(r->symbol, rule->symbol) == 0, "rule maps to itself");
    }
    for (size_t i = 0; dispatchApiAt(i) != NULL; i++) {
        const DispatchApi *api = dispatchApiAt(i);
        const Symbol *sym = ruleLookup(api->func, api->funcLen);
        ASSERT_TRUE(sym != NULL && sym->disp == api, api->func);
    }
    static const char *const notSymbols[] = {
        "MD5_Ini", "MD5_Init_", "md5_init", "EVP_PKEY", "RSA", "x", "printf", "SHA256_Init", NULL
    };
    for (size_t i = 0; notSymbols[i] != NULL; i++) {
        ASSERT_TRUE(ruleLookup(notSymbols[i], strlen(notSymbols[i])) == NULL, notSymbols[i]);
    }
    ASSERT_TRUE(ruleLookup("MD5", 3) != NULL, "short rule MD5 present");
}

/* 16. --fail-on thresholds */
static void testFailOnThreshold(void) {
    FindingList list;
    findingListInit(&list);
    const char *src = "ECDSA_sign(0,0,0,0,0,0);\n";      /* signature tier only */
    lexScan(src, strlen(src), "sig.c", &list);

    ASSERT_EQ(findingListFails(&list, RISK_QUANTUM_SIG), 1, "signature fails default");
    ASSERT_EQ(findingListFails(&list, RISK_HNDL_CRITICAL), 0, "--fail-on hndl ignores signatures");
    ASSERT_EQ(findingListFails(&list, RISK_BROKEN_CLASSIC), 0, "--fail-on broken ignores signatures");
    findingListFree(&list);
}

/* 17. Hybrid, standalone and draft ML-KEM are told apart by their name. */
static void testPqForm(void) {
    static const struct { const char *name; PqForm form; } names[] = {
        { "X25519MLKEM768",         PQ_HYBRID },
        { "SecP256r1MLKEM768",      PQ_HYBRID },
        { "SecP384r1MLKEM1024",     PQ_HYBRID },
        { "x25519mlkem768",         PQ_HYBRID },       /* case-insensitive */
        { "MLKEM768",               PQ_STANDALONE },   /* OpenSSL 3.5 group */
        { "ML-KEM-768",             PQ_STANDALONE },
        { "ML-KEM",                 PQ_STANDALONE },
        { "X25519Kyber768Draft00",  PQ_DRAFT },
        { "SHA-256-not-a-rule",     PQ_NONE },
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        const CryptoRule *r = ruleMatchAlgorithmName(names[i].name, strlen(names[i].name));
        PqForm got = r ? r->form : PQ_NONE;
        ASSERT_EQ((int)got, (int)names[i].form, names[i].name);
    }

    /* A form only makes sense on a post-quantum rule. */
    for (size_t i = 0; ruleAt(i) != NULL; i++)
        ASSERT_EQ((int)ruleAt(i)->form, (int)PQ_NONE, ruleAt(i)->symbol);

    /* An API call says nothing about hybrid: it must stay unclassified. */
    const CryptoRule *call = ruleFind("crypto_kem_mlkem768_enc", strlen("crypto_kem_mlkem768_enc"));
    ASSERT_TRUE(call != NULL, "kem API rule exists");
    ASSERT_EQ((int)call->form, (int)PQ_NONE, "API call stays unclassified");

    /* The hybrid group with a classical fallback, as real code writes it. */
    const char *src =
        "void f(SSL_CTX *c) {\n"
        "  SSL_CTX_set1_groups_list(c, \"X25519MLKEM768:X25519\");\n"
        "}\n";
    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "groups.c", &list);
    ASSERT_EQ((int)list.count, 2, "hybrid group plus the classical fallback");
    ASSERT_EQ((int)list.items[0].rule->form, (int)PQ_HYBRID, "first is the hybrid");
    ASSERT_EQ(findingListHasStandalone(&list), 0, "hybrid is not standalone");
    findingListFree(&list);

    const char *alone = "void f(SSL_CTX *c) { SSL_CTX_set1_groups_list(c, \"MLKEM768\"); }\n";
    findingListInit(&list);
    lexScan(alone, strlen(alone), "alone.c", &list);
    ASSERT_EQ(findingListHasStandalone(&list), 1, "ML-KEM alone is standalone");
    ASSERT_EQ(findingListFails(&list, RISK_QUANTUM_SIG), 0, "form never changes --fail-on");
    findingListFree(&list);

    const char *draft = "void f(SSL_CTX *c) { SSL_CTX_set1_groups_list(c, \"X25519Kyber768Draft00\"); }\n";
    findingListInit(&list);
    lexScan(draft, strlen(draft), "draft.c", &list);
    ASSERT_EQ(findingListHasStandalone(&list), 0, "a draft is not counted as standalone");
    findingListFree(&list);
}

/* 18. Agility: fixed or selectable, counted once per dispatch call. */
static void testAgility(void) {
    const char *src =
        "void f(const char *name, struct cfg *cfg) {\n"
        "  EVP_MD_fetch(NULL, \"SHA256\", NULL);\n"                       /* fixed */
        "  EVP_MD_fetch(NULL, OSSL_DIGEST_NAME_SHA2_256, NULL);\n"          /* fixed */
        "  EVP_MD_fetch(NULL, name, NULL);\n"                               /* selectable */
        "  EVP_MD_fetch(NULL, cfg->hash, \"provider=default\");\n"          /* selectable */
        "  EVP_MD_fetch(NULL, pick(cfg, 1), NULL);\n"                       /* selectable, comma inside */
        "  EVP_MD_fetch(NULL, cond ? \"SHA1\" : \"SHA256\", NULL);\n"       /* fixed: both in code */
        "}\n";
    FindingList list;
    findingListInit(&list);
    lexScan(src, strlen(src), "agility.c", &list);
    ASSERT_EQ((int)list.agility.fixedSites, 3, "three fixed lookups");
    ASSERT_EQ((int)list.agility.selectableSites, 3, "three selectable lookups");
    findingListFree(&list);

    /* The argument that counts is the algorithm, not the property string,
     * and EVP_PKEY_Q_keygen names it third. */
    const char *keygen = "void f(const char *t) { EVP_PKEY_Q_keygen(NULL, NULL, t); }\n";
    findingListInit(&list);
    lexScan(keygen, strlen(keygen), "keygen.c", &list);
    ASSERT_EQ((int)list.agility.selectableSites, 1, "type is the third argument");
    findingListFree(&list);

    /* No lookups by name: nothing is counted, and so no ratio can be made up. */
    const char *none = "void f(void) { MD5_Init(0); EVP_sha256(); }\n";
    findingListInit(&list);
    lexScan(none, strlen(none), "none.c", &list);
    ASSERT_EQ((int)(list.agility.fixedSites + list.agility.selectableSites), 0, "function names are not counted");
    findingListFree(&list);

    /* A call cut short, or not a call at all, counts for nothing. */
    const char *broken[] = {
        "EVP_MD_fetch(NULL, name",
        "EVP_MD_fetch;",
        "void *p = EVP_MD_fetch;",
        "EVP_MD_fetch(NULL);",
        "// EVP_MD_fetch(NULL, name, NULL);\n",
        "const char *s = \"EVP_MD_fetch(NULL, name, NULL)\";\n",
    };
    for (size_t i = 0; i < sizeof(broken) / sizeof(broken[0]); i++) {
        findingListInit(&list);
        lexScan(broken[i], strlen(broken[i]), "broken.c", &list);
        ASSERT_EQ((int)(list.agility.fixedSites + list.agility.selectableSites), 0, broken[i]);
        findingListFree(&list);
    }

    /* Every dispatch API names its argument inside a sane range. */
    for (size_t i = 0; dispatchApiAt(i) != NULL; i++) {
        const DispatchApi *api = dispatchApiAt(i);
        ASSERT_TRUE(api->argIndex >= 0 && api->argIndex <= 3, api->func);
    }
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
    RUN_TEST(testOpenSsl3KeyTypes);
    RUN_TEST(testCppLexing);
    RUN_TEST(testBinaryImportsVsExports);
    RUN_TEST(testCppFilesAndRootRelativeIgnore);
    RUN_TEST(testSarif);
    RUN_TEST(testFailOnThreshold);
    RUN_TEST(testBsdAndSupercopNames);
    RUN_TEST(testSymbolTableIntegrity);
    RUN_TEST(testPqForm);
    RUN_TEST(testAgility);

    printf("\nSummary: %d run, %d failed\n", testsRun, testsFailed);
    return (testsFailed == 0) ? 0 : 1;
}
