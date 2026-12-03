/* rules.c -- what ianus looks for, and how it finds it fast.
 *
 * This file is mostly data. Three tables describe everything ianus knows:
 *
 *   rules[]         Identifiers: functions and constants of crypto libraries,
 *                   like MD5_Init or EVP_PKEY_RSA.
 *   dispatchApis[]  Functions that receive the algorithm as a string, like
 *                   EVP_MD_fetch(NULL, "SHA1", NULL).
 *   nameRules[]     Algorithm names that may appear inside those strings.
 *
 * Keeping the knowledge in tables, and the mechanism in a few functions at
 * the end of the file, means that teaching ianus a new API is a one line
 * change that does not touch any logic.
 *
 * The lookup is the hot path of the whole program: every identifier of
 * every scanned file goes through ruleLookup(). See the comment above it
 * for why it is a hash table. */

#include <stdlib.h>
#include <string.h>

#include "ianus.h"

/* ============================== Identifiers =============================== */

/* RULE() computes the symbol length at compile time, so lookups compare
 * lengths first and never call strlen() on the hot path.
 *
 * The 'call' argument exists for short names. MD5, SHA1 and RC4 are crypto
 * functions, but they are also common enum values and macro arguments
 * (enum { MD5, SHA1 }). For those we require a '(' after the name: a call is
 * evidence of use, an enum value is not. Longer names like MD5_Init are
 * unambiguous and match anywhere. */
#define RULE(sym, alg, risk, call, mig) \
    { (sym), sizeof(sym) - 1, (alg), (risk), (call), (mig), PQ_NONE }

/* Migration hints shared by many rules. */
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


    /* --- Added after the recall measurement (docs/recall.md) ------------- *
     * Real uses in curl, nginx, OpenSSH, PostgreSQL and Redis that earlier
     * versions did not see. Only names that actually appeared there. */

    /* OpenSSL: TLS key exchange setters and key-generation parameters. */
    RULE("SSL_CTX_set_tmp_dh",          "DH",    RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("SSL_CTX_set0_tmp_dh_pkey",    "DH",    RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("SSL_CTX_set_dh_auto",         "DH",    RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("SSL_CTX_set_ecdh_auto",       "ECDH",  RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("SSL_CTX_set_tmp_ecdh",        "ECDH",  RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("EC_GROUP_new_by_curve_name",  "ECC",   RISK_HNDL_CRITICAL, 0, MIG_EC_AUDIT),
    RULE("EC_POINT_mul",                "ECC",   RISK_HNDL_CRITICAL, 0, MIG_EC_AUDIT),
    RULE("EVP_PKEY_CTX_set_ec_paramgen_curve_nid", "ECC", RISK_HNDL_CRITICAL, 0, MIG_EC_AUDIT),
    RULE("EVP_PKEY_CTX_set_rsa_keygen_bits",       "RSA", RISK_HNDL_CRITICAL, 0, MIG_MLKEM),

    /* OpenSSL: legacy ciphers selected by EVP and DES helpers. */
    RULE("EVP_des_ede3_ecb",  "3DES",     RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("EVP_bf_ecb",        "Blowfish", RISK_BROKEN_CLASSIC, 0, "Replace 64-bit block cipher with AES-256-GCM"),
    RULE("EVP_bf_cfb",        "Blowfish", RISK_BROKEN_CLASSIC, 0, "Replace 64-bit block cipher with AES-256-GCM"),
    RULE("EVP_cast5_ecb",     "CAST5",    RISK_BROKEN_CLASSIC, 0, "Replace 64-bit block cipher with AES-256-GCM"),
    RULE("EVP_cast5_cbc",     "CAST5",    RISK_BROKEN_CLASSIC, 0, "Replace 64-bit block cipher with AES-256-GCM"),
    RULE("DES_crypt",         "DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("DES_set_odd_parity","DES",      RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("NID_sha1",          "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),

    /* Apple CommonCrypto SHA-1 (CC_SHA1_Init is above). */
    RULE("CC_SHA1_Update",    "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CC_SHA1_Final",     "SHA-1",    RISK_BROKEN_CLASSIC, 0, MIG_SHA2),

    /* Mbed TLS: key type and algorithm constants. */
    RULE("MBEDTLS_PK_RSA",             "RSA",   RISK_HNDL_CRITICAL, 0, "RSA key: audit role; encryption -> hybrid ML-KEM, signatures -> ML-DSA"),
    RULE("MBEDTLS_PK_ALG_ECDSA",       "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("PSA_ALG_RSA_PKCS1V15_SIGN",  "RSA",   RISK_QUANTUM_SIG,   0, MIG_MLDSA),

    /* GnuTLS PKCS#12/PBES2 encryption choices. */
    RULE("GNUTLS_PKCS_USE_PKCS12_3DES",    "3DES", RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("GNUTLS_PKCS_USE_PBES2_3DES",     "3DES", RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("GNUTLS_PKCS_USE_PKCS12_ARCFOUR", "RC4",  RISK_BROKEN_CLASSIC, 0, MIG_AEAD),
    RULE("GNUTLS_PKCS_USE_PKCS12_RC2_40",  "RC2",  RISK_BROKEN_CLASSIC, 0, MIG_AEAD),

    /* libssh2 and libcurl host key types. */
    RULE("LIBSSH2_HOSTKEY_TYPE_RSA",            "RSA",   RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("LIBSSH2_HOSTKEY_TYPE_DSS",            "DSA",   RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),
    RULE("LIBSSH2_HOSTKEY_TYPE_ECDSA_256",      "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("LIBSSH2_HOSTKEY_TYPE_ECDSA_384",      "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("LIBSSH2_HOSTKEY_TYPE_ECDSA_521",      "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("LIBSSH2_KNOWNHOST_KEY_ECDSA_256",     "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("LIBSSH2_KNOWNHOST_KEY_ECDSA_384",     "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("LIBSSH2_KNOWNHOST_KEY_ECDSA_521",     "ECDSA", RISK_QUANTUM_SIG,   0, MIG_MLDSA),
    RULE("CURLKHTYPE_RSA",    "RSA",   RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("CURLKHTYPE_ECDSA",  "ECDSA", RISK_QUANTUM_SIG,    0, MIG_MLDSA),
    RULE("CURLKHTYPE_DSS",    "DSA",   RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),

    /* Second batch, from the corrected candidate list: wolfSSL, nettle,
     * libsodium-style names, Windows CryptoAPI and CNG, and the MD5 and
     * Ed25519 constants of libssh2 and libcurl. */
    RULE("crypto_sign_ed25519_detached", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("crypto_sign_ed25519_verify_detached", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("crypto_sign_ed25519_seed_keypair", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("crypto_scalarmult_curve25519", "X25519", RISK_HNDL_CRITICAL, 0, MIG_MLKEM),
    RULE("wc_ed25519_init", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("wc_ed25519_make_public", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("wc_ed25519_import_private_key", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("wc_ed25519_import_private_only", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("nettle_ed25519_sha512_sign", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("nettle_ed25519_sha512_public_key", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("wc_Md5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("wc_Md5Update", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("wc_Md5Final", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CC_MD5_Update", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CC_MD5_Final", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("NID_md5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("BCRYPT_MD5_ALGORITHM", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("kCCHmacAlgMD5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_MD2", "MD2", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_MD4", "MD4", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_MD5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_HUGHES_MD5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_RC2", "RC2", RISK_BROKEN_CLASSIC, 0, MIG_AEAD),
    RULE("CALG_RC4", "RC4", RISK_BROKEN_CLASSIC, 0, MIG_AEAD),
    RULE("CALG_RC5", "RC5", RISK_BROKEN_CLASSIC, 0, MIG_AEAD),
    RULE("CALG_DES", "DES", RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("CALG_3DES", "3DES", RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("CALG_SHA", "SHA-1", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_SHA1", "SHA-1", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CALG_3DES_112", "3DES", RISK_BROKEN_CLASSIC, 0, "Migrate to AES-256-GCM via EVP_aes_256_gcm()"),
    RULE("CALG_DSS_SIGN", "DSA", RISK_BROKEN_CLASSIC, 0, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),
    RULE("LIBSSH2_HOSTKEY_TYPE_ED25519", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("LIBSSH2_KNOWNHOST_KEY_ED25519", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("CURLKHTYPE_ED25519", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("CURLHTTPSIG_ED25519", "Ed25519", RISK_QUANTUM_SIG, 0, MIG_MLDSA),
    RULE("LIBSSH2_HOSTKEY_HASH_MD5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("SSH_PUBLICKEY_HASH_MD5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    RULE("CURLOPT_SSH_HOST_PUBLIC_KEY_MD5", "MD5", RISK_BROKEN_CLASSIC, 0, MIG_SHA2),
    {NULL, 0, NULL, RISK_BROKEN_CLASSIC, 0, NULL, PQ_NONE}
};

/* ============================= Dispatch APIs ============================== */

/* These functions pick the algorithm at run time from a string. The lexer
 * reads their arguments and checks each string literal against nameRules.
 * The kind tells it how to read the string: a single name, or an OpenSSL
 * style list where entries are separated by ':' and can be disabled. */
#define DISPATCH_API(name, kind, arg) { (name), sizeof(name) - 1, (kind), (arg) }

static const DispatchApi dispatchApis[] = {
    /* OpenSSL 3.x / 3.5+ EVP & Provider API */
    DISPATCH_API("EVP_MD_fetch",                 DISPATCH_ALGO_NAME, 1),
    DISPATCH_API("EVP_CIPHER_fetch",             DISPATCH_ALGO_NAME, 1),
    DISPATCH_API("EVP_get_digestbyname",         DISPATCH_ALGO_NAME, 0),
    DISPATCH_API("EVP_get_cipherbyname",         DISPATCH_ALGO_NAME, 0),
    DISPATCH_API("EVP_PKEY_CTX_new_from_name",   DISPATCH_ALGO_NAME, 1),
    DISPATCH_API("EVP_PKEY_Q_keygen",            DISPATCH_ALGO_NAME, 2),
    DISPATCH_API("EVP_Q_digest",                 DISPATCH_ALGO_NAME, 1),
    DISPATCH_API("EVP_Q_mac",                    DISPATCH_ALGO_NAME, 1),
    /* OpenSSL TLS cipher suites and key-exchange groups (incl. 3.5+ hybrids) */
    DISPATCH_API("SSL_CTX_set_cipher_list",      DISPATCH_CIPHER_LIST, 1),
    DISPATCH_API("SSL_set_cipher_list",          DISPATCH_CIPHER_LIST, 1),
    DISPATCH_API("SSL_CTX_set1_groups_list",     DISPATCH_CIPHER_LIST, 1),
    DISPATCH_API("SSL_set1_groups_list",         DISPATCH_CIPHER_LIST, 1),
    DISPATCH_API("SSL_CTX_set1_curves_list",     DISPATCH_CIPHER_LIST, 1),
    DISPATCH_API("SSL_set1_curves_list",         DISPATCH_CIPHER_LIST, 1),
    /* mbedTLS string lookup */
    DISPATCH_API("mbedtls_md_info_from_string",     DISPATCH_ALGO_NAME, 0),
    DISPATCH_API("mbedtls_cipher_info_from_string", DISPATCH_ALGO_NAME, 0),
    /* wolfSSL TLS cipher list */
    DISPATCH_API("wolfSSL_CTX_set_cipher_list",  DISPATCH_CIPHER_LIST, 1),
    DISPATCH_API("wolfSSL_set_cipher_list",      DISPATCH_CIPHER_LIST, 1),
    /* liboqs (Open Quantum Safe) */
    DISPATCH_API("OQS_KEM_new",                  DISPATCH_ALGO_NAME, 0),
    DISPATCH_API("OQS_SIG_new",                  DISPATCH_ALGO_NAME, 0),
    { NULL, 0, DISPATCH_ALGO_NAME, 0 }
};

/* ========================== Names inside strings ========================== */

/* Names in strings are matched case-insensitively ("sha1", "SHA1" and
 * "Sha1" are all accepted by OpenSSL), and most also match as a prefix
 * followed by '-', '_' or '/', so "ML-KEM" covers "ML-KEM-768" and "RSA"
 * covers "RSA-PSS". 'prefix' is 0 for names where that would be wrong.
 *
 * Order matters: the first match wins, so more specific names come before
 * the shorter names they contain. "X25519MLKEM768" must come before
 * "X25519", "DES-EDE3" before "DES", "ML-DSA" before "DSA". */
typedef struct {
    CryptoRule rule;    /* By value, so &entry->rule is a stable pointer. */
    int prefix;
} NameRule;

#define NAME_RULE(sym, alg, risk, prefix, mig) \
    { { (sym), sizeof(sym) - 1, (alg), (risk), 0, (mig), PQ_NONE }, (prefix) }

/* Post-quantum key exchange names carry a form, see PqForm in ianus.h. */
#define PQ_NAME_RULE(sym, alg, form, prefix, mig) \
    { { (sym), sizeof(sym) - 1, (alg), RISK_PQC_READY, 0, (mig), (form) }, (prefix) }

static const NameRule nameRules[] = {
    /* 1. NIST post-quantum primitives (FIPS 203/204/205) and TLS 1.3 hybrid groups */
    PQ_NAME_RULE("X25519MLKEM768",    "X25519MLKEM768", PQ_HYBRID, 0, "Hybrid PQC key exchange (FIPS 203 ML-KEM-768 + X25519)"),
    PQ_NAME_RULE("SecP256r1MLKEM768", "SecP256r1MLKEM768", PQ_HYBRID, 0, "Hybrid PQC key exchange (FIPS 203 ML-KEM-768 + P-256)"),
    PQ_NAME_RULE("SecP384r1MLKEM1024","SecP384r1MLKEM1024", PQ_HYBRID, 0, "Hybrid PQC key exchange (FIPS 203 ML-KEM-1024 + P-384)"),
    /* Pre-standard Kyber hybrids shipped before FIPS 203. They are not
     * ML-KEM, so peers that dropped the draft will not talk to them. */
    PQ_NAME_RULE("X25519Kyber768Draft00",    "X25519Kyber768Draft00",    PQ_DRAFT, 0, "Pre-standard Kyber draft, not FIPS 203: use X25519MLKEM768"),
    PQ_NAME_RULE("SecP256r1Kyber768Draft00", "SecP256r1Kyber768Draft00", PQ_DRAFT, 0, "Pre-standard Kyber draft, not FIPS 203: use SecP256r1MLKEM768"),
    /* OpenSSL 3.5 names its standalone ML-KEM groups without a dash, so the
     * prefix rule below would not see them. */
    PQ_NAME_RULE("MLKEM512",          "ML-KEM",         PQ_STANDALONE, 0, "ML-KEM alone: quantum safe, but prefer a hybrid group such as X25519MLKEM768"),
    PQ_NAME_RULE("MLKEM768",          "ML-KEM",         PQ_STANDALONE, 0, "ML-KEM alone: quantum safe, but prefer a hybrid group such as X25519MLKEM768"),
    PQ_NAME_RULE("MLKEM1024",         "ML-KEM",         PQ_STANDALONE, 0, "ML-KEM alone: quantum safe, but prefer a hybrid group such as SecP384r1MLKEM1024"),
    PQ_NAME_RULE("ML-KEM",            "ML-KEM",         PQ_STANDALONE, 1, "Post-quantum KEM compliant with NIST FIPS 203"),
    PQ_NAME_RULE("MLKEM",             "ML-KEM",         PQ_STANDALONE, 1, "Post-quantum KEM compliant with NIST FIPS 203"),
    NAME_RULE("ML-DSA",            "ML-DSA",         RISK_PQC_READY, 1, "Post-quantum signature compliant with NIST FIPS 204"),
    NAME_RULE("SLH-DSA",           "SLH-DSA",        RISK_PQC_READY, 1, "Stateless hash-based signature compliant with NIST FIPS 205"),

    /* 2. Classically broken primitives */
    NAME_RULE("MD5",               "MD5",            RISK_BROKEN_CLASSIC, 1, "Replace MD5 with SHA-256 or SHA3-256"),
    NAME_RULE("MD4",               "MD4",            RISK_BROKEN_CLASSIC, 1, "Replace MD4 with SHA-256 or SHA3-256"),
    NAME_RULE("SHA1",              "SHA-1",          RISK_BROKEN_CLASSIC, 1, "Replace SHA-1 with SHA-256 or SHA3-256"),
    NAME_RULE("SHA-1",             "SHA-1",          RISK_BROKEN_CLASSIC, 1, "Replace SHA-1 with SHA-256 or SHA3-256"),
    NAME_RULE("RC4",               "RC4",            RISK_BROKEN_CLASSIC, 1, "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305"),
    NAME_RULE("ARC4",              "RC4",            RISK_BROKEN_CLASSIC, 1, "Replace ARC4 with AES-256-GCM or ChaCha20-Poly1305"),
    NAME_RULE("DES-EDE3",          "3DES",           RISK_BROKEN_CLASSIC, 1, "Replace 3DES with AES-256-GCM"),
    NAME_RULE("3DES",              "3DES",           RISK_BROKEN_CLASSIC, 1, "Replace 3DES with AES-256-GCM"),
    NAME_RULE("DES",               "DES",            RISK_BROKEN_CLASSIC, 1, "Replace DES with AES-256-GCM"),
    NAME_RULE("BF",                "Blowfish",       RISK_BROKEN_CLASSIC, 1, "Replace 64-bit block cipher Blowfish with AES-256-GCM"),
    NAME_RULE("BLOWFISH",          "Blowfish",       RISK_BROKEN_CLASSIC, 1, "Replace 64-bit block cipher Blowfish with AES-256-GCM"),
    NAME_RULE("EXP",               "Export-Cipher",  RISK_BROKEN_CLASSIC, 1, "Remove weakened export-grade cipher suites"),

    /* 3. Key exchange / public-key encryption exposed to HNDL */
    NAME_RULE("RSA",               "RSA",            RISK_HNDL_CRITICAL, 1, "Migrate RSA key transport to hybrid ML-KEM (FIPS 203)"),
    NAME_RULE("DH",                "DH",             RISK_HNDL_CRITICAL, 1, "Migrate classic DH to hybrid X25519MLKEM768"),
    NAME_RULE("ECDH",              "ECDH",           RISK_HNDL_CRITICAL, 1, "Migrate ECDH to hybrid X25519MLKEM768"),
    NAME_RULE("X25519",            "X25519",         RISK_HNDL_CRITICAL, 0, "Upgrade standalone X25519 group to hybrid X25519MLKEM768"),
    NAME_RULE("X448",              "X448",           RISK_HNDL_CRITICAL, 0, "Plan hybrid ML-KEM-1024 migration for X448 key exchange"),
    NAME_RULE("P-256",             "ECDH-P256",      RISK_HNDL_CRITICAL, 0, "Upgrade P-256 group to hybrid SecP256r1MLKEM768"),
    NAME_RULE("P-384",             "ECDH-P384",      RISK_HNDL_CRITICAL, 0, "Upgrade P-384 group to hybrid SecP384r1MLKEM1024"),
    NAME_RULE("prime256v1",        "ECDH-P256",      RISK_HNDL_CRITICAL, 0, "Upgrade prime256v1 group to hybrid SecP256r1MLKEM768"),

    /* 4. Signatures forgeable with Shor's algorithm */
    NAME_RULE("ECDSA",             "ECDSA",          RISK_QUANTUM_SIG, 1, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    NAME_RULE("ED25519",           "Ed25519",        RISK_QUANTUM_SIG, 0, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    NAME_RULE("ED448",             "Ed448",          RISK_QUANTUM_SIG, 0, "Plan signature migration to NIST FIPS 204 ML-DSA"),
    NAME_RULE("DSA",               "DSA",            RISK_BROKEN_CLASSIC, 1, "DSA is withdrawn (FIPS 186-5); migrate to Ed25519 now, ML-DSA long term"),
    { { NULL, 0, NULL, RISK_BROKEN_CLASSIC, 0, NULL, PQ_NONE }, 0 }
};

/* ================================= Lookup ================================= */

/* Every identifier in every scanned file is looked up here, a few million
 * times on a large code base. The first version walked rules[] and
 * dispatchApis[] linearly: about 140 comparisons for each identifier, which
 * a profile showed to be 90% of the run time.
 *
 * So both tables are indexed into one hash table: FNV-1a for the hash,
 * open addressing with linear probing for collisions. Most identifiers are
 * not crypto symbols at all, and for them a lookup is one hash and one
 * probe that finds an empty slot.
 *
 * The table is a static array, not a malloc()ed dictionary: we know the
 * number of entries at compile time, so there is nothing to grow or free.
 * 512 slots keep the load factor under 50% for the ~230 entries, where
 * linear probing chains stay very short. */
#define SYMBOL_TABLE_SIZE 512   /* Must be a power of two, see the '&'. */

static Symbol symbolTable[SYMBOL_TABLE_SIZE];
static int symbolTableReady = 0;

static uint32_t fnv1a(const char *s, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return h;
}

/* Return the slot holding 'name', or the empty slot where it would go.
 * The loop always ends because the table is never more than half full. */
static Symbol *symbolSlot(const char *name, size_t len) {
    uint32_t idx = fnv1a(name, len) & (SYMBOL_TABLE_SIZE - 1);
    while (1) {
        Symbol *slot = &symbolTable[idx];
        if (slot->name == NULL) return slot;
        if (slot->len == len && memcmp(slot->name, name, len) == 0) return slot;
        idx = (idx + 1) & (SYMBOL_TABLE_SIZE - 1);
    }
}

/* Fill the table. It is built on first use rather than from main(), so that
 * every caller (the program, the tests, the fuzzer) gets a ready table
 * without having to remember an init call. */
static void symbolTableBuild(void) {
    size_t nrules = sizeof(rules) / sizeof(rules[0]) - 1;
    size_t ndisp = sizeof(dispatchApis) / sizeof(dispatchApis[0]) - 1;

    if ((nrules + ndisp) * 2 > SYMBOL_TABLE_SIZE) {
        fprintf(stderr, "ianus: too many rules, raise SYMBOL_TABLE_SIZE\n");
        exit(EXIT_IO_ERROR);
    }

    for (size_t i = 0; i < nrules; i++) {
        Symbol *slot = symbolSlot(rules[i].symbol, rules[i].symbolLen);
        slot->name = rules[i].symbol;
        slot->len = rules[i].symbolLen;
        if (slot->rule == NULL) slot->rule = &rules[i];   /* First one wins. */
    }
    for (size_t i = 0; i < ndisp; i++) {
        Symbol *slot = symbolSlot(dispatchApis[i].func, dispatchApis[i].funcLen);
        slot->name = dispatchApis[i].func;
        slot->len = dispatchApis[i].funcLen;
        slot->disp = &dispatchApis[i];
    }
    symbolTableReady = 1;
}

/* Return what we know about an identifier, or NULL if it is nothing to us. */
const Symbol *ruleLookup(const char *name, size_t len) {
    if (!symbolTableReady) symbolTableBuild();
    const Symbol *slot = symbolSlot(name, len);
    return slot->name ? slot : NULL;
}

/* Like ruleLookup(), for callers that only care about rules (binaries). */
const CryptoRule *ruleFind(const char *name, size_t len) {
    const Symbol *sym = ruleLookup(name, len);
    return sym ? sym->rule : NULL;
}

/* ASCII-only case folding. We avoid tolower() on purpose: it depends on the
 * locale (in a Turkish locale 'I' does not lower to 'i'), and algorithm
 * names are ASCII by definition. */
static int asciiCaseEqual(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z') x = (unsigned char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (unsigned char)(y + 32);
        if (x != y) return 0;
    }
    return 1;
}

/* Match an algorithm name found inside a string literal. A linear scan is
 * fine here, unlike for identifiers: it only runs for string arguments of
 * dispatch APIs, which are rare. */
const CryptoRule *ruleMatchAlgorithmName(const char *name, size_t len) {
    if (len == 0) return NULL;
    for (size_t i = 0; nameRules[i].rule.symbol != NULL; i++) {
        const NameRule *nr = &nameRules[i];
        size_t rlen = nr->rule.symbolLen;

        if (len < rlen || !asciiCaseEqual(name, nr->rule.symbol, rlen)) continue;
        if (len == rlen) return &nr->rule;
        if (nr->prefix) {
            char next = name[rlen];
            if (next == '-' || next == '_' || next == '/') return &nr->rule;
        }
    }
    return NULL;
}

/* Rules are numbered by their position in rules[]. walk.c uses the index
 * to remember which rules it already reported for a binary. */
size_t ruleCount(void) {
    return sizeof(rules) / sizeof(rules[0]) - 1;
}

size_t ruleIndex(const CryptoRule *rule) {
    return (size_t)(rule - rules);
}

/* Iteration helpers, used by the tests to check every table entry. */
const CryptoRule *ruleAt(size_t index) {
    return index < ruleCount() ? &rules[index] : NULL;
}

const DispatchApi *dispatchApiAt(size_t index) {
    size_t n = sizeof(dispatchApis) / sizeof(dispatchApis[0]) - 1;
    return index < n ? &dispatchApis[index] : NULL;
}
