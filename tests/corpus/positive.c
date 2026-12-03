/* Reference corpus: every line with "expect:" must produce exactly these
 * findings (symbol names, any order); every other line must produce none. */
#include <openssl/evp.h>

void classical(void) {
    MD5_Init(&c);                          /* expect: MD5_Init */
    SHA1_Init(&c);                         /* expect: SHA1_Init */
    DES_set_key(&k, &s);                   /* expect: DES_set_key */
    RC4_set_key(&k, 16, d);                /* expect: RC4_set_key */
    BF_set_key(&k, 16, d);                 /* expect: BF_set_key */
    RSA *r = RSA_new();                    /* expect: RSA_new */
    DH *d = DH_new();                      /* expect: DH_new */
    ECDH_compute_key(o, l, p, k, 0);       /* expect: ECDH_compute_key */
    EC_KEY_new_by_curve_name(1);           /* expect: EC_KEY_new_by_curve_name */
    ECDSA_sign(0, d, l, s, &sl, k);        /* expect: ECDSA_sign */
    DSA_sign(0, d, l, s, &sl, k);          /* expect: DSA_sign */
    EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);  /* expect: EVP_PKEY_RSA */
    EVP_Digest(d, n, o, 0, EVP_md5(), 0);  /* expect: EVP_md5 */
    MD5(d, n, out);                        /* expect: MD5 */
    SHA1(d, n, out);                       /* expect: SHA1 */
}

void other_libraries(void) {
    mbedtls_rsa_init(&ctx);                /* expect: mbedtls_rsa_init */
    crypto_box_keypair(pk, sk);            /* expect: crypto_box_keypair */
    SSL_CTX_set_tmp_dh(ctx, dh);           /* expect: SSL_CTX_set_tmp_dh */
    LIBSSH2_HOSTKEY_TYPE_RSA;              /* expect: LIBSSH2_HOSTKEY_TYPE_RSA */
}

void post_quantum(void) {
    crypto_kem_mlkem768_enc(ct, ss, pk);   /* expect: crypto_kem_mlkem768_enc */
    wc_MlKemKey_Init(&key, 0, 0, 0);       /* expect: wc_MlKemKey_Init */
}

void windows_cryptoapi(void) {
    CryptDeriveKey(prov, CALG_DES, hash, 0, &key);    /* expect: CALG_DES */
    CryptDeriveKey(prov, CALG_3DES, hash, 0, &key);   /* expect: CALG_3DES */
    CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash);    /* expect: CALG_SHA1 */
    CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash);
}
