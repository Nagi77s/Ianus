/*
 * Typical OpenSSL 3.x code: algorithms are picked by key-type ID or by name,
 * not by legacy low-level functions. ianus reports the vulnerable choices
 * and lists the post-quantum ones as PQC-READY inventory.
 */
#include <openssl/evp.h>
#include <openssl/ssl.h>

EVP_PKEY *legacy_rsa_key(void) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);   /* HNDL-CRITICAL */
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY *pq_key(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");            /* PQC-READY */
}

void configure_tls(SSL_CTX *ctx) {
    SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!MD5:!RC4");         /* disabled: not reported */
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");        /* PQC-READY + HNDL-CRITICAL */
}

void checksum(const unsigned char *d, size_t n, unsigned char *out) {
    EVP_Digest(d, n, out, NULL, EVP_md5(), NULL);                  /* BROKEN-CLASSIC */
}
