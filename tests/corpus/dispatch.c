/* Algorithm names passed as strings. */
void by_name(SSL_CTX *ctx) {
    EVP_MD_fetch(NULL, "MD5", NULL);                          /* expect: MD5 */
    EVP_MD_fetch(NULL, "sha1", NULL);                         /* expect: SHA1 */
    EVP_MD_fetch(NULL, "SHA256", NULL);
    EVP_MD_fetch(NULL, cond ? "SHA1" : "SHA256", NULL);       /* expect: SHA1 */
    EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048);               /* expect: RSA */
    EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");              /* expect: ML-KEM */
    SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!MD5:!RC4");
    SSL_CTX_set_cipher_list(ctx, "HIGH:MD5");                 /* expect: MD5 */
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");   /* expect: X25519MLKEM768 X25519 */
    SSL_CTX_set1_groups_list(ctx, "MLKEM768");                /* expect: MLKEM768 */
    SSL_CTX_set1_groups_list(ctx, "X25519Kyber768Draft00");   /* expect: X25519Kyber768Draft00 */
    EVP_MD_fetch(NULL,
                 "MD5",                                       /* expect: MD5 */
                 NULL);
}
