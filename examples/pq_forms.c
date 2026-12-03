/*
 * Three ways to say "post-quantum key exchange", and a lookup that is not
 * fixed in the code. ianus tells the first three apart ([hybrid],
 * [standalone], [draft]) and counts the lookups by name, fixed or not, in
 * its agility line.
 */
#include <openssl/evp.h>
#include <openssl/ssl.h>

void configure_groups(SSL_CTX *ctx) {
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");        /* hybrid */
    SSL_CTX_set1_groups_list(ctx, "MLKEM768");              /* ML-KEM alone */
    SSL_CTX_set1_groups_list(ctx, "X25519Kyber768Draft00"); /* pre-standard */
}

const EVP_MD *digest(const char *name_from_config) {
    const EVP_MD *fixed = EVP_MD_fetch(NULL, "SHA256", NULL);   /* fixed */
    (void)fixed;
    return EVP_MD_fetch(NULL, name_from_config, NULL);          /* selectable */
}
