/* Hybrid group only: --require-hybrid must accept this file. */
#include <openssl/ssl.h>

void configure_groups(SSL_CTX *ctx) {
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
}
