/* Small demo for ianus. Expected: 3 findings, one per risk tier. */
#include <stddef.h>

/* None of these should be reported: */
// MD5_Init(NULL);
const char *msg = "RSA_public_encrypt(1, 2, 3, 4, 5)";
enum HashType { MD5 = 1, SHA1 = 2 };

void legacy_handshake(void) {
    int ctx = MD5;                            /* enum value, not a call */
    MD5_Init(&ctx);                           /* BROKEN-CLASSIC */
    RSA_public_encrypt(1, 2, 3, 4, 5);        /* HNDL-CRITICAL */
    ECDSA_sign(0, NULL, 0, NULL, NULL, NULL); /* QUANTUM-SIGNATURE */
}
