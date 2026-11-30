#include <stddef.h>

/* Falsi positivi da ignorare: */
// MD5_Init(NULL);
const char *msg = "RSA_public_encrypt(1, 2, 3, 4, 5)";
enum HashType { MD5 = 1, SHA1 = 2 };

void legacy_handshake(void) {
    int ctx = MD5;                        /* Ignorato: non ha '(' */
    MD5_Init(&ctx);                       /* 1. BROKEN-CLASSIC */
    RSA_public_encrypt(1, 2, 3, 4, 5);    /* 2. HNDL-CRITICAL */
    ECDSA_sign(0, NULL, 0, NULL, NULL, NULL); /* 3. QUANTUM-SIGNATURE */
}
