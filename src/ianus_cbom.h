/*
 * ianus_cbom.h - Emitter JSON conforme allo standard OWASP CycloneDX 1.6 CBOM.
 *
 * Scelte architetturali (stile antirez):
 * 1. Serializzazione streaming su FILE* senza DOM in memoria:
 *    Costruire un albero JSON (come cJSON) raddoppierebbe le allocazioni solo
 *    per poi stamparlo e liberarlo. Scrivere direttamente su FILE* mantiene
 *    zero dipendenze, consumo di memoria O(1) e funziona sia con stdout che
 *    con tmpfile() negli unit test.
 * 2. Deduplicazione per algoritmo senza hash table:
 *    Nel CBOM CycloneDX ogni primitiva crittografica (es. "MD5") è un singolo
 *    componente `cryptographic-asset` che aggrega tutte le sue posizioni in
 *    `evidence.occurrences[]`. Poiché il numero di algoritmi distinti U è
 *    piccolo (~25-30), una tabella lineare sullo stack (128 slot) evita del
 *    tutto malloc/hash table mantenendo costo O(U * F) = lineare in F.
 * 3. UUIDv4 RFC 4122 da /dev/urandom senza libuuid:
 *    16 byte da /dev/urandom bastano per un `serialNumber` crittograficamente
 *    casuale. In sandbox senza /dev/urandom degrada su un mix FNV-1a di
 *    time() + getpid() + indirizzo di stack (mai rand(), che non è seedato).
 * 4. Rigore su OID e coordinate binarie:
 *    - Emettiamo `"oid"` solo per algoritmi con OID X.509/IETF/NIST univoco;
 *      per famiglie multi-parametro ("ML-KEM") o gruppi ibridi TLS IANA
 *      ("X25519MLKEM768", codepoint 0x11EC) lo omettiamo invece di inventarlo.
 *    - Lo schema CycloneDX 1.6 impone `evidence.occurrences[].line >= 1`: per i
 *      finding provenienti da binari ELF64/Mach-O (`line == 0`) omettiamo
 *      `"line"` e annotiamo `"binary-symbol=..."` in `additionalContext`.
 */

#ifndef IANUS_CBOM_H
#define IANUS_CBOM_H

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    const char *algorithm;
    const char *primitive;      /* Enum CycloneDX 1.6 algorithmProperties.primitive */
    const char *oid;            /* NULL se famiglia parametrica o codice IANA TLS */
    int classicalBits;          /* classicalSecurityLevel */
    int nistQuantumLevel;       /* nistQuantumSecurityLevel (0, 1, 3, 5) */
} CbomAlgoMeta;

/* Tabella statica dei metadati crittografici standard (OID verificati + livelli NIST). */
static const CbomAlgoMeta cbomAlgoTable[] = {
    /* Broken classic */
    { "MD5",              "hash",          "1.2.840.113549.2.5",   0, 0 },
    { "MD4",              "hash",          "1.2.840.113549.2.4",   0, 0 },
    { "SHA-1",            "hash",          "1.3.14.3.2.26",        0, 0 },
    { "DES",              "block-cipher",  "1.3.14.3.2.7",        56, 0 },
    { "3DES",             "block-cipher",  "1.2.840.113549.3.7", 112, 0 },
    { "RC4",              "stream-cipher", "1.2.840.113549.3.4",   0, 0 },
    { "Blowfish",         "block-cipher",  "1.3.6.1.4.1.3029.1.2",64, 0 },
    { "Export-Cipher",    "other",         NULL,                  40, 0 },

    /* HNDL-critical key exchange / public-key encryption */
    { "RSA",              "pke",           "1.2.840.113549.1.1.1",112, 0 },
    { "DH",               "key-agree",     "1.2.840.113549.1.3.1",112, 0 },
    { "ECDH",             "key-agree",     "1.2.840.10045.2.1",   128, 0 },
    { "ECDH-P256",        "key-agree",     "1.2.840.10045.3.1.7", 128, 0 },
    { "ECDH-P384",        "key-agree",     "1.3.132.0.34",        192, 0 },
    { "X25519",           "key-agree",     "1.3.101.110",         128, 0 },
    { "X448",             "key-agree",     "1.3.101.111",         224, 0 },

    /* Quantum-vulnerable digital signatures */
    { "ECDSA",            "signature",     "1.2.840.10045.4.3.2", 128, 0 },
    { "Ed25519",          "signature",     "1.3.101.112",         128, 0 },
    { "Ed448",            "signature",     "1.3.101.113",         224, 0 },
    { "DSA",              "signature",     "1.2.840.10040.4.1",   112, 0 },

    /* Post-quantum standardized primitives (NIST FIPS 203/204/205 & TLS 1.3 hybrids) */
    { "X25519MLKEM768",   "kem",           NULL,                  128, 3 },
    { "SecP256r1MLKEM768","kem",           NULL,                  128, 3 },
    { "SecP384r1MLKEM1024","kem",          NULL,                  192, 5 },
    { "ML-KEM",           "kem",           NULL,                  192, 3 },
    { "ML-DSA",           "signature",     NULL,                  192, 3 },
    { "SLH-DSA",          "signature",     NULL,                  192, 3 },
    { "ML-DSA/SLH-DSA",   "signature",     NULL,                  192, 3 },
    { NULL, NULL, NULL, 0, 0 }
};

static const CbomAlgoMeta *cbomLookupMeta(const char *algorithm) {
    static const CbomAlgoMeta fallback = { "unknown", "other", NULL, 0, 0 };
    for (size_t i = 0; cbomAlgoTable[i].algorithm != NULL; i++) {
        if (strcmp(cbomAlgoTable[i].algorithm, algorithm) == 0) {
            return &cbomAlgoTable[i];
        }
    }
    return &fallback;
}

static const char *cbomCnsa2Status(RiskTier risk) {
    switch (risk) {
    case RISK_BROKEN_CLASSIC: return "non-compliant-critical";
    case RISK_HNDL_CRITICAL:  return "transition-required-hndl";
    case RISK_QUANTUM_SIG:    return "transition-required-quantum-signature";
    case RISK_PQC_READY:      return "pqc-ready";
    }
    return "unknown";
}

static void cbomWriteJsonStr(FILE *out, const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out);  break;
        case '\f': fputs("\\f", out);  break;
        case '\n': fputs("\\n", out);  break;
        case '\r': fputs("\\r", out);  break;
        case '\t': fputs("\\t", out);  break;
        default:
            if (*p < 0x20u) {
                fprintf(out, "\\u%04x", (unsigned int)*p);
            } else {
                fputc((int)*p, out);
            }
            break;
        }
    }
    fputc('"', out);
}

static void cbomGenerateUuidV4(char out[48]) {
    uint8_t b[16];
    int filled = 0;

    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < sizeof(b)) {
            ssize_t r = read(fd, b + got, sizeof(b) - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == sizeof(b)) filled = 1;
    }

    if (!filled) {
        /* Fallback deterministico ma non-collidente su ambienti senza /dev/urandom */
        uint64_t seed = (uint64_t)time(NULL) ^
                        ((uint64_t)getpid() << 32) ^
                        (uint64_t)(uintptr_t)out;
        for (size_t i = 0; i < sizeof(b); i++) {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            b[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
        }
    }

    /* Imposta versione 4 e variante RFC 4122 (10xxxxxx) */
    b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);

    snprintf(out, 48,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

static void cbomFormatUtcTimestamp(char out[32]) {
    time_t now = time(NULL);
    struct tm tmUtc;
    if (gmtime_r(&now, &tmUtc) != NULL) {
        strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tmUtc);
    } else {
        snprintf(out, 32, "1970-01-01T00:00:00Z");
    }
}

/*
 * Emette un documento CycloneDX 1.6 CBOM completo su `out`.
 * Ogni coppia unica (algorithm, risk) produce un componente `cryptographic-asset`
 * con tutte le occorrenze aggregate in `evidence.occurrences[]`.
 */
static void ianusCbomWrite(FILE *out, const FindingList *list, size_t filesScanned) {
    char uuid[48];
    char timestamp[32];
    cbomGenerateUuidV4(uuid);
    cbomFormatUtcTimestamp(timestamp);

    fprintf(out, "{\n");
    fprintf(out, "  \"$schema\": \"http://cyclonedx.org/schema/bom-1.6.schema.json\",\n");
    fprintf(out, "  \"bomFormat\": \"CycloneDX\",\n");
    fprintf(out, "  \"specVersion\": \"1.6\",\n");
    fprintf(out, "  \"serialNumber\": \"urn:uuid:%s\",\n", uuid);
    fprintf(out, "  \"version\": 1,\n");
    fprintf(out, "  \"metadata\": {\n");
    fprintf(out, "    \"timestamp\": \"%s\",\n", timestamp);
    fprintf(out, "    \"tools\": {\n");
    fprintf(out, "      \"components\": [\n");
    fprintf(out, "        {\n");
    fprintf(out, "          \"type\": \"application\",\n");
    fprintf(out, "          \"name\": \"ianus\",\n");
    fprintf(out, "          \"version\": \"%s\"\n", IANUS_VERSION);
    fprintf(out, "        }\n");
    fprintf(out, "      ]\n");
    fprintf(out, "    },\n");
    fprintf(out, "    \"properties\": [\n");
    fprintf(out, "      { \"name\": \"ianus:files-scanned\", \"value\": \"%zu\" },\n", filesScanned);
    fprintf(out, "      { \"name\": \"ianus:total-occurrences\", \"value\": \"%zu\" }\n", list->count);
    fprintf(out, "    ]\n");
    fprintf(out, "  },\n");
    fprintf(out, "  \"components\": [\n");

    const char *seenAlg[128];
    RiskTier seenRisk[128];
    size_t seenCount = 0;
    size_t emittedComponents = 0;

    for (size_t i = 0; i < list->count; i++) {
        const CryptoRule *baseRule = list->items[i].rule;
        int alreadyEmitted = 0;

        for (size_t s = 0; s < seenCount; s++) {
            if (seenRisk[s] == baseRule->risk &&
                strcmp(seenAlg[s], baseRule->algorithm) == 0) {
                alreadyEmitted = 1;
                break;
            }
        }
        /* Fallback di sicurezza se un futuro ruleset superasse 128 algoritmi unici */
        if (!alreadyEmitted && seenCount == 128u) {
            for (size_t j = 0; j < i; j++) {
                if (list->items[j].rule->risk == baseRule->risk &&
                    strcmp(list->items[j].rule->algorithm, baseRule->algorithm) == 0) {
                    alreadyEmitted = 1;
                    break;
                }
            }
        }
        if (alreadyEmitted) continue;

        if (seenCount < 128u) {
            seenAlg[seenCount] = baseRule->algorithm;
            seenRisk[seenCount] = baseRule->risk;
            seenCount++;
        }

        const CbomAlgoMeta *meta = cbomLookupMeta(baseRule->algorithm);
        if (emittedComponents > 0) fprintf(out, ",\n");
        emittedComponents++;

        fprintf(out, "    {\n");
        fprintf(out, "      \"type\": \"cryptographic-asset\",\n");
        fprintf(out, "      \"bom-ref\": \"crypto-%zu\",\n", emittedComponents);
        fprintf(out, "      \"name\": ");
        cbomWriteJsonStr(out, baseRule->algorithm);
        fprintf(out, ",\n");
        fprintf(out, "      \"cryptoProperties\": {\n");
        fprintf(out, "        \"assetType\": \"algorithm\",\n");
        fprintf(out, "        \"algorithmProperties\": {\n");
        fprintf(out, "          \"primitive\": \"%s\",\n", meta->primitive);
        fprintf(out, "          \"classicalSecurityLevel\": %d,\n", meta->classicalBits);
        fprintf(out, "          \"nistQuantumSecurityLevel\": %d\n", meta->nistQuantumLevel);
        fprintf(out, "        }");
        if (meta->oid != NULL) {
            fprintf(out, ",\n        \"oid\": \"%s\"\n", meta->oid);
        } else {
            fprintf(out, "\n");
        }
        fprintf(out, "      },\n");

        fprintf(out, "      \"evidence\": {\n");
        fprintf(out, "        \"occurrences\": [\n");
        size_t occCount = 0;
        for (size_t k = i; k < list->count; k++) {
            const Finding *f = &list->items[k];
            if (f->rule->risk != baseRule->risk ||
                strcmp(f->rule->algorithm, baseRule->algorithm) != 0) {
                continue;
            }
            if (occCount > 0) fprintf(out, ",\n");
            occCount++;

            fprintf(out, "          {\n");
            fprintf(out, "            \"location\": ");
            cbomWriteJsonStr(out, f->file);
            if (f->line > 0) {
                fprintf(out, ",\n            \"line\": %zu,\n", f->line);
                fprintf(out, "            \"additionalContext\": ");
                char ctx[256];
                snprintf(ctx, sizeof(ctx), "symbol=%s;column=%zu", f->rule->symbol, f->col);
                cbomWriteJsonStr(out, ctx);
                fprintf(out, "\n          }");
            } else {
                fprintf(out, ",\n            \"additionalContext\": ");
                char ctx[256];
                snprintf(ctx, sizeof(ctx), "binary-symbol=%s", f->rule->symbol);
                cbomWriteJsonStr(out, ctx);
                fprintf(out, "\n          }");
            }
        }
        fprintf(out, "\n        ]\n");
        fprintf(out, "      },\n");

        fprintf(out, "      \"properties\": [\n");
        fprintf(out, "        { \"name\": \"ianus:risk-tier\", \"value\": \"%s\" },\n",
                riskTierToString(baseRule->risk));
        fprintf(out, "        { \"name\": \"ianus:cnsa2-status\", \"value\": \"%s\" },\n",
                cbomCnsa2Status(baseRule->risk));
        fprintf(out, "        { \"name\": \"ianus:migration\", \"value\": ");
        cbomWriteJsonStr(out, baseRule->migration);
        fprintf(out, " }\n");
        fprintf(out, "      ]\n");
        fprintf(out, "    }");
    }

    if (emittedComponents > 0) fprintf(out, "\n");
    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
}

#endif /* IANUS_CBOM_H */
