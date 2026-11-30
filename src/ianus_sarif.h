/*
 * ianus_sarif.h - SARIF 2.1.0 writer.
 *
 * SARIF is the format GitHub code scanning ingests: uploading ianus output
 * with github/codeql-action/upload-sarif shows each finding as an alert on
 * the exact line, in the repository's Security tab and in pull requests.
 *
 * One SARIF rule per risk tier keeps the rule list stable across versions;
 * the algorithm, symbol and migration hint go into the result message.
 */

#ifndef IANUS_SARIF_H
#define IANUS_SARIF_H

#include <stdio.h>
#include <string.h>

typedef struct {
    RiskTier risk;
    const char *id;
    const char *name;
    const char *level;              /* SARIF level: error | warning | note */
    const char *securitySeverity;   /* GitHub: 0.0-10.0, drives alert severity */
    const char *shortDesc;
    const char *fullDesc;
} SarifRuleMeta;

static const SarifRuleMeta sarifRules[] = {
    { RISK_BROKEN_CLASSIC, "IANUS001", "BrokenClassicalCrypto", "error", "8.0",
      "Classically broken or deprecated cryptographic primitive",
      "MD5, SHA-1, DES, 3DES, RC4, Blowfish, DSA and similar primitives are broken "
      "or deprecated today, independent of quantum computing. Replace them first." },
    { RISK_HNDL_CRITICAL, "IANUS002", "HarvestNowDecryptLater", "warning", "6.5",
      "Quantum-vulnerable key exchange or public-key encryption",
      "RSA, DH, ECDH, X25519 and X448 key establishment can be broken by Shor's algorithm. "
      "Ciphertext recorded today can be decrypted later (Harvest Now, Decrypt Later). "
      "Migrate to hybrid ML-KEM (FIPS 203)." },
    { RISK_QUANTUM_SIG, "IANUS003", "QuantumVulnerableSignature", "warning", "4.0",
      "Quantum-vulnerable digital signature",
      "RSA, ECDSA, Ed25519 and Ed448 signatures can be forged with Shor's algorithm. "
      "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)." },
    { RISK_PQC_READY, "IANUS004", "PostQuantumPrimitive", "note", "0.0",
      "Post-quantum cryptographic primitive (inventory only)",
      "NIST post-quantum primitive or hybrid group detected. Reported for the "
      "cryptographic inventory; no action required." },
};

static const SarifRuleMeta *sarifRuleFor(RiskTier risk) {
    for (size_t i = 0; i < sizeof(sarifRules) / sizeof(sarifRules[0]); i++) {
        if (sarifRules[i].risk == risk) return &sarifRules[i];
    }
    return &sarifRules[0];
}

/* Writes a path as a relative URI reference (RFC 3986): drops a leading "./"
 * and percent-encodes everything outside the unreserved set and '/'. */
static void sarifWriteUri(FILE *out, const char *path) {
    while (path[0] == '.' && path[1] == '/') path += 2;
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/') {
            fputc((int)c, out);
        } else {
            fprintf(out, "%%%02X", (unsigned int)c);
        }
    }
    fputc('"', out);
}

static void ianusSarifWrite(FILE *out, const FindingList *list) {
    fprintf(out, "{\n");
    fprintf(out, "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    fprintf(out, "  \"version\": \"2.1.0\",\n");
    fprintf(out, "  \"runs\": [\n    {\n");
    fprintf(out, "      \"tool\": {\n        \"driver\": {\n");
    fprintf(out, "          \"name\": \"ianus\",\n");
    fprintf(out, "          \"version\": \"%s\",\n", IANUS_VERSION);
    fprintf(out, "          \"informationUri\": \"https://github.com/Nagi77s/Ianus\",\n");
    fprintf(out, "          \"rules\": [\n");

    size_t nRules = sizeof(sarifRules) / sizeof(sarifRules[0]);
    for (size_t i = 0; i < nRules; i++) {
        const SarifRuleMeta *r = &sarifRules[i];
        fprintf(out, "            {\n");
        fprintf(out, "              \"id\": \"%s\",\n", r->id);
        fprintf(out, "              \"name\": \"%s\",\n", r->name);
        fprintf(out, "              \"shortDescription\": { \"text\": ");
        cbomWriteJsonStr(out, r->shortDesc);
        fprintf(out, " },\n");
        fprintf(out, "              \"fullDescription\": { \"text\": ");
        cbomWriteJsonStr(out, r->fullDesc);
        fprintf(out, " },\n");
        fprintf(out, "              \"defaultConfiguration\": { \"level\": \"%s\" },\n", r->level);
        fprintf(out, "              \"properties\": {\n");
        fprintf(out, "                \"tags\": [\"security\", \"cryptography\", \"post-quantum\"],\n");
        fprintf(out, "                \"security-severity\": \"%s\"\n", r->securitySeverity);
        fprintf(out, "              }\n");
        fprintf(out, "            }%s\n", (i + 1 < nRules) ? "," : "");
    }

    fprintf(out, "          ]\n        }\n      },\n");
    fprintf(out, "      \"results\": [");

    for (size_t i = 0; i < list->count; i++) {
        const Finding *f = &list->items[i];
        const SarifRuleMeta *r = sarifRuleFor(f->rule->risk);
        char msg[512];

        if (f->kind == FINDING_SOURCE) {
            snprintf(msg, sizeof(msg), "%s (%s): %s",
                     f->rule->symbol, f->rule->algorithm, f->rule->migration);
        } else {
            snprintf(msg, sizeof(msg), "Binary %s %s (%s): %s",
                     f->kind == FINDING_BINARY_IMPORT ? "imports" : "exports",
                     f->rule->symbol, f->rule->algorithm, f->rule->migration);
        }

        fprintf(out, "%s\n        {\n", i > 0 ? "," : "");
        fprintf(out, "          \"ruleId\": \"%s\",\n", r->id);
        fprintf(out, "          \"ruleIndex\": %zu,\n", (size_t)(r - sarifRules));
        fprintf(out, "          \"level\": \"%s\",\n", r->level);
        fprintf(out, "          \"message\": { \"text\": ");
        cbomWriteJsonStr(out, msg);
        fprintf(out, " },\n");
        fprintf(out, "          \"locations\": [\n            {\n");
        fprintf(out, "              \"physicalLocation\": {\n");
        fprintf(out, "                \"artifactLocation\": { \"uri\": ");
        sarifWriteUri(out, f->file);
        fprintf(out, " }");
        if (f->kind == FINDING_SOURCE && f->line > 0) {
            fprintf(out, ",\n                \"region\": { \"startLine\": %zu, \"startColumn\": %zu }",
                    f->line, f->col);
        }
        fprintf(out, "\n              }\n            }\n          ],\n");
        fprintf(out, "          \"properties\": {\n");
        fprintf(out, "            \"algorithm\": ");
        cbomWriteJsonStr(out, f->rule->algorithm);
        fprintf(out, ",\n            \"symbol\": ");
        cbomWriteJsonStr(out, f->rule->symbol);
        fprintf(out, ",\n            \"kind\": \"%s\"\n", findingKindToString(f->kind));
        fprintf(out, "          }\n        }");
    }

    fprintf(out, "%s]\n    }\n  ]\n}\n", list->count > 0 ? "\n      " : "");
}

#endif /* IANUS_SARIF_H */
