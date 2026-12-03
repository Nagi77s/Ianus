# Scanning six well-known C projects

This page records what ianus reports on six widely deployed C code bases,
how fast it runs, and how many of the findings hold up under manual review.
The goal is not to criticise these projects (most of the hits are deliberate,
protocol-mandated or already behind a migration plan) but to show what the
tool does, and does not, see on real code.

Scans were run against the default branch (shallow clones, commits in the
table), one core, `ianus --json --no-ignore <dir>`. Findings and times are
from the current rule set (1.3.1 plus four unreleased `CALG_*` rules; 1.3.1 as
released reports 327 findings in total instead of 331), times are the median
of five runs from the [benchmark](benchmarks.md). The manual classification in
the Precision section below was done on the earlier, smaller result set.

| Project | Commit | C/C++ LOC | Files scanned | Time | Findings | Broken | HNDL | Signature | PQC-ready |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| curl | `bd9871a` | 304 k | 1 082 | 0.04 s | 115 | 55 | 5 | 55 | 0 |
| nginx | `e76b674` | 259 k | 411 | 0.03 s | 18 | 8 | 8 | 2 | 0 |
| OpenSSH portable | `7eb0ba1` | 205 k | 450 | 0.03 s | 126 | 31 | 48 | 34 | 13 |
| Redis | `8a5b627` | 433 k | 856 | 0.06 s | 33 | 28 | 5 | 0 | 0 |
| Git | `86e79b2` | 448 k | 990 | 0.07 s | 13 | 13 | 0 | 0 | 0 |
| PostgreSQL | `e6671a7` | 1 816 k | 2 567 | 0.19 s | 26 | 24 | 2 | 0 | 0 |

Throughput is about 8.6 million lines per second on a single core, so the scanner adds nothing
noticeable to a CI job.

## What was found

**OpenSSH** is the most interesting result. It is the only project in the set
that already ships post-quantum key exchange, and ianus inventories it: the
hybrid `mlkem768x25519` KEX (`kexmlkem768x25519.c`, `kexmlkem768ecdh.c`) uses
`crypto_kem_mlkem768_*`, reported as PQC-READY. Alongside it, the classical
algorithms still needed for compatibility (RSA, ECDSA, Ed25519 host keys, DH
and ECDH groups) show up as HNDL-critical or signature findings, which is
exactly the picture a migration plan needs: what is already hybrid, and what
is still classical.

**curl** uses MD5 for HTTP Digest and SASL authentication (`lib/md5.c`, one
backend per TLS library: OpenSSL `EVP_md5`, wolfSSL `wc_InitMd5`, mbedTLS PSA
`PSA_ALG_MD5`, Apple `CC_MD5_Init`), which those protocols require. The
`EVP_sha1` hit is OCSP certificate IDs (`OCSP_cert_to_id`), where SHA-1 is
the RFC 6960 default.

**nginx** uses `EVP_sha1` for OCSP stapling, session ID contexts and
certificate fingerprints (`$ssl_client_fingerprint`), and maps key types when
logging PROXY protocol TLVs.

**Git** hashes objects with SHA-1 (`hash.h`). The project is migrating to
SHA-256 (`--object-format=sha256`); ianus flags the SHA-1 back ends that remain.

**Redis** bundles a public-domain SHA-1 (`SHA1Init/SHA1Update/SHA1Final`) used
for Lua script IDs (`eval.c`) and `DEBUG DIGEST` (`debug.c`). Neither is a
security boundary, which is the kind of judgement a scanner cannot make and a
reviewer must.

**PostgreSQL** exposes legacy ciphers (Blowfish, DES, 3DES) in the optional
`pgcrypto` extension, and MD5/SHA-1 back ends in `src/common` (used, among
others, by MD5 password authentication, the SQL `md5()` function and
version-3/5 UUIDs in `uuid-ossp`).

## Precision

All 170 findings of ianus 1.2.1 (the current rules report 331 on the same trees, see [recall.md](recall.md); the 161 added since were not classified one by one) were classified by looking at the reported line:

| Category | Count | Share |
|---|---:|---:|
| Call site or real use of the algorithm | 139 | 82 % |
| Prototype or function definition | 13 | 8 % |
| `switch` case mapping a key type | 9 | 5 % |
| Macro alias (`#define MD5_Init MD5_INIT`) | 9 | 5 % |

The table says where the algorithm *appears*, not whether the use is a
vulnerability: a call to MD5 for a protocol field or a cache key is a call
site and still not a flaw. Classifying the intent of each use needs a human.

No finding pointed at code unrelated to cryptography. The 18 % that are not
call sites are still correct inventory (the algorithm *is* referenced there),
but they are not where a migration would change code. Excluding headers and
vendored code with `.ianusignore` removes most of them.

One semantic false positive is worth naming: PostgreSQL's bcrypt
implementation (`crypt-blowfish.c`) defines its own `BF_set_key`, which ianus
reports as Blowfish encryption. bcrypt uses the Blowfish key schedule for
password hashing, which is a different and still acceptable use.

## Known blind spots

The review also made the limits clear. ianus is a lexical scanner, so it
does not see:

- algorithms selected through variables or configuration, e.g.
  `SSL_CTX_set_cipher_list(ctx, server.tls_ciphers)` in Redis; only string
  literals passed directly to a known API are evaluated;
- home-grown implementations with non-standard names;
- names built by token pasting in macros;
- statically linked binaries (their crypto symbols are *defined*, not
  imported; use `--include-exports` to see them).

Two gaps found during this exercise were fixed before release: OpenSSH's
SUPERCOP-style `crypto_kem_mlkem768_*` names (previously OpenSSH appeared to
have no post-quantum code at all) and the BSD `MD5Init`/`SHA1Init` family
used by Redis and OpenSSH's compatibility layer.

## Reproduce

```sh
git clone --depth 1 https://github.com/openssh/openssh-portable
./ianus --no-ignore openssh-portable
./ianus --cbom --no-ignore openssh-portable > openssh.cdx.json
```
