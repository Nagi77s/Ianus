# Ianus

[![CI](https://github.com/Nagi77s/Ianus/actions/workflows/ci.yml/badge.svg)](https://github.com/Nagi77s/Ianus/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

**Find the cryptography in C/C++ code and binaries that a quantum computer
will break, and get a CycloneDX CBOM and GitHub code-scanning alerts for it.**

ianus is a small, zero-dependency C99 scanner. Point it at a source tree,
a shared library or an executable; it detects references to known APIs for MD5, SHA-1, DES,
RSA, (EC)DH, ECDSA, Ed25519 and friends, ranks them by how urgently they need
to migrate, and inventories the post-quantum primitives (ML-KEM, ML-DSA,
SLH-DSA, hybrid TLS groups) that are already in place.

```text
$ ianus examples/openssl3_migration.c
[HNDL-CRITICAL] examples/openssl3_migration.c:11:45: EVP_PKEY_RSA (RSA) -> RSA key: audit role; encryption -> hybrid ML-KEM, signatures -> ML-DSA
[PQC-READY] examples/openssl3_migration.c:19:42: ML-KEM (ML-KEM) [standalone] -> Post-quantum KEM compliant with NIST FIPS 203
[PQC-READY] examples/openssl3_migration.c:24:35: X25519MLKEM768 (X25519MLKEM768) [hybrid] -> Hybrid PQC key exchange (FIPS 203 ML-KEM-768 + X25519)
[HNDL-CRITICAL] examples/openssl3_migration.c:24:35: X25519 (X25519) -> Upgrade standalone X25519 group to hybrid X25519MLKEM768
[BROKEN-CLASSIC] examples/openssl3_migration.c:28:33: EVP_md5 (MD5) -> Replace EVP_md5() with EVP_sha256() or EVP_sha3_256()

ianus 1.3.2: scanned 1 file(s), 5 finding(s) [broken-classic: 1, hndl-critical: 2, quantum-signature: 0, pqc-ready: 2]
agility (heuristic): 0 of 3 algorithm lookups by name take a value chosen at run time
```

## Why

NIST published the first post-quantum standards in August 2024 (FIPS 203
ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), and migration deadlines such as
NSA's CNSA 2.0 start this decade. Every migration starts with the same
question: *where is our cryptography?* Existing CBOM generators focus on
Java, Python and Go. Much of the world's TLS, SSH and embedded code is C and
C++, and often only the compiled binary is available. ianus covers that gap.

## Quick start

**Prebuilt binary** (Linux x86_64, macOS arm64), from the
[latest release](https://github.com/Nagi77s/Ianus/releases/latest):

```sh
curl -sL https://github.com/Nagi77s/Ianus/releases/latest/download/ianus-v1.3.2-linux-x86_64.tar.gz | tar xz
./ianus-v1.3.2-linux-x86_64/ianus path/to/project
```

**Or build from source** (plain C99, no dependencies):

```sh
git clone https://github.com/Nagi77s/Ianus && cd Ianus
make
./ianus path/to/project   # sources, .so/.dylib, executables, object files
```

Try it on the bundled example: `./ianus examples/`

`make install` puts the binary and the man page under `/usr/local`.

## Risk tiers

Findings are ordered by migration urgency, not just "weak / strong":

| Tier | Meaning | Examples | Typical action |
|---|---|---|---|
| `BROKEN-CLASSIC` | Broken or withdrawn today, no quantum computer needed | MD5, SHA-1, DES, 3DES, RC4, Blowfish, DSA | Fix now |
| `HNDL-CRITICAL` | Key exchange / encryption. Traffic recorded today can be decrypted later (*Harvest Now, Decrypt Later*) | RSA encryption, DH, ECDH, X25519 | Move to hybrid ML-KEM first |
| `QUANTUM-SIGNATURE` | Signatures forgeable with Shor's algorithm, but not retroactively | ECDSA, Ed25519, RSA-PSS | Plan ML-DSA / SLH-DSA |
| `PQC-READY` | NIST post-quantum primitive or hybrid group | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 | Inventory only |

## Use it in GitHub Actions

```yaml
jobs:
  pqc-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write      # for code-scanning alerts
    steps:
      - uses: actions/checkout@v4
      - uses: Nagi77s/Ianus@v1.3.2
        with:
          path: src
          fail-on: broken          # broken | hndl | signature | never
      - uses: actions/upload-artifact@v4
        with:
          name: cbom
          path: ianus-cbom.cdx.json
```

Each finding appears as an alert on the exact line in the **Security** tab and
in pull requests, and the job uploads a CycloneDX CBOM as an artifact.

## What it detects

**Sources** (`.c .h .cc .cpp .cxx .hpp .hh .m .mm` and other C-family
extensions) for:

- OpenSSL legacy APIs (`MD5_Init`, `RSA_public_encrypt`, `ECDSA_sign`, ...)
- OpenSSL 3 EVP: key-type IDs (`EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, ...)`),
  digests and ciphers (`EVP_md5()`, `EVP_des_ede3_cbc()`), and algorithms
  chosen **by name** in string literals: `EVP_MD_fetch(NULL, "SHA1", NULL)`,
  `EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768")`,
  `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")`
- mbedTLS (legacy and PSA Crypto), wolfSSL, libsodium, Apple CommonCrypto,
  liboqs, BSD `MD5Init`/`SHA1Init`, SUPERCOP/NaCl names used by OpenSSH

Comments, string literals, C++ raw strings and digit separators are lexed
properly, so `// MD5_Init()` or `"RSA_new()"` are not reported, and short
names such as `MD5` only count when called (`MD5(...)`, not `enum { MD5 }`).
OpenSSL cipher strings understand negation: `"HIGH:!MD5:!RC4"` disables MD5
and RC4 and is not a finding.

**Binaries** (ELF64, Mach-O 64-bit, Universal/Fat) through their symbol
tables, without `<elf.h>` or `<mach-o/loader.h>`, so a Linux `.so` can be
audited on a Mac and vice versa. By default only **imported** symbols are
reported (the binary *uses* `RSA_public_encrypt`); `--include-exports` also
lists what it *implements*, which is what you want when auditing a crypto
library or a statically linked binary.

## Output formats

| Flag | Format | Use |
|---|---|---|
| *(none)* | `file:line:col` text | Terminals, editors, `grep` |
| `--json` | Flat JSON report | Scripts, dashboards |
| `--cbom` | OWASP CycloneDX 1.6 CBOM | Crypto inventory, compliance, Dependency-Track |
| `--sarif` | SARIF 2.1.0 | GitHub code scanning, IDEs |

CBOM and SARIF output is validated against the official JSON schemas in CI.

## CI exit codes and policy

| Exit | Meaning |
|---|---|
| 0 | No finding at or above the `--fail-on` tier (default `signature`, i.e. any vulnerable finding) |
| 1 | Vulnerable cryptography found |
| 2 | Usage, I/O or detected incomplete scan error |

`--fail-on broken` lets a team block only on classically broken crypto while
it plans the post-quantum migration. PQC-ready findings never fail a build.

### Scan integrity

Exit 2 takes precedence over findings, including with `--fail-on never`.
Oversized candidate files (over 64 MiB), detected I/O errors, and recognized
binaries with unsupported, absent or malformed symbol tables make the scan
incomplete. Other files are still scanned and partial findings are retained.
JSON reports include `summary.scan_complete`; CBOM metadata includes
`ianus:scan-complete`; SARIF sets invocation `executionSuccessful`.

A complete scan only means no such error was detected **within the selected
files and supported analysis**. It is not a guarantee of crypto coverage or
absence of vulnerable crypto. Ignore rules, symlinks inside directories,
unselected file types, stripped static code, unknown APIs and lexer limits
still apply. Always check the process exit status before using a report.

### Compare inventories in CI

The optional Python 3 standard-library helper compares two completed JSON
inventories and gates newly added findings rather than existing debt:

```sh
# Generate both reports with the same Ianus build, options and relative paths.
ianus --json --fail-on never src/ > baseline.json
# After changing the code (or in another checkout with the same relative paths):
ianus --json --fail-on never src/ > current.json
python3 tools/ianus_diff.py baseline.json current.json --fail-on signature
```

The comparison counts occurrences by path, kind, symbol, algorithm, tier and
PQC form, ignoring line/column shifts. A file rename or different scan roots
appear as added/removed findings; a move within one file can be masked by
another removal/addition of the same symbol. It is an inventory delta, not a
proof of code identity. Exit 1 means new policy findings; exit 2 means invalid,
incomplete or version-incompatible reports. Old reports without the
completeness field must be regenerated. See [docs/pilot.md](docs/pilot.md).

### Hybrid or ML-KEM alone

A post-quantum key exchange is tagged with its form: `[hybrid]` for a
classical + ML-KEM combination such as `X25519MLKEM768`, `[standalone]` for
ML-KEM by itself (`MLKEM768`, `ML-KEM-1024`), and `[draft]` for the
pre-standard Kyber names, which are not FIPS 203. The form is separate from
the risk tier, so `--fail-on` behaves as before. `--require-hybrid` makes
ianus also exit 1 when a key exchange names ML-KEM alone, for teams whose
policy asks for a hybrid during the transition. Guidance on this differs
between agencies, so ianus reports the form and leaves the policy to you.

A call such as `crypto_kem_mlkem768_enc()` gets no form: the call alone does
not show whether the library mixes in a classical secret, and guessing would
give false comfort.

### Agility hint

The last line of the text report counts the lookups by name
(`EVP_MD_fetch(ctx, "SHA256", NULL)` and similar) whose algorithm is a
variable or a config value rather than a literal. It is a hint about how
easily the algorithm can be changed, not a measure of it. How it is counted,
what it misses and what it showed on six real projects:
[docs/agility.md](docs/agility.md).

### Ignoring paths

A `.ianusignore` in the working directory (or `--ignore-file FILE`) takes
`.gitignore`-style patterns, matched relative to each scanned root:

```gitignore
third_party/
**/tests/**
*.pb.c
!third_party/our_fork/
```

## Results on real projects

On curl, nginx, OpenSSH, Redis, Git and PostgreSQL (3.5 M lines in total),
ianus runs at about 8.6 M lines/s on one core. 82 % of its findings are
call sites of the algorithm, the rest declarations and macro aliases. That is
a statement about *where* the algorithm appears, not about how many findings
are vulnerabilities: a call to MD5 can be legitimate for a protocol or a
checksum, and deciding that is left to a human. It correctly
picks out OpenSSH's hybrid `mlkem768x25519` key exchange next to the
classical algorithms kept for compatibility. Full write-up, including the
false positives and blind spots: [docs/real-world-scans.md](docs/real-world-scans.md).

## Reference suite

[`tests/corpus/`](tests/corpus) holds files whose every line is labeled with
the findings it must produce: positive cases, negative cases (comments,
strings, enum values, look-alike identifiers) and documented limits, each
checked in CI with `make corpus`. It prints precision and recall for ianus and,
on the same files, for `grep -w`. It is a specification and a regression test
written by the author, so a perfect score on it proves little; the honest
recall figure is the measurement on real projects below.
See [docs/reference-suite.md](docs/reference-suite.md).

## Independent validation

On the NIST Juliet CWE327/328 cases (108 bad and 108 good regions, labeled by
NIST), ianus 1.3.1 as released found 50 % of the bad ones: it had no rule for
Windows `CALG_DES`, `CALG_3DES` and `CALG_SHA1`. After adding them, 100 %,
which is no longer an independent figure. Precision and specificity were 100 %
both times, on a suite that only covers six algorithms through the Windows
API. Details and limits: [docs/validation.md](docs/validation.md).

## How much does it miss?

On the same six projects, 1.3.0 reported 170 operational uses of third-party
crypto APIs and missed 173 more: a recall of about 50 %. Most misses were
constants and setters of libssh2, libcurl, wolfSSL, libsodium-style Ed25519,
OpenSSL's TLS DH/ECDH and legacy ciphers; 1.3.1 added rules for 71 of those
names. Cryptography that a project implements
itself under its own names (Git's SHA-1, OpenSSH's bcrypt) is not found at
all. Method, labels and limits: [docs/recall.md](docs/recall.md).

## Compared with grep and Semgrep

Same 196 symbols, same six projects, one thread each
([full benchmark](docs/benchmarks.md)):

| Tool | Time | Peak memory | What it reports |
|---|---:|---:|---|
| ripgrep | 0.10 s | 6.9 MiB | 642 lines, about half of them in comments and strings |
| grep | 0.40 s | 6.6 MiB | same as ripgrep |
| **ianus** | **0.40 s** | **2.7 MiB** | **326 lines; misses 2 of grep's code lines (a known macro limit)** |
| Semgrep | 49.0 s | 219 MiB | 174 lines; drops real calls in files it cannot fully parse |

ianus is as fast as grep, and its output can be acted on without reading a
line of noise for every real hit. Raw per-run timings and the lines each tool
reported are in [`bench/`](bench); `make bench-check` verifies these figures.

## How it works

```
                    +--> lexer (comments, literals, raw strings, pp-numbers)
 file --> detect ---|        |-- identifier --> rule table (150+ rules)
                    |        '-- dispatch API --> string-literal algorithm names
                    '--> ELF64 / Mach-O / Fat symbol tables --> rule table
                                         |
             findings --> text | JSON | CycloneDX 1.6 | SARIF 2.1.0
```

- **One pass, zero copies.** The lexer walks each buffer once using
  `(pointer, length)` slices. No regex, no AST, no allocation per token, and it
  never relies on a NUL terminator, so binary junk in a "source" file is safe.
- **Hostile input is the default assumption.** Every offset read from a binary
  is range-checked before use, lookahead is bounded, and the whole parser is
  fuzzed with libFuzzer under ASan and UBSan in CI.
- **Portable C99 + POSIX.1-2008.** Builds warning-free with `-Wall -Wextra
  -Wconversion -pedantic -Werror` on GCC and Clang, Linux and macOS.
- **Small modules, commented for the reader.** About 2,500 lines in nine
  files, each opening with a comment on the choices behind it. Start from
  [`src/ianus.h`](src/ianus.h).

## Limitations

ianus is a fast lexical scanner, not a data-flow analyser. It will miss an
algorithm that is chosen through a variable or a config file (it counts
those lookups, see the agility hint, but cannot say which algorithm they
pick), home-grown
implementations with unusual names, and names assembled with macro token
pasting. It reports where an algorithm is *referenced*; deciding whether a
given SHA-1 is security-relevant (an HMAC, a cache key, a protocol
requirement) remains a human call. It is meant to give you the map, fast and
in CI, not to replace a review.

## Development

```sh
make test      # unit tests under ASan + UBSan
make e2e       # CLI end-to-end tests
make fuzz && ./fuzz_ianus -max_total_time=60 examples   # clang + libFuzzer
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for adding detection rules and
[CHANGELOG.md](CHANGELOG.md) for release notes.

## License

GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE).
