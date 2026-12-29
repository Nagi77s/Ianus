# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Report scan completeness in text, JSON, CycloneDX and SARIF.
- Optional Python 3 inventory delta CLI (`tools/ianus_diff.py`): compare
  complete reports and gate new findings without counting line shifts.
- First-user pilot evaluation guide and regression tests.

### Fixed
- Detected oversized inputs, incomplete recognized binary symbol scans and
  explicit nonregular paths now return exit 2 rather than looking clean.
- Preserve partial findings and count only successfully scanned files.
- Detect short reads, directory read failures and report write failures;
  avoid blocking on a FIFO swapped in for a file and reject final-component
  symlink races for recursive file opens.
- Pass Action scan paths as literal arguments after `--` rather than expanding
  globs or interpreting path names as CLI options.

## [1.3.2] - 2026-12-03

### Added
- Reference suite (`tests/corpus/`, `make corpus`, run in CI): labeled
  positive, negative and known-limit cases with expected findings, precision
  and recall for ianus and for `grep -w` on the same files.
- Independent validation on NIST Juliet CWE327/328 (`bench/validation/juliet.py`,
  docs/validation.md): precision, recall and specificity measured separately.
- Rules `CALG_DES`, `CALG_3DES`, `CALG_SHA`, `CALG_SHA1` (Windows CryptoAPI),
  found missing by that validation (recall 50 % before, 100 % after; the second
  figure is not independent).
- Benchmark rerun on the current 196 symbols with raw per-run timings and the
  lines each tool reported in `bench/raw/`; `bench/analyze.py` derives the
  comparison and `bench/check_docs.py` fails when README/docs drift from it.

### Changed
- README and real-world report say that the 82 % is a share of call sites,
  not of vulnerabilities.

## [1.3.1] - 2026-12-03

### Added
- Recall measurement on six real projects ([docs/recall.md](docs/recall.md),
  `bench/recall/`): 50 % of operational third-party uses were reported.
- Rules for 71 names that measurement showed missing: OpenSSL TLS
  `SSL_CTX_set_tmp_dh` / `set_dh_auto` / `set_ecdh_auto` / `set_tmp_ecdh`,
  EC and RSA key-generation parameters, `EVP_des_ede3_ecb`, `EVP_bf_*`,
  `EVP_cast5_*`, `DES_crypt`, `NID_sha1`, CommonCrypto SHA-1, Mbed TLS PK/PSA
  constants, GnuTLS PKCS#12 ciphers, libssh2 and libcurl host key types and
  MD5 fingerprints, libsodium-style, wolfSSL and nettle Ed25519, wolfSSL and
  CommonCrypto MD5, Windows `CALG_*`.

## [1.3.0] - 2026-12-03

### Added
- Key exchange form for post-quantum findings: `[hybrid]`, `[standalone]` or
  `[draft]`, in text, JSON (`pq_form`) and SARIF (`pqForm`). Not a risk tier,
  so `--fail-on` is unchanged.
- `--require-hybrid`: also exit 1 when a key exchange names ML-KEM alone.
- Names for OpenSSL 3.5 standalone groups (`MLKEM512`, `MLKEM768`,
  `MLKEM1024`) and the pre-standard `X25519Kyber768Draft00` and
  `SecP256r1Kyber768Draft00`.
- Agility hint: how many lookups of an algorithm by name take a value chosen
  at run time, in the text summary, JSON (`summary.agility`), SARIF run
  properties and CBOM metadata. Heuristic; see docs/agility.md.

### Changed
- `MLKEM768` and the other dash-less ML-KEM names are now detected; before,
  only the dashed forms such as `ML-KEM-768` were.
- JSON `summary` has a new `agility` object.

## [1.2.1] - 2026-12-02

### Changed
- Source reorganized into small modules with one shared header
  (`src/ianus.h`): util, rules, lexer, binary, ignore, report, walk and the
  command line. Implementation no longer lives in headers, the
  `IANUS_NO_MAIN` / `IANUS_LEXER_ONLY` / `IANUS_TESTING` build flags are
  gone (tests and fuzzer link the same modules as the program), scan state
  is passed explicitly instead of through globals, names are consistent, and
  comments explain the reasons behind each choice. Output is byte-identical
  to 1.2.0.

## [1.2.0] - 2026-11-30

### Changed
- Symbol lookup uses a static open-addressing hash table instead of a
  linear scan of the rule tables: scans are 1.9× faster (6.9 M lines/s, on
  par with GNU grep) with byte-identical output.

### Added
- Reproducible benchmark against grep, ripgrep and Semgrep
  ([docs/benchmarks.md](docs/benchmarks.md), `bench/`).

## [1.1.1] - 2026-11-30

### Fixed
- GitHub Action description shortened to the Marketplace limit of 125
  characters, so the action can be listed.

## [1.1.0] - 2026-11-30

### Added
- `--sarif`: SARIF 2.1.0 output for GitHub code scanning, one rule per risk
  tier with `security-severity` so alerts are ranked correctly.
- Reusable GitHub Action (`uses: Nagi77s/Ianus@v1.1.0`) that uploads SARIF and
  writes a CycloneDX CBOM.
- `--fail-on broken|hndl|signature|never` to choose which tier fails CI.
- `--include-exports` to also report crypto symbols a binary defines.
- `-q/--quiet` to drop the summary line in text mode.
- OpenSSL 3 key-type IDs (`EVP_PKEY_RSA`, `EVP_PKEY_EC`, `EVP_PKEY_ED25519`,
  ...) and `EVP_RSA_gen`/`EVP_EC_gen`, the usual way OpenSSL 3 code selects
  an asymmetric algorithm.
- More rules: mbedTLS PSA Crypto algorithm IDs, Apple CommonCrypto cipher
  constants, BSD `MD5Init`/`SHA1Init`, SUPERCOP-style `crypto_kem_mlkem768_*`
  and `crypto_sign_ed25519` (OpenSSH), `EVP_md4`, `EVP_des_ecb`, `EVP_bf_cbc`.
- C++ and Objective-C files (`.cc .cpp .cxx .hpp .hh .m .mm` ...) are picked
  up when walking directories.
- `"kind"` field in JSON output (`source`, `binary-import`, `binary-export`).
- End-to-end CLI test suite (`make e2e`), CBOM/SARIF schema validation and a
  60-second libFuzzer run in CI, GCC and Clang build matrix.
- [Real-world scan report](docs/real-world-scans.md) on curl, nginx,
  OpenSSH, Redis, Git and PostgreSQL.

### Changed
- Binary scanning reports only **imported** (undefined) symbols by default.
  Scanning `libcrypto.so` no longer lists every algorithm it implements.
- Binary findings print as `file: imports SYMBOL` instead of `file:0:0:`.
- CBOM occurrences use the CycloneDX `symbol` field; binary occurrences are
  tagged `binary-import` / `binary-export` in `additionalContext`.
- DSA is classified `BROKEN-CLASSIC` consistently (withdrawn in FIPS 186-5).
- `.ianusignore` patterns containing `/` are matched relative to the scanned
  root, so they also work when the root is an absolute path.
- Versioned shared objects (`libfoo.so.3`) and `.o` files are recognised.
- Makefile uses `$(CC)` instead of hard-coding clang.

### Fixed
- C++14 digit separators (`1'000'000`) were lexed as character literals and
  could hide the code that followed.
- C++11 raw strings (`R"(...)"`) containing quotes could end the literal early.

## [1.0.0] - 2026-11-30

- CycloneDX 1.6 CBOM output, `.ianusignore`, man page and `make install`.

## [0.3.0] - 2026-11-30

- Rules for mbedTLS, wolfSSL, libsodium and liboqs; detection of algorithms
  passed by name to OpenSSL EVP / TLS APIs; `PQC-READY` tier.

## [0.2.0] - 2026-11-30

- ELF64, Mach-O 64-bit and Universal binary symbol scanning.

## [0.1.0] - 2026-11-30

- First release: zero-copy C lexer, three risk tiers, text and JSON output.
