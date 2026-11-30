# ianus

Zero-dependency C99 Post-Quantum Cryptography (PQC) and Cryptographic Bill of Materials (CBOM) scanner.

`ianus` traverses C/C++ codebases, strips syntactic noise (comments, string/char literals, preprocessor line-splicing) via a length-bounded zero-copy lexer, and classifies vulnerable cryptographic primitives by real-world migration urgency.

## Risk Classification

- **BROKEN-CLASSIC**: Broken today against classical attacks (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `DSA`). Immediate remediation required.
- **HNDL-CRITICAL**: Vulnerable to *Harvest Now, Decrypt Later* passive interception (`RSA` encryption/key-gen, `DH`, `ECDH`, `ECC`). Migrate confidentiality to hybrid ML-KEM (`X25519MLKEM768` / OpenSSL 3.5+ `EVP_*`).
- **QUANTUM-SIGNATURE**: Digital signatures vulnerable to future Shor attacks (`RSA_sign`, `ECDSA_*`). Migrate to FIPS 204 `ML-DSA` after confidentiality is secured.

## Build & Test

Requires a C99 compiler (`clang` or `gcc`) and `make`:

```sh
# Build release binary
make

# Build with AddressSanitizer + UBSan and run unit tests
make test

# Human-readable report
./ianus ./src

# Structured JSON (CBOM) output for CI/CD pipelines or downstream tools
./ianus --json ./examples

cat << 'EOF' > README.md
# ianus

Zero-dependency C99 Post-Quantum Cryptography (PQC) and Cryptographic Bill of Materials (CBOM) scanner.

`ianus` traverses C/C++ codebases, strips syntactic noise (comments, string/char literals, preprocessor line-splicing) via a length-bounded zero-copy lexer, and classifies vulnerable cryptographic primitives by real-world migration urgency.

## Risk Classification

- **BROKEN-CLASSIC**: Broken today against classical attacks (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, `DSA`). Immediate remediation required.
- **HNDL-CRITICAL**: Vulnerable to *Harvest Now, Decrypt Later* passive interception (`RSA` encryption/key-gen, `DH`, `ECDH`, `ECC`). Migrate confidentiality to hybrid ML-KEM (`X25519MLKEM768` / OpenSSL 3.5+ `EVP_*`).
- **QUANTUM-SIGNATURE**: Digital signatures vulnerable to future Shor attacks (`RSA_sign`, `ECDSA_*`). Migrate to FIPS 204 `ML-DSA` after confidentiality is secured.

## Build & Test

Requires a C99 compiler (`clang` or `gcc`) and `make`:

```sh
# Build release binary
make

# Build with AddressSanitizer + UBSan and run unit tests
make test
```

## Usage

```sh
# Human-readable report
./ianus ./src

# Structured JSON (CBOM) output for CI/CD pipelines or downstream tools
./ianus --json ./examples
```

### Exit Codes
- `0`: Clean (no vulnerable primitives found)
- `1`: Vulnerable primitives detected
- `2`: I/O or usage error

## Architecture & Safety
- **Zero external dependencies**: Pure C99 + POSIX.1-2008 (`stat`, `lstat`, `fstat`, `opendir`).
- **Fuzz-ready lexer**: Operates on `(buf, len)` slices without NUL-termination assumptions (`fuzz/fuzz_ianus.c` included for `libFuzzer`).
- **Filesystem hardening**: Uses `fstat()` on open descriptors (prevents TOCTOU), enforces a 64 MiB file cap and recursion depth limit, and skips circular symlinks via `lstat()`.

## Roadmap
- [x] **v0.1**: Zero-copy C/H source scanner, 3-tier risk taxonomy, JSON CBOM output, unit tests & libFuzzer harness.
- [ ] **v0.2**: Compiled binary symbol inspection (Mach-O & ELF) in pure C99.
- [ ] **v0.3**: Context-aware parameter auditing (key sizes, weak curves) & OpenSSL 3.5+ `EVP_*` patch templates.
- [ ] **v0.4**: UNIX-pipe AI remediation companion gated by deterministic `clang` + ASan/UBSan verification.

## License
GNU Affero General Public License v3.0 (AGPL-3.0).
