# ianus

Zero-dependency C99 static & binary scanner that detects classical and quantum-vulnerable cryptographic primitives in C/C++ codebases and compiled binaries (ELF64, Mach-O 64-bit, Universal Fat), outputting human-readable reports or JSON CBOMs.

## Features

- **Zero external dependencies:** Pure C99 + POSIX.1-2008. Compiles cleanly with `-Wall -Wextra -Werror -pedantic`.
- **Dual Source & Binary Inspection:**
  - **Source mode (`.c`, `.h`):** Zero-copy lexer that strips C comments, string/character literals, and backslash-newline splices before matching cryptographic APIs.
  - **Binary mode (`.so`, `.dylib`, executables, object files):** Endian-explicit, bounds-checked **ELF64** (`.dynsym` / `.symtab`) and **Mach-O 64-bit / Universal Fat** (`LC_SYMTAB`) symbol parsers written without `<elf.h>` or `<mach-o/loader.h>` — capable of cross-scanning Linux binaries on macOS and vice versa.
- **Three-tier risk classification:**
  - `broken-classic`: Broken hashes/ciphers (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, Apple `CC_MD5`/`CC_SHA1`) requiring immediate remediation.
  - `hndl-critical`: Key exchange / public-key encryption (`RSA`, `DH`, `ECDH`) vulnerable to *Harvest Now, Decrypt Later* attacks (migrate to hybrid `ML-KEM`).
  - `quantum-signature`: Digital signatures (`ECDSA`, `Ed25519`, `DSA`) vulnerable to Shor's algorithm (migrate to `ML-DSA` / `SLH-DSA`).
- **CI/CD ready:** Returns exit code `0` when clean, `1` when vulnerable primitives are found, and `2` on usage or I/O errors.

## Build & Test

```sh
make
make test
```

## Usage

```sh
# Scan source directories, shared libraries, or compiled executables
./ianus path/to/src path/to/binary

# Emit a JSON Cryptographic Bill of Materials (CBOM)
./ianus --json path/to/project > cbom.json
```

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See `LICENSE`.
