# Contributing

Bug reports, false positives and false negatives are the most useful
contributions: please include the smallest snippet (or binary) that
reproduces the problem and the output you expected.

## Building and testing

```sh
make test      # unit tests, ASan + UBSan (use `make test-nosan` if your
               # toolchain lacks the sanitizer runtimes)
make e2e       # CLI tests
make fuzz      # libFuzzer harness, needs clang
```

Code must stay C99 + POSIX.1-2008 with no external dependencies, and build
cleanly with `-Wall -Wextra -Wshadow -Wconversion -pedantic -Werror` on both
GCC and Clang.

## Adding a detection rule

1. **Function or constant names** go in the `rules[]` table in
   `src/ianus.c`:

   ```c
   RULE("EVP_PKEY_RSA", "RSA", RISK_HNDL_CRITICAL, 0, "migration hint"),
   ```

   The fourth argument is `requireCall`: set it to 1 for short names that are
   also common identifiers (`MD5`, `RC4`) so they only match when followed by
   `(`.

2. **Algorithms passed as strings** need two things in
   `src/ianus_dispatch.h`: the API in `dispatchApis[]` (if it is new) and the
   algorithm name in `stringRules[]`. Put more specific names before the
   generic prefixes they contain (`"ML-DSA"` before `"DSA"`).

3. **New algorithm names** also need an entry in `cbomAlgoTable[]`
   (`src/ianus_cbom.h`) with its CycloneDX primitive and, only if a single
   well-known one exists, its OID.

4. Add a test in `tests/test_ianus.c` that shows the rule firing *and* a case
   where it must not fire.

## Commit messages

Short imperative subject with a scope, e.g. `feat(rules): add PSA ECDH`,
`fix(lexer): handle u8R raw strings`.
