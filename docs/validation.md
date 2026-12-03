# Independent validation (NIST Juliet)

The reference suite in `tests/corpus` was written by me, so it only shows that
ianus does what I meant. This page uses data I did not write or label: the
NIST Juliet Test Suite for C/C++ 1.3 (SARD). Each Juliet file holds one `_bad`
function (a real instance of the weakness) and one or more `good` functions
(the corrected version of the same code). NIST's markers `#ifndef OMITBAD` and
`#ifndef OMITGOOD` are the labels; the script reads them mechanically.

Scope: CWE327 (broken algorithm) and CWE328 (weak hash). 108 files, 108 bad and
108 good regions. CWE321 (hard-coded key) is a different property that ianus
does not claim, so it is not scanned.

Run it yourself:

    git clone --depth 1 https://github.com/arichardson/juliet-test-suite-c /tmp/juliet
    python3 bench/validation/juliet.py ./ianus /tmp/juliet/testcases --csv out.csv

The commit measured is `f88433e3443648a17671398797a04ea1f8e1a274`. Per-region
raw results are in `bench/validation/raw/`.

## Metrics

Unit: one region. Recall is bad regions with at least one finding over all bad
regions. Precision is flagged bad regions over all flagged regions. Specificity
is good regions with no finding over all good regions. They are reported
separately because they fail separately.

## Results

| Version | Recall | Precision | Specificity |
|---|---:|---:|---:|
| ianus 1.3.1 (as released) | 54/108 = 50.0% | 54/54 = 100% | 108/108 = 100% |
| current (4 rules added) | 108/108 = 100% | 108/108 = 100% | 108/108 = 100% |

The first run found a real gap: Windows CryptoAPI `CALG_DES`, `CALG_3DES` and
`CALG_SHA1` had no rule, so DES, 3DES and SHA-1 cases were missed entirely
(0 of 54). I added `CALG_DES`, `CALG_3DES`, `CALG_SHA` and `CALG_SHA1` and
re-ran. The 100% in the second row is therefore **not independent**: those
rules were written after seeing the failures. The honest figure for ianus as
released is the first row.

## What this does not show

- Juliet CWE327/328 here is only six algorithms (DES, 3DES, RC5, MD2, MD5, SHA-1),
  all through Windows CryptoAPI (`w32`). No OpenSSL, no RSA, no ECC. The
  quantum-vulnerable tiers (HNDL, signatures) are not exercised at all.
- The good variants use AES and SHA-256, which ianus never flags, so 100%
  specificity is the easy case. It says nothing about precision on real code,
  which is measured separately in `docs/recall.md` and the reference suite.
- The 50% to 100% jump comes from four constants. It shows how much one
  missing rule family can cost, not a general accuracy.
