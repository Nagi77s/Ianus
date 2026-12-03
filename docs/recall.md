# How much does ianus miss?

The [benchmark](benchmarks.md) shows ianus finds every code match that grep
finds for the same symbols. That says nothing about the uses of cryptography
whose names are **not** in the rule table. This page measures that, on the
same six projects (curl, Git, nginx, OpenSSH, PostgreSQL, Redis), and says
how far the measurement can be trusted.

## Method

1. **Candidates, independent of ianus.** `bench/recall/candidates.py` has its
   own small C tokenizer (comments and strings removed). It splits every
   identifier into words and keeps those containing an algorithm word (`md5`,
   `sha1`, `des`, `rsa`, `dsa`, `dh`, `ecdh`, `ecdsa`, `x25519`, ...). That
   gives 17,422 occurrences of 2,160 distinct names. A first version of the
   tokenizer split `md5` and `ed25519` into letters and digits and missed
   them; the numbers below are from the corrected run.
2. **Compare with ianus 1.3.0.** A candidate counts as seen if ianus reported
   a finding with that symbol on that line: 129 sites. The other 2,124
   distinct names are unmatched. (ianus reported 170 findings in all; the
   rest are on names without an algorithm word, such as `EC_KEY_new`.)
3. **Label by hand.** Each unmatched name was read and put in one class:
   *operational* (a third-party library call or constant that computes with,
   or selects, a broken or quantum-vulnerable algorithm), *key handling*
   (free, getters, parsing, size constants), *own implementation* (a name the
   project itself defines, such as Git's `SHA1DCFinal`), *post-quantum API*, or
   *not a use* (types, struct fields, vendor header definitions, unrelated
   words such as PostgreSQL's `dsa_area`, "dynamic shared area").

Names with a third-party library prefix (`RSA_`, `EVP_`, `SSL_`, `mbedtls_`,
`gnutls_`, `libssh2_`, `CURL`, `wc_`, `CC_`, `CALG_`, ...) were all labeled.
The rest were labeled from a random sample of 200 (seed 20261203).

## Result

**Operational uses of third-party APIs.** ianus 1.3.0 reported 170 sites and
missed 173 more, in 81 distinct names (list in
[`bench/recall/missed_operational.csv`](../bench/recall/missed_operational.csv)).
That is a recall of **170 / (170 + 173) = 50 %** on this population.

| Where the misses were | Sites |
|---|---:|
| libssh2 and libcurl constants: host key types, MD5 fingerprints, HTTP signature algorithm | 63 |
| Ed25519 and X25519 through libsodium-style names, wolfSSL and nettle | 31 |
| Legacy ciphers and hashes (`DES_crypt`, `EVP_bf_*`, `NID_sha1`, `NID_md5`, CommonCrypto, wolfSSL MD5) | 31 |
| OpenSSL TLS DH and ECDH setters and options (`SSL_CTX_set_tmp_dh`, `SSL_CTX_set_ecdh_auto`, ...) | 17 |
| Windows CryptoAPI and CNG constants (`CALG_*`, `BCRYPT_MD5_ALGORITHM`) | 10 |
| Mbed TLS / PSA constants | 6 |
| EC and RSA key-generation parameters | 6 |
| GnuTLS PKCS#12 ciphers | 4 |
| DH parameter checks | 2 |
| *Total* | *173* |

The TLS DH and ECDH setters are the expensive ones: they are key exchange,
the "harvest now, decrypt later" tier.

**Random sample of the unmatched names** (200 of 2,124):

| Class | Names | Share |
|---|---:|---:|
| Not a use | 170 | 85 % |
| Own implementation of an algorithm | 16 | 8 % |
| Operational third-party use | 10 | 5 % |
| Post-quantum API (Cloudflare libcrux ML-DSA in OpenSSH) | 2 | 1 % |
| Key handling | 2 | 1 % |

The 10 operational names in the sample are all names already on the list
above, which is the check I wanted: 5 % of 2,124 is about 106 names, with a
wide margin of error, against the 81 found by labeling every name with a
library prefix. The two numbers agree.

Most unmatched names are noise, which is why an algorithm word in an
identifier is not a good detector by itself. The class that matters for the
limits of the tool is **own implementations**: Git's SHA-1 code, OpenSSH's
bcrypt and its bundled MD5 and SHA-1, pgcrypto's PGP functions. They are real
SHA-1, Blowfish or RSA, under names ianus cannot know. ianus reports uses of
known APIs; it does not find cryptography a project wrote itself.

## What changed because of it

Version 1.3.1 added rules for 71 of the missed names (list in the
CHANGELOG). Re-running on the same data, 157 of the 173 missed sites are now
reported (170 to 327 findings in total; 331 in 1.3.2, with the four Windows `CALG_*` rules from the [Juliet validation](validation.md) are added). **That second number is not a
recall figure**: the data that exposed the gaps is the data used to check the
fix. The 50 % is the honest one. Sixteen sites were left out on purpose:
option flags that no longer do anything (`SSL_OP_SINGLE_DH_USE`), parameter
checks (`DH_check`), curl's macro aliases of DES functions, the SSH-1 `RSA1`
key type constants and a `free` function.

## Limits of this measurement

- **One labeler, and not an independent one.** I (Claude) wrote parts of
  ianus and labeled these names. The CSV is there so that someone else can
  check it; a different reader would probably draw some lines elsewhere,
  mainly between "operational" and "key handling".
- **Six C projects.** Other languages and other libraries will behave
  differently. Names with no algorithm word and no known library prefix were
  not looked at.
- **The denominator is partly circular.** Operational misses were found by
  looking for names ianus lacks, so a miss in a name nobody thought to look
  for is not counted. 50 % is, if anything, an upper estimate for this
  population.
- Vendor header definitions (for example PKCS#11 `CKM_*` constants) were
  counted as definitions, not uses.

Reproduce: `python3 bench/recall/candidates.py <projects-dir>` writes
`cands.json`; compare it with `ianus --json` as described above.
