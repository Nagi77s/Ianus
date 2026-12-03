# The agility hint

ianus 1.3.0 ends its text report with a line like

```text
agility (heuristic): 3 of 9 algorithm lookups by name take a value chosen at run time
```

This page says exactly what is counted, what is not, and what it showed on
six real projects. It is a hint about crypto-agility, not a measure of it.

## What is counted

Some APIs take the algorithm as an argument: `EVP_MD_fetch(ctx, "SHA256", NULL)`,
`SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768")`, `EVP_get_digestbyname(name)`.
For every call to one of the dispatch APIs ianus knows (the table in
`src/rules.c`, with the position of the algorithm argument), it looks at that
argument only:

| The argument holds | Counted as |
|---|---|
| a string literal, anywhere inside it (`"SHA256"`, `c ? "A" : "B"`) | fixed |
| only ALL_CAPS identifiers (`OSSL_DIGEST_NAME_SHA2_256`, `NULL`) | fixed |
| any other identifier (`name`, `cfg->hash`, `pick(cfg)`) | selectable |
| nothing readable (a number, a missing argument, a cut-off call) | not counted |

The line reports `selectable` out of `fixed + selectable`. With no lookup at
all it is not printed, because a ratio of 0 over 0 would be an invented number.

## What is not counted

- **Functions whose name is the algorithm** (`MD5_Init`, `EVP_sha256()`). The
  scanner only knows the vulnerable ones, so a ratio including them would
  look at half the code and flatter it.
- **Binaries.** An imported symbol does not show how the call chose its
  algorithm.
- **Wrappers you define yourself.** `my_hash(name)` calling `EVP_MD_fetch`
  is seen at the `EVP_MD_fetch` call, not at the wrapper.

## Known limits

- A variable can hold a constant, so "selectable" is an upper bound on what
  can really change.
- A constant spelled in lowercase (`SN_sha256`) looks like a variable.
- A macro body counts as a call. `#define set_groups(c, l) SSL_CTX_set1_groups_list((c), (l))`
  adds one selectable lookup, as does each real call.
- The scan stops after 1024 bytes from the function name; a longer argument
  list is not counted.

## What it showed

Run on the same six projects as the [benchmark](benchmarks.md):

| Project | Lookups by name | Selectable |
|---|---|---|
| curl | 4 | 4 |
| nginx | 2 | 2 |
| PostgreSQL | 6 | 6 |
| Redis | 6 | 6 |
| Git | 0 | not printed |
| OpenSSH | 0 | not printed |

Every lookup by name in these projects takes a value held in a variable:
cipher lists, TLS groups and digest names. I read each of the 18 calls to
check what they are: four of Redis's six are the bodies of macros, the
other two are real calls. Git and OpenSSH have no lookup by name that ianus knows, so
the hint says nothing about them. It also says nothing about the many places
where these projects fix an algorithm in a function name, which it does not
look at.

So the useful reading is narrow: *where a program asks the library for an
algorithm by name, does the name come from outside the code?* Not
"is this program crypto-agile".
