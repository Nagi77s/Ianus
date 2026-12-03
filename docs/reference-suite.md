# Reference suite

`tests/corpus/` is a small set of C files in which every line is labeled with
what ianus must report on it. `make corpus` (also run in CI) checks all of
them and prints precision and recall.

## What is in it

| File | Purpose |
|---|---|
| `positive.c` | Calls and constants of OpenSSL, Mbed TLS, libsodium-style, libssh2 and post-quantum APIs that must be found |
| `dispatch.c` | Algorithm names passed as strings: found, ignored (`SHA256`, disabled `!MD5` in a cipher list) and multi-line cases |
| `negative.c` | Comments, strings, enum values, char literals, look-alike identifiers and bare mentions: nothing may be reported |
| `known_limits.c` | Documented limits: a preprocessor `#if 0` block (reported, not a use), an algorithm chosen by a variable, an own implementation under its own name, token pasting (all missed) |

Labels are trailing comments: `/* expect: SYM */` on a line that must produce
exactly those findings, `known-miss` and `known-fp` for the limits. Any line
without a label must produce no finding. The runner strips the labels before
scanning, so a symbol that appears only in a label cannot count as detected.
The limits are checked too: if one stops happening, the suite fails until the
label is updated, so the documentation of the limits cannot drift from the
tool.

## What it shows

```text
ianus, per symbol:  TP 32  FP 0  FN 0   precision 1.00  recall 1.00

| Tool | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| ianus | 31 | 0 | 0 | 1.00 | 1.00 |
| grep -w | 25 | 9 | 6 | 0.74 | 0.81 |
```

grep, given the same symbols, reports the comments, strings and enum values in
`negative.c`, and cannot see the algorithm names inside `dispatch.c` strings
unless they happen to be a symbol itself.

## What it does not show

It is a specification and a regression test, **not an independent
validation**. I wrote the cases knowing what ianus does, so 1.00 means the
behavior is the one described, not that the tool finds everything. The
measurement of what ianus misses on real code, with hand labels, is in
[recall.md](recall.md): about 50 %.

Adding a case is the way to report a bug: write the file with its labels; if
ianus disagrees, the suite fails and shows the line.
