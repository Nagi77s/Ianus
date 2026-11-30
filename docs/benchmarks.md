# Benchmarks: ianus vs grep, ripgrep and Semgrep

The question an engineer asks first is "why not just grep?", and the second is
"why not Semgrep?". This page answers both with measurements on the six
projects from the [real-world report](real-world-scans.md): curl, nginx,
OpenSSH, Redis, Git and PostgreSQL, 3.5 million lines of C in total.

**Summary.** grep and ripgrep are 2–7× faster than ianus, but about two thirds
of what they report is noise (comments, log messages, enum values). Semgrep
understands code structure, but it is ~50× slower, uses ~70× more memory, and
loses findings in files it cannot fully parse, including five real `EVP_sha1()`
calls in nginx. ianus sits in between: lexer-level precision at grep-like
cost, with the smallest memory footprint of the four.

## Setup

- All four tools look for the **same 121 symbols**: the identifier rules
  compiled into ianus (`src/ianus.c`). grep and ripgrep use them as one
  whole-word alternation; Semgrep gets one generated rule
  ([`bench/semgrep-equivalent.yml`](../bench/semgrep-equivalent.yml)) with
  `NAME(...)` for functions and `NAME` for constants such as `EVP_PKEY_RSA`.
  ianus's string-literal checks (`EVP_MD_fetch(NULL, "MD5", ...)`) are on top
  of this and are not compared here.
- One thread for every tool (`rg -j1`, `semgrep --jobs 1`; grep and ianus are
  single-threaded), so the numbers compare the work each tool does.
- Warm page cache: one discarded run, then the median of 5 runs (3 for
  Semgrep). Peak memory is measured with [`bench/rss.c`](../bench/rss.c),
  which forks each tool from a tiny process so it does not inherit Python's
  memory high-water mark.
- Semgrep runs offline with its version check disabled. With the check left
  on, an unreachable network made every Semgrep run about 100 s longer; those
  numbers were discarded.
- Machine: 2 vCPU Intel Xeon @ 2.1 GHz, Linux. Versions: ianus 1.1.1,
  GNU grep, ripgrep 15.1.0, Semgrep 1.187.0. Run on 2026-11-30.

## Speed and memory

| Tool | Total time, 6 projects | Throughput | Peak memory | Lines reported |
|---|---:|---:|---:|---:|
| ripgrep | 0.13 s | 26 M lines/s | 6.5–6.7 MiB | 480 |
| grep | 0.47 s | 7.4 M lines/s | 3.7–4.3 MiB | 480 |
| **ianus** | **0.95 s** | **3.7 M lines/s** | **1.9–2.7 MiB** | **170** |
| Semgrep | 47.1 s | 0.07 M lines/s | 141–218 MiB | 97 |

Per project (median seconds):

| Project | LOC | ianus | grep | ripgrep | Semgrep |
|---|---:|---:|---:|---:|---:|
| curl | 304 k | 0.13 | 0.05 | 0.02 | 6.8 |
| nginx | 259 k | 0.07 | 0.03 | 0.01 | 4.8 |
| OpenSSH | 205 k | 0.06 | 0.03 | 0.01 | 7.3 |
| Redis | 433 k | 0.14 | 0.07 | 0.02 | 7.4 |
| Git | 448 k | 0.15 | 0.06 | 0.02 | 12.6 |
| PostgreSQL | 1 816 k | 0.40 | 0.23 | 0.05 | 8.4 |

ripgrep and grep win on raw speed: they search bytes with highly optimised
multi-pattern matchers, while ianus lexes every character to know whether it
is in code, a comment or a string. A profile of the PostgreSQL scan puts 90 %
of the time in the lexer loop, where each identifier is looked up in a linear
rule table, so there is room to close part of the gap.

## Precision: what grep reports that ianus does not

grep matched the 121 symbols 491 times (counting every occurrence). 172 of
those are on lines ianus also reports. Each of the other 319 was classified
with an independent lexer and spot-checked by hand:

| Where the match is | Occurrences | Share of grep's matches |
|---|---:|---:|
| Code that ianus also reports | 172 | 35 % |
| Comments (`/* RFC2831 DIGEST-MD5 authentication */`) | 215 | 44 % |
| String literals (`infof(data, "SSH MD5 fingerprint: %s", ...)`) | 100 | 20 % |
| Short names not called (`CS_ENTRY(..., NULL, MD5, ...)`) | 4 | 1 % |
| **Code that ianus misses** | **0** | **0 %** |

So for these symbols, grep finds nothing ianus misses, and two out of three
grep hits are noise a reviewer would have to read and discard.

## Semgrep: structure-aware, but slower and blind where parsing fails

Semgrep reported 97 lines; 95 of them are also in ianus's 170. The 75 lines
only ianus reports break down as:

| Reason Semgrep did not report it | Lines |
|---|---:|
| Code in a file Semgrep could only partially parse (macro-heavy C) | 14 |
| `#define` aliases and other preprocessor lines | 14 |
| `case EVP_PKEY_RSA:` labels | 9 |
| Other: function pointers to `MD5Init`/`SHA1Init`, definitions, declarations | 38 |

The first row matters most: these are real call sites, for example five
`EVP_sha1()` calls in `nginx/src/event/ngx_event_openssl.c` and the
`EVP_sha1()` in curl's OCSP code. Semgrep's C parser gives up on parts of
these files, and the findings silently disappear. A lexer does not need the
code to parse.

The two lines only Semgrep reports are in curl's TLS cipher-suite table,
`CS_ENTRY(0x0001, TLS,RSA,WITH,NULL,MD5,,,)`, where `MD5` appears as a macro
argument. ianus deliberately counts the short name `MD5` only when it is
called, to avoid flagging enum values, so this is a known ianus miss of the
same kind as the token-pasting limitation in the README.

Semgrep is a far more general tool (data flow, taint tracking, many
languages), and a hand-written rule set could be tuned further. The point is
narrower: for a fast crypto inventory of C code in CI, it is ~50× slower than
ianus and, on real projects, less complete.

## Reproduce

```sh
make && cc -O2 bench/rss.c -o bench/rss
mkdir -p /tmp/projects && cd /tmp/projects
for r in curl/curl nginx/nginx openssh/openssh-portable redis/redis git/git postgres/postgres; do
  git clone --depth 1 https://github.com/$r.git
done
cd - && python3 bench/bench.py /tmp/projects 5     # writes bench/results.json
```

Raw numbers from the run above: [`bench/results.json`](../bench/results.json).
