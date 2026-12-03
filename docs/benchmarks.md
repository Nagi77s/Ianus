# Benchmarks: ianus vs grep, ripgrep and Semgrep

The question an engineer asks first is "why not just grep?", and the second is
"why not Semgrep?". This page answers both with measurements on the six
projects from the [real-world report](real-world-scans.md): curl, nginx,
OpenSSH, Redis, Git and PostgreSQL, 3.5 million lines of C in total.

**Summary.** ianus runs as fast as GNU grep (0.40 s for all six projects, both)
while reporting about half as many lines, because about half of what grep
reports is noise (comments, log messages, string literals) and grep finds
essentially nothing in code that ianus misses (two lines, both a known and
documented limit). ripgrep is about 4× faster than both, with the same noise.
Semgrep understands code structure, but it is ~120× slower, uses ~80× more
memory, and loses findings in files it cannot fully parse, including five real
`EVP_sha1()` calls in nginx. ianus has the smallest memory footprint of the
four.

Every number on this page is derived from [`bench/results.json`](../bench/results.json)
(timings of every run) and [`bench/raw/`](../bench/raw) (the lines each tool
reported), by [`bench/bench.py`](../bench/bench.py) and
[`bench/analyze.py`](../bench/analyze.py). `bench/check_docs.py` fails if a
headline figure in the README or these docs drifts from them.

## Setup

- The rule set is the one on `main` after the Juliet validation: 1.3.1 plus
  four Windows `CALG_*` rules, **196 identifier symbols**. (The earlier
  version of this page used the 121 symbols of 1.2.x; those numbers are
  superseded, not mixed in.) All four tools look for the **same 196 symbols**: the identifier rules
  compiled into ianus (`src/rules.c`). grep and ripgrep use them as one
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
- Output always goes to a pipe. (GNU grep stops at the first match per file
  when its output is `/dev/null`, which would make it look faster than it is.)
- Machine: 2 vCPU Intel Xeon @ 2.30 GHz, Linux 6.18. Versions: ianus 1.3.1 plus
  the unreleased rules above, GNU grep 3.11, ripgrep 15.1.0, Semgrep 1.187.0.
  Run on 2026-12-03. The machine and versions are also in `results.json`.

## Speed and memory

| Tool | Total time, 6 projects | Throughput | Peak memory | Lines reported |
|---|---:|---:|---:|---:|
| ripgrep | 0.10 s | 36 M lines/s | 6.6–6.9 MiB | 642 |
| grep | 0.40 s | 8.6 M lines/s | 4.8–6.6 MiB | 642 |
| **ianus** | **0.40 s** | **8.6 M lines/s** | **1.9–2.7 MiB** | **326** |
| Semgrep | 49.0 s | 0.07 M lines/s | 143–219 MiB | 174 |

Lines are distinct `file:line` locations (ianus's 326 lines carry 331
findings, since a line can hold more than one). Throughput uses the 3 465 k
lines of the table below.

Per project (median seconds of 5 runs, 3 for Semgrep):

| Project | LOC | ianus | grep | ripgrep | Semgrep |
|---|---:|---:|---:|---:|---:|
| curl | 304 k | 0.042 | 0.046 | 0.016 | 7.4 |
| nginx | 259 k | 0.029 | 0.028 | 0.009 | 4.2 |
| OpenSSH | 205 k | 0.026 | 0.031 | 0.010 | 7.6 |
| Redis | 433 k | 0.056 | 0.056 | 0.013 | 7.2 |
| Git | 448 k | 0.065 | 0.058 | 0.015 | 13.2 |
| PostgreSQL | 1 816 k | 0.187 | 0.183 | 0.034 | 9.4 |

ripgrep searches bytes with a SIMD multi-pattern matcher and stays well ahead.
ianus has to lex every character to know whether it is in code, a comment or
a string, and that is now where its time goes: the remaining cost is the price
of the precision measured below.

### From 0.95 s to 0.50 s (historical, measured on 1.1 and 1.2)

ianus 1.1 took 0.95 s, twice as long as grep. Profiling the PostgreSQL scan
with gprof put 90 % of the time in the lexer loop, and the cause was the
symbol lookup: each of the 2.5 million identifiers was compared in turn with
up to 141 entries at the time (121 rules and 20 dispatch APIs). ianus 1.2 indexes both
tables once into a static 512-slot open-addressing hash table (FNV-1a, linear
probing, no allocation), so most identifiers now cost one hash and one
empty-slot check.

| Project | ianus 1.1 | ianus 1.2 | Speed-up |
|---|---:|---:|---:|
| curl | 0.131 s | 0.057 s | 2.3× |
| nginx | 0.072 s | 0.035 s | 2.0× |
| OpenSSH | 0.061 s | 0.028 s | 2.2× |
| Redis | 0.138 s | 0.076 s | 1.8× |
| Git | 0.145 s | 0.086 s | 1.7× |
| PostgreSQL | 0.401 s | 0.217 s | 1.8× |
| **Total** | **0.948 s** | **0.499 s** | **1.9×** |

Those totals are from the time of the change; the same machine class now
measures 0.40 s (table above). The JSON output of both versions is byte-for-byte identical on all six
projects and on `libssl.so`, and a unit test checks that every rule and
dispatch API is found through the table and that near-misses are not.

## Precision: what grep reports that ianus does not

grep reported 642 distinct lines. 326 of those are lines ianus also reports.
Each of the other 316 was classified with an independent lexer
(`bench/analyze.py`: comments and strings removed, then check whether a rule
symbol is still on the line as code):

| Where the match is | Lines | Share of grep's lines |
|---|---:|---:|
| Code that ianus also reports | 326 | 51 % |
| Comment or string literal (log messages, RFC references) | 314 | 49 % |
| **Code that ianus misses** | **2** | **0.3 %** |

The two lines are curl's TLS cipher-suite table, `CS_ENTRY(..., NULL,MD5,...)`,
where `MD5` is a macro argument. ianus counts the short name `MD5` only when it
is called, to avoid flagging enum values; this is a known, documented miss.
So half of grep's hits are noise a reviewer would have to read and discard.
(The earlier version of this page split comments from strings by hand on the
121-symbol run; that split is not repeated here because the script does not
separate them.)

## Semgrep: structure-aware, but slower and blind where parsing fails

Semgrep reported 174 lines; 172 of them are also in ianus's 326. The 154 lines
only ianus reports were not re-classified one by one for this run. The reasons
found in the earlier run on the 121-symbol set still apply qualitatively:
files Semgrep can only partially parse (macro-heavy C), `#define` aliases,
`case EVP_PKEY_RSA:` labels, and function pointers such as `MD5Init`.

The partial-parse case matters most, because the findings are real call sites
and they disappear silently. In this run it is confirmed on five
`EVP_sha1()` calls in `nginx/src/event/ngx_event_openssl.c` (lines 4343, 4358,
4396, 5111 and 6624), which ianus reports and Semgrep does not. A lexer does
not need the code to parse.

The two lines only Semgrep reports are the curl `CS_ENTRY(..., MD5, ...)` lines
described above, a known ianus miss of the same kind as the token-pasting
limitation in the README.

Semgrep is a far more general tool (data flow, taint tracking, many
languages), and a hand-written rule set could be tuned further. The point is
narrower: for a fast crypto inventory of C code in CI, it is ~120× slower than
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

Raw numbers from the run above: [`bench/results.json`](../bench/results.json)
(every run's time and peak memory, machine, tool versions) and
[`bench/raw/`](../bench/raw) (`<project>.<tool>.txt`: the `path:line` list each
tool reported). Then `python3 bench/analyze.py /tmp/projects` regenerates
`bench/analysis.json`, and `python3 bench/check_docs.py` checks the docs.
