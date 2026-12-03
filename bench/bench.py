#!/usr/bin/env python3
"""
Reproducible benchmark: ianus vs grep, ripgrep and Semgrep.

All tools look for the same symbols: the identifier rules compiled into
ianus (src/rules.c). For each project and tool we record the median wall
time over N runs, peak resident memory, and the number of matches. Results
go to bench/results.json; precision is analysed separately (see
docs/benchmarks.md).

Usage: python3 bench/bench.py <projects-dir> [runs]
Needs: ./ianus (make), bench/rss (cc bench/rss.c -o bench/rss), grep, rg and
semgrep on PATH. Standard library only.
"""
import json
import os
import re
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECTS = ["curl", "nginx", "openssh-portable", "redis", "git", "postgres"]
C_GLOBS = ["*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh", "*.m", "*.mm"]


def load_symbols():
    """Identifier rules from src/rules.c: (symbol, requireCall)."""
    src = open(os.path.join(ROOT, "src", "rules.c")).read()
    return [(m.group(1), m.group(2) == "1")
            for m in re.finditer(r'^\s*RULE\("(\w+)",\s*"[^"]*",\s*\w+,\s*([01])', src, re.M)]


def run_measured(cmd, cwd):
    """Runs cmd through bench/rss, returns (seconds, peak RSS in MiB, stdout)."""
    rss_tool = os.path.join(ROOT, "bench", "rss")
    start = time.perf_counter()
    proc = subprocess.run([rss_tool, *cmd], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elapsed = time.perf_counter() - start
    m = re.search(rb"IANUS_BENCH_MAXRSS_KIB=(\d+)", proc.stderr)
    rss_mib = int(m.group(1)) / 1024.0 if m else float("nan")
    return elapsed, rss_mib, proc.stdout.decode("utf-8", "replace")


def write_semgrep_rule(symbols, path):
    """One Semgrep rule matching every symbol: calls for functions, bare
    identifiers for constants such as EVP_PKEY_RSA."""
    lines = ["rules:", "  - id: ianus-equivalent", "    languages: [c]",
             "    severity: WARNING", "    message: crypto symbol", "    pattern-either:"]
    for sym, _ in symbols:
        is_constant = sym.isupper() or sym.startswith(("EVP_PKEY_", "PSA_ALG_", "kCC"))
        pat = sym if is_constant else f"{sym}(...)"
        lines.append(f"      - pattern: {pat}")
    open(path, "w").write("\n".join(lines) + "\n")


def tools(symbols, rule_file):
    words = "|".join(sym for sym, _ in symbols)
    inc = [f"--include={g}" for g in C_GLOBS]
    rg_glob = sum((["-g", g] for g in C_GLOBS), [])
    return {
        "ianus":   lambda p: [os.path.join(ROOT, "ianus"), "--json", "--no-ignore", "--fail-on", "never", p],
        "grep":    lambda p: ["grep", "-rnwE", *inc, words, p],
        "ripgrep": lambda p: ["rg", "-nw", "--no-ignore", "--hidden", "-j1", *rg_glob, "-e", words, p],
        "semgrep": lambda p: ["semgrep", "--config", rule_file, "--json", "--metrics=off",
                              "--disable-version-check",
                              "--no-git-ignore", "--jobs", "1", "--timeout", "0", "--quiet", p],
    }


def count_matches(tool, out):
    if tool == "ianus":
        return json.loads(out)["summary"]["total_findings"]
    if tool == "semgrep":
        return len(json.loads(out)["results"]) if out.strip() else 0
    return sum(1 for line in out.splitlines() if line.strip())


def locations(tool, out, base):
    """Sorted 'path:line' list of what a tool reported (raw result, no counts)."""
    rel = lambda f: os.path.relpath(f, base)
    if tool == "ianus":
        got = [f'{rel(x["file"])}:{x["line"]}' for x in json.loads(out)["findings"]]
    elif tool == "semgrep":
        got = ([f'{rel(x["path"])}:{x["start"]["line"]}' for x in json.loads(out)["results"]]
               if out.strip() else [])
    else:
        got = [":".join(l.split(":", 2)[:2]) for l in out.splitlines() if l.strip()]
        got = [f"{rel(g.rsplit(':', 1)[0])}:{g.rsplit(':', 1)[1]}" for g in got]
    return sorted(got)


def version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip().splitlines()[0]
    except Exception:
        return "unknown"


def machine():
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?")
    return {"cpu": cpu, "cores": os.cpu_count(), "kernel": os.uname().release}


def main():
    # Offline runs: Semgrep's version check otherwise waits ~100 s on a
    # network timeout and would dominate its timings.
    os.environ["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    os.environ["SEMGREP_SEND_METRICS"] = "off"
    base = sys.argv[1]
    runs = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    symbols = load_symbols()
    rule_file = os.path.join(ROOT, "bench", "semgrep-equivalent.yml")
    write_semgrep_rule(symbols, rule_file)
    results = {"symbols": len(symbols), "runs": runs, "machine": machine(),
               "versions": {"ianus": version([os.path.join(ROOT, "ianus"), "--version"]),
                            "grep": version(["grep", "--version"]), "ripgrep": version(["rg", "--version"]),
                            "semgrep": version(["semgrep", "--version"])},
               "projects": {}}
    raw_dir = os.path.join(ROOT, "bench", "raw")
    os.makedirs(raw_dir, exist_ok=True)

    for proj in PROJECTS:
        path = os.path.join(base, proj)
        results["projects"][proj] = {}
        for name, mk in tools(symbols, rule_file).items():
            n = 3 if name == "semgrep" else runs     # semgrep is slower: 3 runs
            times, rss, matches = [], [], None
            run_measured(mk(path), base)               # warm the page cache
            for _ in range(n):
                t, r, out = run_measured(mk(path), base)
                times.append(t)
                rss.append(r)
                matches = count_matches(name, out)
                last_out = out
            results["projects"][proj][name] = {
                "median_s": round(statistics.median(times), 4),
                "peak_rss_mib": round(max(rss), 1),
                "matches": matches,
                "times_s": [round(t, 4) for t in times],
                "rss_mib": [round(r, 1) for r in rss],
            }
            open(os.path.join(raw_dir, f"{proj}.{name}.txt"), "w").write(
                "\n".join(locations(name, last_out, base)) + "\n")
            print(f"{proj:18} {name:8} {statistics.median(times):8.3f}s "
                  f"{max(rss):8.1f} MiB {matches:6} matches", flush=True)

    json.dump(results, open(os.path.join(ROOT, "bench", "results.json"), "w"), indent=2)


if __name__ == "__main__":
    main()
