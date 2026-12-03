#!/usr/bin/env python3
"""Fails if a headline benchmark figure in the docs differs from bench/results.json
and bench/analysis.json. Run after bench.py and analyze.py.  Usage: check_docs.py"""
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
res = json.load(open(os.path.join(ROOT, "bench", "results.json")))
ana = json.load(open(os.path.join(ROOT, "bench", "analysis.json")))
LOC = {"curl": 304, "nginx": 259, "openssh-portable": 205, "redis": 433, "git": 448, "postgres": 1816}
tot_s = {t: sum(p[t]["median_s"] for p in res["projects"].values()) for t in ("ianus", "grep", "ripgrep", "semgrep")}
lines = sum(LOC.values()) * 1000
mlps = lambda t: lines / tot_s[t] / 1e6

def secs(x): return f"{x:.2f} s" if x < 10 else f"{x:.1f} s"
want = {
    "README.md": [f"{mlps('ianus'):.1f} M lines/s", f"Same {res['symbols']} symbols",
                  f"| ripgrep | {secs(tot_s['ripgrep'])} |", f"| grep | {secs(tot_s['grep'])} |",
                  f"| **ianus** | **{secs(tot_s['ianus'])}** |", f"| Semgrep | {secs(tot_s['semgrep'])} |",
                  f"**{ana['ianus']} lines;", f"| {ana['semgrep']} lines;", f"{ana['grep']} lines"],
    "docs/benchmarks.md": [f"**{res['symbols']} identifier symbols**", f"| ripgrep | {secs(tot_s['ripgrep'])} |",
                  f"| grep | {secs(tot_s['grep'])} |", f"| **ianus** | **{secs(tot_s['ianus'])}** |",
                  f"| Semgrep | {secs(tot_s['semgrep'])} |", f"| **{ana['ianus']}** |",
                  f"grep reported {ana['grep']} distinct lines", f"| Code that ianus also reports | {ana['grep_in_ianus']} |",
                  f"| **Code that ianus misses** | **{ana['grep_code_missed']}** |",
                  f"Semgrep reported {ana['semgrep']} lines; {ana['semgrep_in_ianus']} of them",
                  f"The {ana['ianus_not_semgrep']} lines"],
    "docs/real-world-scans.md": [f"{mlps('ianus'):.1f} million lines per second"],
}
bad = 0
for f, items in want.items():
    text = open(os.path.join(ROOT, f)).read()
    for w in items:
        if w not in text:
            print(f"{f}: missing '{w}'"); bad += 1
if bad: sys.exit(1)
print("benchmark figures in the docs match results.json and analysis.json")
