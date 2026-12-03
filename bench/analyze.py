#!/usr/bin/env python3
"""Derives every comparison number in docs/benchmarks.md from bench/results.json
and bench/raw/*.txt (what each tool reported, as path:line), plus the sources.

For each grep line ianus does not report, an independent mini-lexer (comments
and strings removed) says whether a rule symbol still appears as code on that
line. If it does, that is "code ianus misses"; otherwise it is a comment or a
string literal.

Usage: analyze.py <projects-dir>      writes bench/analysis.json, prints a summary
"""
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
base = os.path.abspath(sys.argv[1])
src = open(os.path.join(ROOT, "src", "rules.c")).read()
SYMS = {m.group(1) for m in re.finditer(r'^\s*RULE\("(\w+)",\s*"[^"]*",\s*\w+,\s*[01]', src, re.M)}

def code_idents(path):
    """{line: set(identifiers)} outside comments and strings."""
    s = open(path, errors="replace").read(); n = len(s); i = 0; line = 1; out = {}
    while i < n:
        c = s[i]
        if c == "\n": line += 1; i += 1
        elif s.startswith("//", i):
            while i < n and s[i] != "\n": i += 1
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2); j = n if j < 0 else j + 2
            line += s.count("\n", i, j); i = j
        elif c in "\"'":
            q = c; i += 1
            while i < n and s[i] != q:
                if s[i] == "\\": i += 1
                if i < n and s[i] == "\n": line += 1
                i += 1
            i += 1
        elif c.isalpha() or c == "_":
            j = i
            while j < n and (s[j].isalnum() or s[j] == "_"): j += 1
            out.setdefault(line, set()).add(s[i:j]); i = j
        else: i += 1
    return out

def load(proj, tool):
    return set(l.strip() for l in open(os.path.join(ROOT, "bench", "raw", f"{proj}.{tool}.txt")) if l.strip())

tot = dict(grep=0, grep_in_ianus=0, grep_comment_or_string=0, grep_code_missed=0,
           semgrep=0, semgrep_in_ianus=0, ianus=0, ianus_not_semgrep=0, semgrep_not_ianus=0)
cache = {}
for proj in json.load(open(os.path.join(ROOT, "bench", "results.json")))["projects"]:
    ia, gr, sg = load(proj, "ianus"), load(proj, "grep"), load(proj, "semgrep")
    tot["ianus"] += len(ia); tot["grep"] += len(gr); tot["semgrep"] += len(sg)
    tot["grep_in_ianus"] += len(gr & ia); tot["semgrep_in_ianus"] += len(sg & ia)
    tot["ianus_not_semgrep"] += len(ia - sg); tot["semgrep_not_ianus"] += len(sg - ia)
    for loc in sorted(gr - ia):
        f, ln = loc.rsplit(":", 1)
        if f not in cache: cache[f] = code_idents(os.path.join(base, f))
        if cache[f].get(int(ln), set()) & SYMS: tot["grep_code_missed"] += 1
        else: tot["grep_comment_or_string"] += 1
json.dump(tot, open(os.path.join(ROOT, "bench", "analysis.json"), "w"), indent=2)
print(json.dumps(tot, indent=2))
