#!/usr/bin/env python3
"""Independent validation of ianus against the NIST Juliet C/C++ 1.3 test suite.

Ground truth is NIST's, not ours: every Juliet testcase file holds one `_bad`
function (a real CWE instance) and one or more `good` functions (the fixed
version of the same code). The files mark the two regions with
`#ifndef OMITBAD` and `#ifndef OMITGOOD`, so labels can be read mechanically.

Unit of measurement: a region (one bad block or one good block of one file).
  recall       = bad regions with >=1 finding   / all bad regions
  specificity  = good regions with no finding   / all good regions
  precision    = flagged bad regions / (flagged bad + flagged good regions)
Recall and precision are reported separately, per CWE and per algorithm.

Usage: juliet.py <ianus-binary> <juliet-testcases-dir> [--csv out.csv]
Only CWE327 and CWE328 are scanned: they are the Juliet classes about broken
algorithms. CWE321 (hard-coded key) is a different property ianus does not claim.
"""
import collections, csv, json, os, re, subprocess, sys

ianus, root = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
out_csv = sys.argv[sys.argv.index('--csv') + 1] if '--csv' in sys.argv else None
CWES = ['CWE327_Use_Broken_Crypto', 'CWE328_Reversible_One_Way_Hash']

def regions(path):
    """Return [(kind, first_line, last_line)] for the bad and good blocks."""
    out, start, kind = [], None, None
    for n, line in enumerate(open(path, errors='replace'), 1):
        s = line.strip()
        if s == '#ifdef INCLUDEMAIN':      # the harness main(): calls, not code under test
            break
        if s in ('#ifndef OMITBAD', '#ifndef OMITGOOD') and start is None:
            start, kind = n, 'bad' if s.endswith('BAD') else 'good'
        elif start is not None and s.startswith('#endif') and 'OMIT' + kind.upper() in s:
            out.append((kind, start, n)); start = None
    return out

rows = []
for cwe in CWES:
    d = os.path.join(root, cwe)
    for f in sorted(os.listdir(d)):
        if not f.endswith('.c'): continue
        p = os.path.join(d, f)
        r = subprocess.run([ianus, '--json', '--no-ignore', '--fail-on', 'never', p],
                           capture_output=True, text=True)
        findings = json.loads(r.stdout)['findings']
        algo = re.search(r'__w32_([A-Za-z0-9]+)_\d+', f).group(1)
        for kind, a, b in regions(p):
            hits = [x['symbol'] for x in findings if a <= x['line'] <= b]
            rows.append((cwe.split('_')[0], algo, f, kind, len(hits), ' '.join(sorted(set(hits)))))

def stats(sel):
    bad = [r for r in sel if r[3] == 'bad']; good = [r for r in sel if r[3] == 'good']
    tp = sum(1 for r in bad if r[4]); fp = sum(1 for r in good if r[4])
    pct = lambda a, b: '%5.1f%%' % (100.0 * a / b) if b else '  n/a '
    return len(bad), tp, len(good), fp, pct(tp, len(bad)), pct(tp, tp + fp), pct(len(good) - fp, len(good))

print('%-8s %-6s %5s %5s %6s %5s %8s %9s %11s' %
      ('CWE', 'algo', 'bad', 'found', 'good', 'FP', 'recall', 'precision', 'specificity'))
for key in sorted({(r[0], r[1]) for r in rows}) + [('ALL', '')]:
    sel = rows if key[0] == 'ALL' else [r for r in rows if (r[0], r[1]) == key]
    s = stats(sel)
    print('%-8s %-6s %5d %5d %6d %5d %8s %9s %11s' % (key + s))
if out_csv:
    with open(out_csv, 'w', newline='') as fh:
        w = csv.writer(fh); w.writerow(['cwe', 'algo', 'file', 'region', 'findings', 'symbols']); w.writerows(rows)
