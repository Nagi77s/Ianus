#!/usr/bin/env python3
"""Reference suite: precision and recall of ianus against labeled files, and the
same line-level numbers for grep run on the same files.

Labels live in the files as trailing comments:
  /* expect: SYM SYM */   findings that must appear on this line (exactly these)
  /* known-miss: why */   a real use ianus cannot see (documented limit)
  /* known-fp: SYM why */ a finding that is not a use (documented limit)
Lines with no label must produce no finding.

Usage: run.py <ianus-binary> [corpus-dir]      exit 1 on any unexpected result.
"""
import collections, json, os, re, shutil, subprocess, sys, tempfile

ianus = os.path.abspath(sys.argv[1])
here = os.path.dirname(os.path.abspath(__file__))
corpus = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else here
root = os.path.dirname(os.path.dirname(here))

LABEL = re.compile(r'\s*/\*\s*(expect|known-miss|known-fp):?(.*?)\*/\s*$')
expect, known_miss, known_fp = {}, set(), {}
stripped = tempfile.mkdtemp()
files = sorted(f for f in os.listdir(corpus) if f.endswith('.c'))
for f in files:
    out = []
    for n, line in enumerate(open(os.path.join(corpus, f)).read().split('\n'), 1):
        m = LABEL.search(line)
        if m:
            kind, rest = m.group(1), m.group(2).split()
            if kind == 'expect':
                expect[(f, n)] = collections.Counter(rest)
            elif kind == 'known-miss':
                known_miss.add((f, n))
            else:
                known_fp[(f, n)] = rest[0]
            line = line[:m.start()]
        out.append(line)
    open(os.path.join(stripped, f), 'w').write('\n'.join(out))

# Findings are read from files with the labels removed, so a symbol written
# only in a label can never count as detected, by ianus or by grep.
res = subprocess.run([ianus, '--json', '--fail-on', 'never', stripped],
                     capture_output=True, text=True, check=True)
found = collections.defaultdict(collections.Counter)
for x in json.loads(res.stdout)['findings']:
    found[(os.path.basename(x['file']), x['line'])][x['symbol']] += 1

tp = fp = fn = 0
problems = []
for key in sorted(set(expect) | set(found)):
    want, got = expect.get(key, collections.Counter()), found.get(key, collections.Counter())
    if key in known_fp:
        if got[known_fp[key]] == 0:
            problems.append('%s:%d known-fp no longer happens: update the label' % (*key,))
        continue
    t = sum((want & got).values())
    tp += t
    fp += sum((got - want).values())
    fn += sum((want - got).values())
    if want != got:
        problems.append('%s:%d expected %s, got %s' % (*key, dict(want), dict(got)))
for key in known_miss:
    if found.get(key):
        problems.append('%s:%d known-miss is now found: update the label' % (*key,))

prec = tp / (tp + fp) if tp + fp else 1.0
rec = tp / (tp + fn) if tp + fn else 1.0

# grep on the same files, with the same symbols (the identifier rules of ianus).
rules = open(os.path.join(root, 'src', 'rules.c')).read()
syms = sorted(set(re.findall(r'^\s*RULE\("([A-Za-z0-9_]+)"', rules, re.M)), key=len, reverse=True)
pattern = r'\b(' + '|'.join(syms) + r')\b'
g = subprocess.run(['grep', '-rnE', pattern, stripped], capture_output=True, text=True)
glines = {(os.path.basename(l.split(':')[0]), int(l.split(':')[1])) for l in g.stdout.splitlines()}
want_lines = {k for k, v in expect.items() if v}
gtp = len(glines & want_lines)
gfp = len(glines - want_lines - set(known_fp))
gfn = len(want_lines - glines)
ifound = {k for k, v in found.items() if v}
itp = len(ifound & want_lines)
ifp = len(ifound - want_lines - set(known_fp))
ifn = len(want_lines - ifound)

def pr(a, b, c): return (a / (a + b) if a + b else 1.0, a / (a + c) if a + c else 1.0)
print('Reference suite: %d files, %d labeled lines, %d known misses, %d known false positives'
      % (len(files), len(want_lines), len(known_miss), len(known_fp)))
print('ianus, per symbol:  TP %d  FP %d  FN %d   precision %.2f  recall %.2f' % (tp, fp, fn, prec, rec))
print()
print('Line level, same files, same symbols:')
print('| Tool | TP | FP | FN | Precision | Recall |')
print('|---|---:|---:|---:|---:|---:|')
for name, a, b, c in (('ianus', itp, ifp, ifn), ('grep -w', gtp, gfp, gfn)):
    p, r = pr(a, b, c)
    print('| %s | %d | %d | %d | %.2f | %.2f |' % (name, a, b, c, p, r))
shutil.rmtree(stripped)
if problems:
    print('\nFAILED:')
    for p in problems: print('  ' + p)
    sys.exit(1)
print('\nAll labeled lines behave as labeled.')
