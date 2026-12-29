#!/usr/bin/env python3
"""Two Markdown tables from the results of night.sh: speed, and what works.  report.py <results folder> <compat.sh>"""
import collections, re, statistics, sys
from pathlib import Path

NAME = 'sidepod'
ENG = ('proot', NAME)
d = Path(sys.argv[1])
rows = [l.split('\t') for l in (d / 'results.tsv').read_text(errors='replace').splitlines()]
rows = [r for r in rows if len(r) == 10]
cell = lambda s: s.replace('|', '\\|')

def fmt(ms):
    return f'{ms / 1000:.1f} s' if ms >= 1000 else f'{ms:.0f} ms'

print(f'# proot against {NAME}\n')
pre = d / 'precheck.txt'
if pre.exists():
    print('## Conditions\n\n```\n' + pre.read_text(errors='replace').strip() + '\n```\n')

# Speed. A run during which the phone slept is left out and counted.
runs, fails, slept, hot, tasks = collections.defaultdict(list), collections.defaultdict(list), 0, 0, []
for phase, item, e, rnd, v, note, temp, status, gap, when in rows:
    if phase != 'bench':
        continue
    if item not in tasks:
        tasks.append(item)
    if int(gap or 0) > 0:
        slept += 1
    elif v == 'fail':
        fails[item, e].append(note)
    else:
        runs[item, e].append(int(v))
        hot += (status or '0') >= '2'

print('## Speed\n\nMedian (fastest to slowest run, number of runs).\n')
print(f'| Task | proot | {NAME} | Faster |\n|---|---:|---:|---:|')
wins = {e: [] for e in ENG}
notes = []
for t in tasks:
    cells, med = [], {}
    for e in ENG:
        v, f = runs.get((t, e)), fails.get((t, e))
        if v:
            med[e] = statistics.median(v)
            c = f'{fmt(med[e])} ({fmt(min(v))} to {fmt(max(v))}, {len(v)})'
            if f:
                c += f', {len(f)} failed'
        else:
            c = f'failed ({len(f)})' if f else 'not run'
        cells.append(c)
        if f:
            notes.append(f'- {t}, {e}: {cell(f[0])}')
    faster = ''
    if len(med) == 2:
        a, b = sorted(med, key=med.get)
        ratio = med[b] / max(med[a], 1)
        overlap = min(runs[t, b]) <= max(runs[t, a])
        faster = 'equal' if ratio < 1.05 else f'{a} {ratio:.1f}x' + (' (ranges overlap)' if overlap else '')
        if ratio >= 1.05:
            wins[a].append(f'{t} {ratio:.2f}x')
            if a == 'proot':
                faster = f'**{faster}**'
    print(f'| {t} | {cells[0]} | {cells[1]} | {faster} |')
print()
for e in ENG:
    print(f'- {e} is faster (by 5 % or more) in {len(wins[e])} tasks: {", ".join(wins[e]) or "none"}')
if slept:
    print(f'- Left out: {slept} runs during which the phone slept.')
if hot:
    print(f'- {hot} runs at thermal status 2 or more.')
size = {r[2]: r[4] for r in rows if r[0] == 'size'}
if size:
    print(f'- Files in /usr (tree, find and du walk the system): proot {size.get("proot", "?")}, {NAME} {size.get(NAME, "?")}.')
for r in rows:
    if r[0] == 'src' and r[4] != '0':
        print(f'- Sources of {r[2]} incomplete (exit {r[4]}) {cell(r[5])}')
if notes:
    print('\nFailed runs:\n\n' + '\n'.join(notes))

# What works.
sw, items = {}, []
for r in rows:
    if r[0] == 'sw':
        if r[1] not in items:
            items.append(r[1])
        sw[r[1], r[2]] = (r[4], r[5])
print(f'\n## What works\n\nInstall, start, one real thing.\n\n| Software | proot | {NAME} | proot: why | {NAME}: why |\n|---|---|---|---|---|')
for i in items:
    a, b = (sw.get((i, e), ('not run', '')) for e in ENG)
    print(f'| {i} | {a[0]} | {b[0]} | {cell(a[1])} | {cell(b[1])} |')

# compat.sh
res = {}
for e in ENG:
    f = d / f'compat-{e}.txt'
    res[e] = {}
    for line in f.read_text(errors='replace').splitlines() if f.exists() else []:
        m = re.match(r'(PASS|FAIL|SKIP) (\S+?):?(?: (.*))?$', line)
        if m:
            res[e][m[2]] = (m[1], m[3] or '')
# Checks whose command names a thing that only sidepod has.
own = set()
for block in re.split(r'^(?=(?:\[ [^\n]*\|\| )?check )', Path(sys.argv[2]).read_text(), flags=re.M):
    m = re.match(r'(?:\[ [^\n]*\|\| )?check (\S+)', block)
    body = block.split('\n\n')[0]
    body = '\n'.join(l for l in body.splitlines() if not l.startswith('#'))
    if m and re.search(r'POD_|\.l2s|GUARD', body):
        own.add(m[1])

print('\n## compat.sh\n\n| | PASS | FAIL | SKIP |\n|---|---:|---:|---:|')
for e in ENG:
    c = collections.Counter(v[0] for v in res[e].values())
    print(f'| {e} | {c["PASS"]} | {c["FAIL"]} | {c["SKIP"]} |')
for r in rows:
    if r[0] == 'compat' and r[4] != '0':
        print(f'\ncompat.sh under {r[2]} ended with exit {r[4]}: its list can be incomplete.')
names = list(dict.fromkeys([*res[NAME], *res['proot']]))
diff = [n for n in names if res['proot'].get(n, ('not run',))[0] != res[NAME].get(n, ('not run',))[0]]
both = [n for n in names if all(res[e].get(n, ('',))[0] == 'FAIL' for e in ENG)]

def table(title, list_):
    if not list_:
        return
    print(f'\n### {title} ({len(list_)})\n\n| Check | proot | {NAME} | Output of the failure |\n|---|---|---|---|')
    for n in list_:
        a, b = (res[e].get(n, ('not run', '')) for e in ENG)
        out = a[1] if a[0] == 'FAIL' else b[1]
        print(f'| {n} | {a[0]} | {b[0]} | {cell(out)} |')

proot_wins = [n for n in diff if res['proot'].get(n, ('',))[0] == 'PASS']
table('proot passes, ' + NAME + ' does not', proot_wins)
rest = [n for n in diff if n not in proot_wins]
table('Other differences', [n for n in rest if n not in own])
table(f'Other differences in checks of things that only {NAME} has: no fair comparison', [n for n in rest if n in own])
table('Both fail', both)
