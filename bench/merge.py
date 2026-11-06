#!/usr/bin/env python3
# Merges the raw results (task<TAB>mode<TAB>ms or fail, one line for each run) into the Markdown table: the median of the runs.
#   python3 merge.py [glob of tsv files]    default: results/*.tsv
import glob, statistics, collections, sys
d = collections.defaultdict(list); fails = collections.defaultdict(int)
for f in sorted(glob.glob(sys.argv[1] if len(sys.argv) > 1 else 'results/*.tsv')):
    for line in open(f):
        p = line.rstrip('\n').split('\t')
        if len(p) < 3: continue
        t, m, v = p
        if v == 'fail': fails[(t, m)] += 1
        else: d[(t, m)].append(int(v))
order = ['tree','find','du','untar','rm','rg','dpkg','npm-ci','true-200','python-20','node-20','agent-cli','git-clone','git-status','git-checkout','git-log','firefox','ffmpeg','c-lua','c-sqlite','cpp-fmt','rust-ripgrep','go-fzf','java-commons-lang','ts-vite','python-pyyaml','csharp-dotnet','kotlin-android']
def cell(t, m):
    v = d.get((t, m))
    if not v: return 'fail' if fails.get((t, m)) else 'not run'
    s = statistics.median(v) / 1000
    return f'{s:.1f} s' if s >= 1 else f'{s*1000:.0f} ms'
print('| Task | proot | fastroot | Speed-up |\n|---|---:|---:|---:|')
for t in order:
    a, b = d.get((t, 'proot')), d.get((t, 'fastroot'))
    sp = f'{statistics.median(a)/statistics.median(b):.1f}x' if a and b else ''
    print(f'| {t} | {cell(t,"proot")} | {cell(t,"fastroot")} | {sp} |')
