"""usage: floormed.py <floor-<label>.txt>... : median peak RSS (GNU time, KiB) per step, with anonymous and executable parts."""
import collections, re, statistics, sys
for path in sys.argv[1:]:
    by = collections.defaultdict(lambda: collections.defaultdict(list))
    for line in open(path):
        head, _, rest = line.partition("|")
        r, step, kib = head.split()[:3]
        by[step]["peak"].append(int(kib))
        for key, pat in (("anon", r"anon ([\d,]+)"), ("exe", r"exe ([\d,]+) of"), ("text", r"\.text ([\d,]+)/"),
                         ("heap", r"heap in use ([\d,]+)"), ("stack", r"stack (\d+)"),
                         ("rela", r"\.rela\.dyn ([\d,]+)"), ("relro", r"\.data\.rel\.ro ([\d,]+)"),
                         ("libs", r"libs ([\d,]+)")):
            m = re.search(pat, rest)
            if m:
                by[step][key].append(int(m.group(1).replace(",", "")))
    print(f"== {path}")
    print("step | runs | peak KiB (median, min-max) | anon | exe resident | .text | .rela.dyn | .data.rel.ro | heap in use | stack | libs")
    for step, d in by.items():
        med = lambda k: f"{int(statistics.median(d[k])):,}" if d.get(k) else "n/a"
        print(f"{step} | {len(d['peak'])} | {med('peak')} ({min(d['peak']):,}-{max(d['peak']):,}) | {med('anon')} | {med('exe')} | "
              f"{med('text')} | {med('rela')} | {med('relro')} | {med('heap')} | {med('stack')} | {med('libs')}")
