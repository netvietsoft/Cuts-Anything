"""Compare two fast-gate summaries row by row and fact by fact."""
import json
import sys

a = json.load(open(sys.argv[1]))
b = json.load(open(sys.argv[2]))


def rows(summary):
    return {tuple(row['key']): row for row in summary['gate']['rows']}


ra, rb = rows(a), rows(b)
changed = []
for key in sorted(set(ra) | set(rb)):
    x, y = ra.get(key), rb.get(key)
    if x is None or y is None:
        changed.append((key, 'missing in one run', x and x['status'], y and y['status']))
        continue
    if x.get('timing'):
        continue
    if x['values_now'] != y['values_now'] or x['winner_now'] != y['winner_now']:
        changed.append((key, x['values_now'], y['values_now'], (x['winner_now'], y['winner_now'])))
print('rows', len(ra), len(rb), 'non-timing rows that differ:', len(changed))
for item in changed:
    print('  ', item)
for name in ['zword_regressed', 'zword_changed', 'competitor_changed', 'other_changed', 'missing_now', 'new_now']:
    fa = a['gate']['facts'][name]
    fb = b['gate']['facts'][name]
    if isinstance(fa, list):
        sa = {json.dumps(f, sort_keys=True) for f in fa}
        sb = {json.dumps(f, sort_keys=True) for f in fb}
        print(f'facts {name}: {len(fa)} vs {len(fb)}; only int8 {len(sa - sb)}, only branch {len(sb - sa)}')
        for f in list(sa - sb)[:5]:
            print('    only int8:', f[:300])
        for f in list(sb - sa)[:5]:
            print('    only branch:', f[:300])
    else:
        print(f'facts {name}: {fa} vs {fb}')
print('tally', a['gate']['tally_now'], b['gate']['tally_now'])
print('reasons equal:', a['reasons'] == b['reasons'], len(a['reasons']), len(b['reasons']))
print('speed:')
sa = {r['binary']: r for r in a['speed']['rows']}
for r in b['speed']['rows']:
    o = sa[r['binary']]
    print('  %-30s instr %d -> %d (%+.3f%%)  rss %d -> %d KiB' % (
        r['binary'], o['instructions'], r['instructions'],
        100.0 * (r['instructions'] - o['instructions']) / o['instructions'],
        o['peak_rss_kib'], r['peak_rss_kib']))
