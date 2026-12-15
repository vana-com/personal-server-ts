#!/usr/bin/env python3
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
"""owner-action-paths.py: per rule, the ways the owner's actions in its cases went (screen, account-route, server-route).

usage: owner-action-paths.py --page FILE --shards-glob PREFIX [--out DIR]
         --page FILE          the run's joined page view (public form); its records name each rule's cases
         --shards-glob PREFIX the shard directories PREFIX-s0 ... PREFIX-sN, each with case-times.tsv and
                              run/pages/owner-action-paths.jsonl (written by conformance/src/vana-owner-action-path.ts)
         --out DIR            write owner-action-paths.json and owner-action-paths.tsv there (default: print the summary only)

The ledger names the number of cases the shard had finished when each action was made (`finishedCases`); the shard runs its
cases one after another, so the case running is the one at that position in case-times.tsv (the method of
kit-opened-sessions.jsonl in headline.py). An action with no `finishedCases`, or past the last listed case, is counted as
"not tied to a case" and never given to a rule. A rule is counted once per way it was reached by any of its cases.

Rules are (role, rule id) pairs of the page's selected records. Exit: 0 written or printed, 1 an input does not hold together.
"""
import collections
import glob
import json
import os
import sys

args = sys.argv[1:]
opt = {}
while args:
    k = args.pop(0)
    if k in ('--page', '--shards-glob', '--out'):
        opt[k] = args.pop(0)
    else:
        sys.exit('owner-action-paths: unsupported option ' + k)
for need in ('--page', '--shards-glob'):
    if need not in opt:
        sys.exit('owner-action-paths: ' + need + ' is required')

shards = sorted(glob.glob(opt['--shards-glob'] + '-s*'))
if not shards:
    sys.exit('owner-action-paths: no shard directories match ' + opt['--shards-glob'])

actions_by_case = collections.defaultdict(collections.Counter)  # case body -> Counter((action, path, why, grantState, site))
untied = collections.Counter()
ledgers = 0
for d in shards:
    ct = os.path.join(d, 'case-times.tsv')
    cases = [l.split('\t')[0] for l in open(ct) if l.strip()] if os.path.exists(ct) else []
    lf = os.path.join(d, 'run', 'pages', 'owner-action-paths.jsonl')
    if not os.path.exists(lf):
        continue
    ledgers += 1
    for line in open(lf):
        if not line.strip():
            continue
        e = json.loads(line)
        key = (e.get('action'), 'screen-failed' if e.get('failed') else e.get('path'), e.get('why') or '', e.get('grantState') or '', e.get('site') or '')
        k = e.get('finishedCases')
        if k is None or k >= len(cases):
            untied[key] += 1
            continue
        body = cases[k].split(':', 1)[-1]
        actions_by_case[body][key] += 1

page = json.load(open(opt['--page']))
rows = collections.defaultdict(collections.Counter)  # (role, rule) -> Counter(key)
for r in page['records']:
    if r.get('state') != 'selected':
        continue
    rec = r['record']
    for cid in r.get('caseIds') or []:
        body = cid.split('@')[0]
        for key, n in actions_by_case.get(body, {}).items():
            rows[(rec['role'], rec['id'])][key] += n

by_path = collections.defaultdict(set)
for pair, c in rows.items():
    for (action, path, why, state, site) in c:
        by_path[path].add(pair)
only_route = {p for p, c in rows.items() if not any(k[1] == 'screen' for k in c)}
# Rules whose only owner action (setup and operator routes aside) is a request to erase now a grant that was still active.
def _erase_now_active(k):
    return k[0] == 'erase' and '(now)' in k[4] and k[3] == 'active'
def _counts(k):
    return k[0] not in ('operator',) and k[2] != 'setup-for-the-case'
only_erase_now_active = {p for p, c in rows.items() if [k for k in c if _counts(k)] and all(_erase_now_active(k) for k in c if _counts(k))}
summary = {
    'shards': len(shards),
    'shardsWithLedger': ledgers,
    'rulesWithAnOwnerAction': len(rows),
    'rulesByWay': {p: len(v) for p, v in sorted(by_path.items())},
    'rulesWithNoScreenAction': len(only_route),
    'rulesOnlyOnEraseNowOfAnActiveGrant': len(only_erase_now_active),
    'actionsNotTiedToACase': sum(untied.values()),
}
print(json.dumps(summary, indent=2))
if ledgers == 0:
    sys.exit('owner-action-paths: no shard has run/pages/owner-action-paths.jsonl (a kit older than the ledger, or no owner action was made)')
if '--out' in opt:
    os.makedirs(opt['--out'], exist_ok=True)
    detail = [
        {'role': role, 'rule': rule, 'onlyEraseNowOfAnActiveGrant': (role, rule) in only_erase_now_active,
         'actions': [{'action': a, 'path': p, 'why': w or None, 'grantState': g or None, 'site': st or None, 'count': n} for (a, p, w, g, st), n in sorted(c.items())]}
        for (role, rule), c in sorted(rows.items())
    ]
    json.dump({'summary': summary, 'rules': detail}, open(os.path.join(opt['--out'], 'owner-action-paths.json'), 'w'), indent=1)
    with open(os.path.join(opt['--out'], 'owner-action-paths.tsv'), 'w') as f:
        f.write('role\trule\taction\tway\twhy\tgrant_state\tsite\tcount\n')
        for (role, rule), c in sorted(rows.items()):
            for (a, p, w, g, st), n in sorted(c.items()):
                f.write(f'{role}\t{rule}\t{a}\t{p}\t{w}\t{g}\t{st}\t{n}\n')
