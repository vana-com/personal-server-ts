#!/usr/bin/env python3
"""Final one-hour run trigger (lead/driver 04:4xZ; lead 04:4xZ amendment). Exit 0 and print "GO: ..." only when ALL hold:
 (A) the newest COMPLETE full run's admissions "missing" rules (missing + statement pending) are only the one-hour rules:
     a subset of {7.21-21b, AS-39}. Computed exactly as the official per-run count lead/admit-runs/<run>.txt
     (tick.py -> admit_run.py -> admit/admit_write.py -> admit/run.sh -> admit/admit.mts, the same live files, so the same
     admissions code version). The run is read only after admit/gate.py (the one gate entry point) accepts it; the signed
     statements dir is only the one gate.py returns (signed mode). A gate refusal is WAIT, exit 1, and nothing is read.
 (A2) the official count for that run exists, is newer than the admissions code, and its "missing" equals ours.
     If both exist and the counts differ: one ALARM line in lead/run-alarm.log (once per run+counts) and no GO.
 (B) no builder has an open change to kit or suite test code: every "kit|suite <branch>" row of conf-tool/branches.txt
     whose branch still exists on origin has its current tip either recorded in conf-tool/bdone.tsv (any result) or
     already in its lane; this is exactly the lander's queue (branchland8.sh), so the queue is empty too.
Otherwise exit 1 and print "WAIT: ..." with the reasons.
ERROR (lead 06:4xZ): a step that fails to RUN (non-zero exit that is not an expected decision, command not found, missing
file, exception, git failure) is never WAIT: print "ERROR: ..." and exit 2. final-go.sh turns exit 2 (or any exit not
0/1) into an ALARM line and n-keeper/final-check.error, where STATUS sees it. A gate.py refusal stays WAIT (a decision).
Test: n-keeper/final-host/test_final_check.py (stand-ins are patched in the test process; this file reads no override). Reads: lead/tally/runs.tsv, vana-lead-1209/<run>.page.json(.private.json),
vana-lead-1209/<run>-s*.log, what gate.py accepts, lead/admit-runs/<run>.txt,
lead/admit.txt (when it is for the same run and source), conf-tool/branches.txt, conf-tool/bdone.tsv, git ls-remote of both repos.
Writes n-keeper/final-admit/<run>.txt (its own admissions copy with the id list; ADMIT_MISSIDS=1) and ALARM lines."""
import calendar, glob, hashlib, importlib.util, os, re, subprocess, sys, time

# Folders are parameters (no default for the run folder): PDPP_GATE_LEAD (lead state, default ~/.local/state/pdpp-conformance/lead),
# PDPP_GATE_TOOL (the lander's conf-tool folder: branches.txt, bdone.tsv) and PDPP_GATE_FINAL_OUT (this script's own
# output folder) are required; the run folder V comes from gate.official() (PDPP_GATE_V). PDPP_GATE_PDPP is the suite repo.
A = os.path.dirname(os.path.abspath(__file__)) + '/'
L = (os.environ.get('PDPP_GATE_LEAD') or os.path.expanduser('~/.local/state/pdpp-conformance/lead')).rstrip('/') + '/'
T = os.environ.get('PDPP_GATE_TOOL', '').rstrip('/') + '/'
K = os.environ.get('PDPP_GATE_FINAL_OUT', '').rstrip('/') + '/'
V = os.environ.get('PDPP_GATE_V', '').rstrip('/') + '/'
ALARM = L + 'run-alarm.log'
CODE = [A + 'admit_write.py', A + 'gate.py', A + 'admit-gate.sh', A + 'run.sh', A + 'admit.mts', A + 'isolated-controls.mts',
        A + 'admit_run.py', A + 'node-env.sh', A + 'static-rows-env.sh', A + 'pagejoin.sh']
ONE_HOUR = {'7.21-21b', 'AS-39'}
REPO = {'kit': os.path.dirname(os.path.dirname(A.rstrip('/'))), 'suite': os.environ.get('PDPP_GATE_PDPP') or os.path.expanduser('~/code/pdpp')}
LANE = {'kit': 'lane/conf-kitbatch-1211', 'suite': 'lane/conf-suitebatch2-1211'}
why = []
errors = []


def utc():
    return time.strftime('%H:%MZ', time.gmtime())


def alarm_once(key, text):
    kf = K + 'final-check.alarmed'
    seen = open(kf).read().splitlines() if os.path.exists(kf) else []
    if key in seen:
        return
    open(ALARM, 'a').write(f'{utc()} ALARM n-keeper final-check: {text}\n')
    open(kf, 'a').write(key + '\n')


def counts(path):
    """missing count, source stamp (page hash and gate digest) and gate line of an admissions file, or (None, None, None)."""
    if not os.path.exists(path):
        return None, None, None
    miss = stamp = line = None
    for l in open(path):
        m = re.match(r'^missing: (\d+)', l)
        if m:
            miss = int(m.group(1))
        m = re.match(r'^# source (\S+ sha \w+; gate \w+)', l)
        if m:
            stamp = m.group(1)
        if l.startswith('# gate.py:'):
            line = l.rstrip('\n')
    return miss, stamp, line


def error(text):
    print('ERROR: ' + text)
    return 2


def main():
    # the statements dir comes from gate.py only: nothing inherited sits in the environment while any gate or admissions
    # code is loaded or run (read 12-12 D2-2: the pop used to come after both modules were loaded)
    for _k in ('ADMIT_STATEMENTS_DIR', 'PDPP_VANA_SUBJECT', 'PDPP_VANA_SUBJECT_PINS'):
        os.environ.pop(_k, None)
    for name, v in (('PDPP_GATE_V', V), ('PDPP_GATE_TOOL', T), ('PDPP_GATE_FINAL_OUT', K)):
        if len(v) < 2 or not v.startswith('/'):
            return error(f'{name} (an absolute folder) is required')
    # (A) newest complete full run, as tick.py picks it
    rows = [l.rstrip('\n').split('\t') for l in open(L + 'tally/runs.tsv')][1:]
    rows = [r for r in rows if len(r) > 17 and re.fullmatch(r'pairwf-\d{8}', r[17]) and os.path.exists(V + r[17] + '.page.json')]
    if not rows:
        return error('no complete full run in lead/tally/runs.tsv')
    run = rows[-1][17]

    # n-controls2 12-12 (driver gate method 06:01Z): the run is read only through gate.py, the one entry point the page join,
    # the admit and the tally also call. A refusal is a WAIT reason, and nothing of the run is read. The signed dir (signed
    # mode only) is the one gate.py accepted; gate.py already refuses a dir changed at or after the run started.
    _gspec = importlib.util.spec_from_file_location('gate', A + 'gate.py')
    gate = importlib.util.module_from_spec(_gspec); _gspec.loader.exec_module(gate)
    try:
        _g = gate.resolve(run)
    except gate.Refused as e:
        print(f'WAIT: gate.py refused {run}: {e}')
        return 1
    if _g['testRun']:
        print(f'WAIT: gate.py answered a test run for {run} (PDPP_GATE_TEST_MODE): nothing is counted')
        return 1
    try:   # the page that is counted was joined under this very gate answer
        gate.page_ok(V + run + '.page.json', _g)
    except gate.Refused as e:
        print(f'WAIT: the page of {run} is not the gated join: {e}')
        return 1
    sdir, stmt_txt = _g['signedDir'], f'gate.py {_g["mode"]}, {len(_g["shards"])} shards'

    spec = importlib.util.spec_from_file_location('admit_write', A + 'admit_write.py')
    a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
    os.makedirs(K + 'final-admit', exist_ok=True)
    a.OUT = K + 'final-admit/' + run + '.txt'
    os.environ['ADMIT_MISSIDS'] = '1'
    msg = a.write(run, None, force=True)
    if msg.startswith('admit: REFUSED'):
        print(f'WAIT: admissions of {run} refused by the gate: {msg}')
        return 1
    if not msg.startswith('admit: wrote'):
        return error(f'admissions step for {run} failed to run: {msg}')
    # (read 12-12 D2-3) the writer gated the run a second time: its answer must be the one this script reported on
    written = next((l.rstrip('\n') for l in open(a.OUT) if l.startswith('# gate.py:')), None) if os.path.exists(a.OUT) else None
    if written != a.gate_line(_g):
        print(f'WAIT: the gate answered differently for the admissions of {run} than for final-check ({written!r} vs {a.gate_line(_g)!r})')
        return 1
    ids, count = None, None
    if os.path.exists(a.OUT):
        for l in open(a.OUT):
            if l.startswith('# missing ids:'):
                ids = set(l.split(':', 1)[1].split())
            m = re.match(r'^missing: (\d+)', l)
            if m:
                count = int(m.group(1))
    if ids is None or count is None or count != len(ids):
        errors.append(f'admissions of {run}: no id list ({msg}; count {count}, ids {None if ids is None else len(ids)})')
    else:
        extra = sorted(ids - ONE_HOUR)
        if extra:
            why.append(f'admissions of {run}: missing {count}, {len(extra)} not one-hour: {" ".join(extra[:12])}{" ..." if len(extra) > 12 else ""}')

    # (A2) agreement with the official count for the same run and source, made with the current admissions code
    code_mtime = max(os.path.getmtime(p) for p in CODE)
    code_sha = hashlib.sha256(b''.join(open(p, 'rb').read() for p in CODE)).hexdigest()[:10]
    my_stamp = counts(a.OUT)[1]
    official = []
    for path in (L + 'admit-runs/' + run + '.txt', L + 'admit.txt'):
        oc, ost, ogl = counts(path)
        if oc is None or ost != my_stamp or ogl != a.gate_line(_g):
            continue  # admit.txt may be for another run or an interim overlay
        if os.path.getmtime(path) < code_mtime:
            continue  # written before the current admissions code; not comparable
        official.append((path, oc))
    if not official:
        why.append(f'no official admissions count for {run} made with the current admissions code (admit-runs/{run}.txt)')
    for path, oc in official:
        if count is not None and oc != count:
            alarm_once(f'{run} {os.path.basename(path)} {oc} {count} {code_sha} {sdir}',
                       f'admissions disagree for {run}: official {path} missing {oc}, final-check missing {count} '
                       f'(statements dir {sdir or "none"}, admissions code {code_sha}); no GO')
            why.append(f'admissions disagree for {run}: official {os.path.basename(path)} {oc}, final-check {count}')
    a_txt = (f'run {run} admissions missing {count} (statements dir {sdir or "none"}: {stmt_txt}; code {code_sha}, official '
             f'{",".join(f"{os.path.basename(p)}={c}" for p, c in official) or "none"}): '
             f'{" ".join(sorted(ids)) if ids is not None and len(ids) <= 4 else "(see " + a.OUT + ")"}')

    # (B) open builder changes = the lander's queue
    done_tips = set()
    for l in open(T + 'bdone.tsv'):
        p = l.rstrip('\n').split('\t')
        if len(p) >= 3:
            done_tips.add(p[2])
    rem = {}
    for kind, repo in REPO.items():
        r = subprocess.run(['timeout', '90', 'git', '-C', repo, 'ls-remote', 'origin', 'refs/heads/lane/*'], capture_output=True, text=True)
        rem[kind] = {ref[len('refs/heads/'):]: sha for sha, ref in (x.split('\t') for x in r.stdout.splitlines() if '\t' in x)}
        if r.returncode != 0 or not rem[kind]:
            errors.append(f'git ls-remote {kind} failed (exit {r.returncode}): {r.stderr.strip()[-200:]}')
        r = subprocess.run(['timeout', '90', 'git', '-C', repo, 'fetch', '-q', 'origin', LANE[kind]], capture_output=True, text=True)
        if r.returncode != 0:
            errors.append(f'git fetch {kind} {LANE[kind]} failed (exit {r.returncode}): {r.stderr.strip()[-200:]}')
    seen, open_rows = set(), []
    for l in open(T + 'branches.txt'):
        p = l.split()
        if len(p) != 2 or p[0] not in REPO or tuple(p) in seen:
            continue
        seen.add(tuple(p))
        kind, br = p
        tip = rem[kind].get(br)
        if not tip or tip in done_tips:
            continue
        r = subprocess.run(['git', '-C', REPO[kind], 'merge-base', '--is-ancestor', tip, 'refs/remotes/origin/' + LANE[kind]], capture_output=True)
        if r.returncode == 0:
            continue
        if r.returncode != 1:
            errors.append(f'git merge-base {kind} {br} {tip[:9]} failed (exit {r.returncode})')
            continue
        open_rows.append(f'{kind} {br} {tip[:9]}')
    if open_rows:
        why.append(f'{len(open_rows)} open builder change(s) (lander queue): {"; ".join(open_rows[:6])}{" ..." if len(open_rows) > 6 else ""}')
    b_txt = f'branches.txt rows {len(seen)}, open {len(open_rows)}'

    if errors:
        return error(' | '.join(errors) + f' [{a_txt}; {b_txt}]')
    if why:
        print('WAIT: ' + ' | '.join(why) + f' [{a_txt}; {b_txt}]')
        return 1
    print(f'GO: {a_txt}; {b_txt}')
    return 0


if __name__ == '__main__':
    try:
        rc = main()
    except Exception as e:  # a crash is a failure to run, never WAIT
        import traceback
        rc = error(f'final-check crashed: {type(e).__name__}: {e} | ' + traceback.format_exc().strip().splitlines()[-2][:200])
    sys.exit(rc)
