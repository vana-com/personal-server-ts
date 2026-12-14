"""Writes lead/admit.txt (driver 12-11 23:31Z): the suite's own admissions check (assessAdmissions) over the private
report of the newest state records-left uses (the full run, or the by-case short run laid over it). Fixed labels, one
per line. Called by records-left.py inside its lock; reruns only when the source report changes.
n-controls2 12-12 (driver gate method 06:01Z): every run read here is first accepted by gate.py, the one entry point; a
refusal is returned as the result and nothing is read or written. No statements dir is passed from here: run.sh's
admit-gate.sh takes it from gate.py itself. A short run laid over a full run is never counted in signed mode."""
import hashlib, json, os, subprocess
import importlib.util as _ilu
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = _ilu.spec_from_file_location('gate', os.path.join(HERE, 'gate.py'))
gate = _ilu.module_from_spec(_spec); _spec.loader.exec_module(gate)
LEAD = os.environ.get('PDPP_GATE_LEAD') or os.path.expanduser('~/.local/state/pdpp-conformance/lead')  # operator state folder
OUT = os.path.join(LEAD, 'admit.txt')
RUN = os.path.join(HERE, 'run.sh')


def gate_line(g):
    """The header line that records which gate answer an admissions file was made under: run, mode, heads, shard list,
    signed dir and the answer's digest (final-check compares it whole)."""
    return (f'# gate.py: run {g["run"]}, {g["mode"]}{" TEST RUN" if g["testRun"] else ""}, kit {g["kit"][:12]} suite {g["suite"][:12]} '
            f'PS {g["psCommit"][:12]}, {len(g["shards"])} shards #{g["shardsHash"][:12]}, signed statements: {g["signedDir"] or "none"}, '
            f'digest {g["digest"]}')


def _child_env(digest):
    """The whole environment of the run.sh child: a base, the gate's own settings, and the flags; nothing else is inherited."""
    env = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'TMPDIR', 'LANG') or k.startswith('PDPP_GATE_')}
    env.update(ADMIT_SUMMARY='1', PDPP_GATE_EXPECT_DIGEST=digest)
    if os.environ.get('ADMIT_MISSIDS'):
        env['ADMIT_MISSIDS'] = os.environ['ADMIT_MISSIDS']
    return env


def write(run, interim=None, force=False):
    try:
        P = gate.official()
        V, C = P['V'] + '/', P['CACHE'] + '/'
        g = gate.resolve(run)
        if interim:
            if g['mode'] == 'signed':
                return f'admit: REFUSED: short run {interim} over {run}: signed mode counts full runs only'
            g = gate.resolve(interim)
        if g['testRun']:
            return f'admit: REFUSED {interim or run}: a test run (PDPP_GATE_TEST_MODE) is never counted'
        src = V + (interim + '.interim' if interim else run) + '.page.json.private.json'
        if not os.path.exists(src):
            return f'admit: no private report {src}'
        gate.page_ok(src, g)   # the page was joined under this very gate answer, not scratch
    except gate.Refused as e:
        return f'admit: REFUSED {interim or run}: {e}'
    page_sha = hashlib.sha256(open(src, 'rb').read()).hexdigest()
    stamp = f'# source {os.path.basename(src)} sha {page_sha[:16]}; gate {g["digest"][:16]}'
    if not force and os.path.exists(OUT) and stamp in open(OUT).read():
        return 'admit: unchanged'
    kit, suite = g['kit'], g['suite']
    results = g['shards'][0] + '/run/evidence/private/results.json'
    kd, sd = C + 'kit-' + kit[:12], C + 'suite-' + suite[:12]
    if not (os.path.exists(kd + '/.ok') and os.path.exists(sd + '/.ok')):
        return f'admit: no cached kit/suite {kd} {sd}'
    r = subprocess.run(['nice', 'bash', RUN, src, results, kd, sd], env=_child_env(g['digest']),
                       capture_output=True, text=True, timeout=900)
    out = r.stdout
    if r.returncode != 0 or 'SUMMARY-BEGIN' not in out:
        return f'admit: check failed (exit {r.returncode}): ' + (r.stderr or out)[-300:]
    try:   # the answer must still hold after the read: a swap while run.sh read the statements and the page is a refusal
        gate.verify(interim or run, g['digest'])
        gate.page_ok(src, g)
    except gate.Refused as e:
        return f'admit: REFUSED {interim or run}: changed while it was read: {e}'
    body = out.split('SUMMARY-BEGIN\n', 1)[1].split('SUMMARY-END', 1)[0]
    head = (f'# interim: short run {interim} laid over full run {run}\n' if interim else f'# full run {run}\n')
    head += gate_line(g) + '\n'
    head += f'{stamp}; kit {kit[:9]} suite {suite[:10]}; suite assessAdmissions, Registered, intake items aside; counts are distinct rules; pair totals in the last comment line\n'
    tmp = OUT + '.new'
    open(tmp, 'w').write(head + body)
    os.replace(tmp, OUT)
    return 'admit: wrote ' + OUT
