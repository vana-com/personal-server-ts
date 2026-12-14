#!/usr/bin/env python3
"""ONE TABLE TEST for the signing gate (n-controls2 12-12, driver gate method 06:01Z; unstable row 06:29Z).

Rows are every input the gate reads; columns are the states: right, absent, empty, wrong-subject, other-run, stale-rerun.
Every cell except "right" expects ONE result: the run is refused (gate.Refused in-process, exit 3 on the CLI; consumers
exit non-zero and write nothing). The only exception, by the driver ruling, is signed-at.txt absent or blank with no signed
folder at all: the mode is "unsigned" and no signed file is read (the cell removes the signed dir, key and unstable list to
show it). A signed folder beside a missing or blank signed-at.txt is refused (the mode is in doubt; no silent downgrade).
A cell that cannot occur says why (n/a) and is counted apart. Rows H3/H3b/NA run the suite's own unit tests.

Fixtures only, in a fresh temporary folder (PDPP_GATE_FX, else tempfile.mkdtemp under TMPDIR), removed at the end. The
real public key, the real signed dir, signing-key.pem and the operator's run folder are never opened: every consumer row
runs with PDPP_GATE_* pointing at empty fixture folders and calls the real consumers on a run name that cannot exist.

usage: python3 test_gate_table.py --suite PDPP_WORKTREE [--gate PATH] [--tsv OUT.tsv]
  --suite (or PDPP_GATE_SUITE): a pdpp checkout with node_modules installed; its packages/conformance-suite and node_modules/tsx
  are used. Prints one line per cell and "cells: P pass, F fail, N n/a"; exit 0 only when no cell fails or errors, and
  exit 2 when the harness itself cannot run (no tsx, no suite).
"""
import calendar, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
COLS = ('right', 'absent', 'empty', 'wrong-subject', 'other-run', 'stale-rerun')

args = sys.argv[1:]
FX_GIVEN = os.environ.get('PDPP_GATE_FX')
FX = FX_GIVEN or tempfile.mkdtemp(prefix='gate-table-')
PDPP = os.path.abspath(args[args.index('--suite') + 1]) if '--suite' in args else os.environ.get('PDPP_GATE_SUITE', '')
SUITE = os.path.join(PDPP, 'packages', 'conformance-suite')
TSX = os.path.realpath(os.path.join(PDPP, 'node_modules', 'tsx'))
if not (PDPP and os.path.isfile(os.path.join(TSX, 'dist', 'esm', 'index.mjs')) and os.path.isdir(SUITE)):
    print(f'harness: no tsx and conformance-suite under --suite {PDPP!r} (a pdpp checkout with node_modules installed)', file=sys.stderr)
    sys.exit(2)
GATE = args[args.index('--gate') + 1] if '--gate' in args else os.path.join(HERE, 'gate.py')
TSV = args[args.index('--tsv') + 1] if '--tsv' in args else None
# the consumers read PDPP_GATE_* ; every one points at an empty fixture folder (never the operator's run folder)
for _d in ('cv/V', 'cv/PLAN', 'cv/CACHE', 'cv/lead/tally', 'cv/tool', 'cv/final'):
    os.makedirs(os.path.join(FX, _d), exist_ok=True)
os.environ.update(PDPP_GATE_V=os.path.join(FX, 'cv/V'), PDPP_GATE_PLAN=os.path.join(FX, 'cv/PLAN'),
                  PDPP_GATE_CACHE=os.path.join(FX, 'cv/CACHE'), PDPP_GATE_LEAD=os.path.join(FX, 'cv/lead'),
                  PDPP_GATE_TOOL=os.path.join(FX, 'cv/tool'), PDPP_GATE_FINAL_OUT=os.path.join(FX, 'cv/final'),
                  PDPP_GATE_SIGNED=os.path.join(FX, 'cv/SIGNED'), PDPP_GATE_PUB=os.path.join(FX, 'cv/pub'),
                  PDPP_GATE_SIGNED_AT=os.path.join(FX, 'cv/lead/signed-at.txt'), PDPP_GATE_TSX=TSX,
                  PDPP_GATE_CONTROLS_TSV=os.environ.get('PDPP_GATE_CONTROLS_TSV_FOR_TABLE', ''),
                  PDPP_GATE_UNSTABLE=os.path.join(FX, 'cv/lead/unstable.tsv'), PDPP_GATE_PDPP=PDPP)
os.environ.pop('PDPP_GATE_PSR', None)
_spec = importlib.util.spec_from_file_location('gate_under_test', GATE)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

S = 'a' * 40                      # suite ref
PS, PS2 = 'b' * 40, 'd' * 40      # PS commit of this subject / another subject
TREE, TREE2 = 'c' * 40, '9' * 40  # built packages tree / an earlier build
PINS = ['1' * 64, '2' * 64]
PINS2 = ['3' * 64, '2' * 64]
CONF = '4' * 64
PUBKEY = 'FIXTURE-PUBLIC-KEY'
SUBJECT_PINS_MJS = '''import { readFileSync } from "node:fs";
const [flag, a, b] = process.argv.slice(2);
if (flag !== "--same-subject") process.exit(2);
const [x, y] = [a, b].map((f) => JSON.parse(readFileSync(f, "utf8")));
process.exit(JSON.stringify(x.artifactSha256) === JSON.stringify(y.artifactSha256) && x.configSha256 === y.configSha256 ? 0 : 1);
'''


def sh(*cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=600)


def wj(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        json.dump(obj, f)


def wt(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(text)


def rm(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def subject(pins=PINS):
    return {'party': 'fixture', 'artifactSha256': list(pins), 'configSha256': CONF}


class Fx:
    """One fresh fixture world: V with run RUN (2 shards) and run OTHER (same subject, other cases), the plan, the kit cache,
    a git repo holding the kit's subject-pins.mjs at KIT, the signed dir, the public key, signed-at.txt and the unstable list."""

    def __init__(self, root, kit, run, other):
        rm(root)
        self.root, self.kit, self.run, self.other = root, kit, run, other
        self.p = {k: os.path.join(root, k) for k in ('V', 'PLAN', 'CACHE', 'SIGNED')}
        self.p.update(PUB=os.path.join(root, 'signing-key.pem.pub'), SIGNED_AT=os.path.join(root, 'signed-at.txt'),
                      UNSTABLE=os.path.join(root, 'unstable.tsv'), PSR=os.path.join(FX, 'kitrepo'))
        for k in ('V', 'PLAN'):
            os.makedirs(self.p[k])
        # the signed side is copied from a template written a minute before the run started (copy2 keeps its mtime)
        shutil.copytree(os.path.join(FX, 'signed-template'), self.p['SIGNED'], copy_function=shutil.copy2)
        kd = os.path.join(self.p['CACHE'], 'kit-' + kit[:12])
        wt(os.path.join(kd, '.ok'), '')
        wt(os.path.join(kd, 'conformance', 'scripts', 'subject-pins.mjs'), SUBJECT_PINS_MJS)
        wt(self.p['PUB'], PUBKEY + '\n')
        wt(self.p['SIGNED_AT'], 'fixture\n')
        wt(self.p['UNSTABLE'], f'# noise floor fixture: kit {kit[:9]} suite {S[:9]} PS {PS[:8]}\nrule\tA\tB\n')
        for r in (run, other):
            wt(os.path.join(self.p['V'], r + '.nshards'), '2\n')
            for i in range(2):
                self.shard(r, i)

    def product(self, ps=PS, tree=TREE):
        return f'product: PS fixture {ps} (packages tree {tree}); kit {self.kit}; suite {S}'

    def shard(self, r, i, ps=PS, tree=TREE, pins=PINS, kit=None, started=None, ran=None, case=None, finished=None):
        d = os.path.join(self.p['V'], f'{r}-s{i}')
        rm(d)
        case = case or f'{r}-c{i}'
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        started = started or now
        ran = ran or now
        wt(os.path.join(self.p['PLAN'], f'cshard-{r}-{i}.txt'), f'family:{case}\n')
        wj(os.path.join(d, 'measure.json'), {
            'suite': {'ref': S}, 'kit': {'head': self.kit}, 'void': False, 'group': [f'family:{case}'],
            'startedAt': started, 'finishedAt': finished or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 3600)),
            'product': self.product(ps, tree)})
        wt(os.path.join(d, 'product.txt'), self.product(ps, tree) + '\n')
        wj(os.path.join(d, 'run', 'evidence', 'private', 'results.json'), {
            'group': [f'family:{case}'], 'identity': {'targetVersion': f'kit@{kit or self.kit}'},
            'runs': [{'startedAt': ran, 'finishedAt': ran}],
            'family': [{'caseId': case, 'results': [{'caseId': case, 'outcome': 'pass'}]}], 'legacy': []})
        wj(os.path.join(d, 'run', 'assessment.json'), {
            'subject': {'id': 'sha256:fixture', 'version': f'v{i}'}, 'subjectPinDigest': gate.subject_sha256(subject(pins)),
            'required': [{'caseId': case, 'outcome': 'pass'}]})
        wj(os.path.join(d, 'run', 'subject-pins.json'), {'artifactSha256': list(pins), 'configSha256': CONF})
        return d

    def s(self, i=1, r=None):
        return os.path.join(self.p['V'], f'{r or self.run}-s{i}')

    def f(self, rel, i=1, r=None):
        return os.path.join(self.s(i, r), rel)

    def edit(self, path, fn):
        with open(path) as f:
            obj = json.load(f)
        fn(obj)
        wj(path, obj)


RESULTS, ASSESS, PINSF, MEASURE = 'run/evidence/private/results.json', 'run/assessment.json', 'run/subject-pins.json', 'measure.json'


def all_shards(fx, fn):
    for i in range(2):
        fn(i)


# ---- rows: each maps a column to a mutation of a fresh fixture (None: n/a, with the reason in NA) ----
def _void(fx):
    fx.edit(fx.f(MEASURE), lambda m: m.update(void=True))


def _copy_from_other(fx, rel):
    shutil.copy(fx.f(rel, r=fx.other), fx.f(rel))


def _earlier(fx):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 7200))


ROWS = {
    'shard dir s1': {
        'absent': lambda fx: rm(fx.s()),
        'empty': lambda fx: (rm(fx.s()), os.makedirs(fx.s())),
        'wrong-subject': lambda fx: fx.shard(fx.run, 1, ps=PS2, pins=PINS2),
        'other-run': lambda fx: (rm(fx.s()), shutil.copytree(fx.s(r=fx.other), fx.s())),
        'stale-rerun': _void,
    },
    'shard set (links, extras)': {
        'absent': lambda fx: (rm(fx.s(0)), rm(fx.s(1))),
        'empty': lambda fx: os.makedirs(fx.s(2)),
        'wrong-subject': lambda fx: (shutil.move(fx.s(), os.path.join(fx.root, 'elsewhere')), os.symlink(os.path.join(fx.root, 'elsewhere'), fx.s())),
        'other-run': lambda fx: os.symlink(fx.s(r=fx.other), fx.s(99, fx.run)),
        'stale-rerun': lambda fx: (wt(os.path.join(fx.p['V'], fx.run + '.oneHourSlot'), 'family:x\n'),
                                   os.symlink(fx.s(1, fx.other), fx.s(99))),
    },
    'measure.json': {
        'absent': lambda fx: rm(fx.f(MEASURE)),
        'empty': lambda fx: wt(fx.f(MEASURE), ''),
        'wrong-subject': lambda fx: fx.edit(fx.f(MEASURE), lambda m: m.update(product=fx.product(PS2))),
        'other-run': lambda fx: _copy_from_other(fx, MEASURE),
        'stale-rerun': lambda fx: fx.edit(fx.f(MEASURE), lambda m: m.update(startedAt=_earlier(fx))),
    },
    'product.txt': {
        'absent': lambda fx: rm(fx.f('product.txt')),
        'empty': lambda fx: wt(fx.f('product.txt'), ''),
        'wrong-subject': lambda fx: wt(fx.f('product.txt'), fx.product(PS2) + '\n'),
        'other-run': None,
        'stale-rerun': lambda fx: wt(fx.f('product.txt'), fx.product(PS, TREE2) + '\n'),
    },
    'results.json': {
        'absent': lambda fx: rm(fx.f(RESULTS)),
        'empty': lambda fx: wt(fx.f(RESULTS), ''),
        'wrong-subject': lambda fx: fx.edit(fx.f(RESULTS), lambda r: r['identity'].update(targetVersion='kit@' + 'e' * 40)),
        'other-run': lambda fx: _copy_from_other(fx, RESULTS),
        'stale-rerun': lambda fx: fx.edit(fx.f(RESULTS), lambda r: r['runs'][0].update(startedAt=_earlier(fx))),
    },
    'assessment.json': {
        'absent': lambda fx: rm(fx.f(ASSESS)),
        'empty': lambda fx: wt(fx.f(ASSESS), ''),
        'wrong-subject': lambda fx: fx.edit(fx.f(ASSESS), lambda a: a['subject'].update(id='sha256:other')),
        'other-run': lambda fx: _copy_from_other(fx, ASSESS),
        'stale-rerun': lambda fx: os.utime(fx.f(ASSESS), (time.time() - 7200, time.time() - 7200)),
    },
    'subject-pins.json': {
        'absent': lambda fx: rm(fx.f(PINSF)),
        'empty': lambda fx: wt(fx.f(PINSF), ''),
        'wrong-subject': lambda fx: all_shards(fx, lambda i: wj(fx.f(PINSF, i), {'artifactSha256': PINS2, 'configSha256': CONF})),
        'other-run': lambda fx: wj(fx.f(PINSF), {'artifactSha256': PINS, 'configSha256': '5' * 64}),
        'stale-rerun': lambda fx: wj(fx.f(PINSF), {'artifactSha256': PINS2, 'configSha256': CONF}),
    },
    'RUN.nshards': {
        'absent': lambda fx: rm(os.path.join(fx.p['V'], fx.run + '.nshards')),
        'empty': lambda fx: wt(os.path.join(fx.p['V'], fx.run + '.nshards'), ''),
        'wrong-subject': lambda fx: wt(os.path.join(fx.p['V'], fx.run + '.nshards'), '3\n'),
        'other-run': lambda fx: wt(os.path.join(fx.p['V'], fx.run + '.nshards'), 'pairwf 2\n'),
        'stale-rerun': lambda fx: wt(os.path.join(fx.p['V'], fx.run + '.nshards'), '1\n'),
    },
    'plan cshard-RUN-1.txt': {
        'absent': lambda fx: rm(os.path.join(fx.p['PLAN'], f'cshard-{fx.run}-1.txt')),
        'empty': lambda fx: wt(os.path.join(fx.p['PLAN'], f'cshard-{fx.run}-1.txt'), ''),
        'wrong-subject': lambda fx: wt(os.path.join(fx.p['PLAN'], f'cshard-{fx.run}-1.txt'), 'family:x\n'),
        'other-run': lambda fx: shutil.copy(os.path.join(fx.p['PLAN'], f'cshard-{fx.other}-1.txt'), os.path.join(fx.p['PLAN'], f'cshard-{fx.run}-1.txt')),
        'stale-rerun': lambda fx: wt(os.path.join(fx.p['PLAN'], f'cshard-{fx.run}-1.txt'), f'family:{fx.run}-c1\nfamily:dropped\n'),
    },
    'statements folder (signed dir)': {
        'absent': lambda fx: rm(fx.p['SIGNED']),
        'empty': lambda fx: (rm(fx.p['SIGNED']), os.makedirs(fx.p['SIGNED'])),
        'wrong-subject': lambda fx: wj(os.path.join(fx.p['SIGNED'], 'subject.json'), subject(PINS2)),
        'other-run': lambda fx: (shutil.move(fx.p['SIGNED'], fx.p['SIGNED'] + '.real'), os.symlink(fx.p['SIGNED'] + '.real', fx.p['SIGNED'])),
        'stale-rerun': lambda fx: wj(os.path.join(fx.p['SIGNED'], 'statements.json'), {'statements': []}),
    },
    'subjectPinDigest': {
        'absent': lambda fx: fx.edit(fx.f(ASSESS), lambda a: a.pop('subjectPinDigest')),
        'empty': lambda fx: fx.edit(fx.f(ASSESS), lambda a: a.update(subjectPinDigest='')),
        'wrong-subject': lambda fx: fx.edit(fx.f(ASSESS), lambda a: a.update(subjectPinDigest=gate.subject_sha256(subject(PINS2)))),
        'other-run': lambda fx: all_shards(fx, lambda i: fx.edit(fx.f(ASSESS, i), lambda a: a.update(subjectPinDigest=gate.subject_sha256(subject(PINS2))))),
        'stale-rerun': lambda fx: all_shards(fx, lambda i: fx.edit(fx.f(ASSESS, i), lambda a: a.update(subjectPinDigest='0' * 64))),
    },
    'signed-at.txt': {
        'absent': lambda fx: (rm(fx.p['SIGNED_AT']), rm(fx.p['SIGNED']), rm(fx.p['PUB']), rm(fx.p['UNSTABLE'])),
        'empty': lambda fx: (wt(fx.p['SIGNED_AT'], ' \n'), rm(fx.p['SIGNED']), rm(fx.p['PUB']), rm(fx.p['UNSTABLE'])),
        'wrong-subject': None, 'other-run': None, 'stale-rerun': None,
    },
    'trust root (public key, trust-root.json)': {
        'absent': lambda fx: rm(fx.p['PUB']),
        'empty': lambda fx: wt(fx.p['PUB'], ''),
        'wrong-subject': lambda fx: wj(os.path.join(fx.p['SIGNED'], 'trust-root.json'), {'signers': {'fx': 'THROWAWAY-KEY'}}),
        'other-run': lambda fx: wj(os.path.join(fx.p['SIGNED'], 'trust-root.json'), {'signers': {'fx': PUBKEY, 'tw': 'THROWAWAY-KEY'}}),
        'stale-rerun': lambda fx: wj(os.path.join(fx.p['SIGNED'], 'trust-root.json'), {'signers': {'fx': PUBKEY}}),
    },
    'unstable list (lead/unstable-1212.tsv)': {
        'absent': lambda fx: rm(fx.p['UNSTABLE']),
        'empty': lambda fx: wt(fx.p['UNSTABLE'], ''),
        'wrong-subject': lambda fx: wt(fx.p['UNSTABLE'], f'# noise floor: kit {fx.kit[:9]} suite {S[:9]} PS {PS2[:8]}\nrule\tA\n'),
        'other-run': lambda fx: wt(fx.p['UNSTABLE'], f'# noise floor: kit {"e" * 9} suite {S[:9]} PS {PS[:8]}\nrule\tA\n'),
        'stale-rerun': lambda fx: wt(fx.p['UNSTABLE'], f'# noise floor: kit {fx.kit[:9]} suite {S[:9]} PS {PS[:8]}\nrule\tA\nAS-3a\tpass\tfail\n'),
    },
    'same-subject script exit (kit subject-pins.mjs)': {
        'absent': lambda fx: rm(os.path.join(fx.p['CACHE'], 'kit-' + fx.kit[:12], 'conformance', 'scripts', 'subject-pins.mjs')),
        'empty': lambda fx: wt(os.path.join(fx.p['CACHE'], 'kit-' + fx.kit[:12], 'conformance', 'scripts', 'subject-pins.mjs'), ''),
        'wrong-subject': lambda fx: wt(os.path.join(fx.p['CACHE'], 'kit-' + fx.kit[:12], 'conformance', 'scripts', 'subject-pins.mjs'), 'process.exit(0);\n'),
        'other-run': lambda fx: rm(os.path.join(fx.p['CACHE'], 'kit-' + fx.kit[:12], '.ok')),
        'stale-rerun': lambda fx: wj(os.path.join(fx.p['SIGNED'], 'subject.json'), {**subject(), 'configSha256': '6' * 64}),
    },
}
NA = {
    ('product.txt', 'other-run'): 'another run of the same subject writes the same bytes; product.txt carries no run identity (the run binding is measure.group and results.json)',
    ('signed-at.txt', 'wrong-subject'): 'signed-at.txt is a mode switch (driver ruling); its text is not compared, only blank or not',
    ('signed-at.txt', 'other-run'): 'as wrong-subject: one file for the whole lead state, not per run',
    ('signed-at.txt', 'stale-rerun'): 'as wrong-subject; a signed dir changed after the run started is the statements-folder stale cell',
}
# the cells that by the driver ruling expect "unsigned, nothing signed read" instead of a refusal
UNSIGNED = {('signed-at.txt', 'absent'), ('signed-at.txt', 'empty')}


def build_kit_repo():
    repo = os.path.join(FX, 'kitrepo')
    wt(os.path.join(repo, 'conformance', 'scripts', 'subject-pins.mjs'), SUBJECT_PINS_MJS)
    g = ['git', '-C', repo, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', 'fixture kit']):
        r = sh(*g, *c)
        assert r.returncode == 0, r.stderr
    return sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()


def gate_cell(name, col, kit, run, other):
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    mut = ROWS[name].get(col) if col != 'right' else (lambda fx: None)
    mut(fx)
    try:
        g = gate.resolve(fx.run, p=fx.p)
    except gate.Refused as e:
        return 'refused', str(e)
    except Exception as e:  # noqa: BLE001 - an unforeseen error is a test failure in-process (the CLI maps it to exit 3)
        return 'error', f'{e.__class__.__name__}: {e}'
    return g['mode'] + (' signedDir' if g['signedDir'] else ''), ''


def control_cells():
    """Isolated control rows (assessment, log, pin of one run) x columns, judged by isolated-controls.mts through node."""
    import hashlib
    d = os.path.join(FX, 'control')
    rm(d)
    C1, C2 = 'ab' * 20, 'cd' * 20  # Personal Server commits of the control run and of another control run
    runid, otherid = f'20261212T000000-1-{C1[:8]}', f'20261212T000001-2-{C2[:8]}'

    def make(root, pins=PINS, rid=runid, commit=C1):
        # as a real control run writes them (n-errs/run-inreq4): the pins name the Personal Server commit, the assessment's
        # subject.version is the published digest of the target version, the log names commit and run dir on one line
        version = 'sha256:' + hashlib.sha256(f'personal-server-ts@{commit} {commit[:8]}'.encode()).hexdigest()
        wj(os.path.join(root, 'run', 'assessment.json'), {'subject': {'id': 'sha256:fixture', 'version': version}, 'records': [{'record': {'id': 'R-1'}, 'state': 'selected', 'verdict': 'pass', 'evidenceMode': 'observed'}]})
        wt(os.path.join(root, 'remote.log'), f'subject pins: PS {pins[0][:12]} Account {pins[1][:12]} config {CONF[:12]}\nSuite {S}; Personal Server {commit}; Account {"e" * 40}; reports in /x/runs/{rid}/out/run (exit 0)\n')
        wj(os.path.join(root, 'run', 'subject-pins.json'), {'artifactSha256': list(pins), 'configSha256': CONF, 'components': {'personalServer': {'commit': commit}}})

    def digest(path):
        return hashlib.sha256(open(path, 'rb').read()).hexdigest()

    rows = {
        'control assessment': 'run/assessment.json', 'control remote.log': 'remote.log', 'control subject-pins.json': 'run/subject-pins.json'}
    shards = [os.path.join(d, 'counted-s0'), os.path.join(d, 'counted-s1')]
    cells = []
    for row, rel in rows.items():
        for col in COLS:
            rm(d)
            c, o = os.path.join(d, 'c'), os.path.join(d, 'o')
            make(c), make(o, rid=otherid, commit=C2)
            for s in shards:
                wj(os.path.join(s, 'run', 'subject-pins.json'), {'artifactSha256': PINS, 'configSha256': CONF})
            files = [os.path.join(c, x) for x in ('run/assessment.json', 'remote.log', 'run/subject-pins.json')]
            row_digests = [digest(f) for f in files]
            target = os.path.join(c, rel)
            if col == 'absent':
                rm(target)
            elif col == 'empty':
                wt(target, '')
            elif col == 'wrong-subject':
                make(c, pins=PINS2)  # the whole control on another subject, and the row re-bound to it
                row_digests = [digest(f) for f in files]
            elif col == 'other-run':
                # another control run's file, and the row bound AFTER the mix (its digests match): content must refuse
                shutil.copy(os.path.join(o, rel), target)
                row_digests = [digest(f) for f in files]
            elif col == 'stale-rerun':
                make(c)  # rerun into the same dir after the row was bound: rewrite with a later report
                with open(target, 'a') as f:
                    f.write('\n' if rel != 'run/assessment.json' else ' ')
            tsv = os.path.join(d, 'controls.tsv')
            wt(tsv, '\t'.join(['R-1', files[0], runid, *row_digests]) + '\n')
            spec = {'shards': shards, 'tsv': tsv, 'missing': ['R-1']}
            r = sh('node', '--import', f'file://{TSX}/dist/esm/index.mjs', os.path.join(FX, 'judge.mts'), json.dumps(spec))
            try:
                v = json.loads(r.stdout.strip().splitlines()[-1])
                got = 'admitted' if v[0]['admitted'] else 'refused'
                why = v[0]['reason']
            except Exception:  # noqa: BLE001
                got, why = 'error', (r.stderr or r.stdout)[-200:]
            cells.append((row, col, 'admitted' if col == 'right' else 'refused', got, why))
    # the rows an operator re-recorded stay admitted under the binding: judged read-only, with the counted pins set to each
    # control's own pins, only when PDPP_GATE_CONTROLS_TSV_FOR_TABLE names a controls file (live operator state, not a fixture)
    if os.environ.get('PDPP_GATE_CONTROLS_TSV_FOR_TABLE'):
        r = sh('node', '--import', f'file://{TSX}/dist/esm/index.mjs', os.path.join(HERE, 'judge-real.mts'),
               env=dict(os.environ, PDPP_GATE_CONTROLS_TSV=os.environ['PDPP_GATE_CONTROLS_TSV_FOR_TABLE']))
        try:
            real = [json.loads(l) for l in r.stdout.strip().splitlines()]
        except Exception:  # noqa: BLE001
            real = []
        for v in real or [{'rule': '(none read)', 'admitted': False, 'reason': r.stderr[-160:]}]:
            cells.append((f'control row as recorded: {v["rule"]}', 'right', 'admitted', 'admitted' if v['admitted'] else 'refused', v['reason']))
    else:
        cells.append(('control rows as recorded by the operator', 'right', 'n/a', 'n/a',
                      'live operator state, not a fixture: set PDPP_GATE_CONTROLS_TSV_FOR_TABLE to judge it read-only'))
    # H7a: a counted shard without pins is not dropped
    rm(d)
    make(os.path.join(d, 'c'))
    wj(os.path.join(shards[0], 'run', 'subject-pins.json'), {'artifactSha256': PINS, 'configSha256': CONF})
    os.makedirs(os.path.join(shards[1], 'run'), exist_ok=True)
    files = [os.path.join(d, 'c', x) for x in ('run/assessment.json', 'remote.log', 'run/subject-pins.json')]
    tsv = os.path.join(d, 'controls.tsv')
    wt(tsv, '\t'.join(['R-1', files[0], runid, *[digest(f) for f in files]]) + '\n')
    r = sh('node', '--import', f'file://{TSX}/dist/esm/index.mjs', os.path.join(FX, 'judge.mts'), json.dumps({'shards': shards, 'tsv': tsv, 'missing': ['R-1']}))
    try:
        v = json.loads(r.stdout.strip().splitlines()[-1])
        got, why = ('admitted' if v[0]['admitted'] else 'refused'), v[0]['reason']
    except Exception:  # noqa: BLE001
        got, why = 'error', (r.stderr or r.stdout)[-200:]
    cells.append(('counted shard pins (H7a)', 'absent', 'refused', got, why))
    # unbound (3-column) row and duplicate rows
    for label, text in (('control row unbound (H7b)', '\t'.join(['R-1', files[0], runid]) + '\n'),
                        ('control row duplicate', ('\t'.join(['R-1', files[0], runid, *[digest(f) for f in files]]) + '\n') * 2)):
        wj(os.path.join(shards[1], 'run', 'subject-pins.json'), {'artifactSha256': PINS, 'configSha256': CONF})
        wt(tsv, text)
        r = sh('node', '--import', f'file://{TSX}/dist/esm/index.mjs', os.path.join(FX, 'judge.mts'), json.dumps({'shards': shards, 'tsv': tsv, 'missing': ['R-1']}))
        try:
            v = json.loads(r.stdout.strip().splitlines()[-1])
            got, why = ('admitted' if any(x['admitted'] for x in v) else 'refused'), v[0]['reason']
        except Exception:  # noqa: BLE001
            got, why = 'error', (r.stderr or r.stdout)[-200:]
        cells.append((label, 'wrong-subject' if 'unbound' in label else 'other-run', 'refused', got, why))
    # Dot P1: a coherent wrong-run set. All three files from one other control run (same product pins as the counted run,
    # digests bound to them), under a row that names this control run: the content names the other run, so it refuses.
    rm(d)
    make(os.path.join(d, 'c')), make(os.path.join(d, 'o'), rid=otherid, commit=C2)
    for s in shards:
        wj(os.path.join(s, 'run', 'subject-pins.json'), {'artifactSha256': PINS, 'configSha256': CONF})
    files = [os.path.join(d, 'o', x) for x in ('run/assessment.json', 'remote.log', 'run/subject-pins.json')]
    wt(tsv, '\t'.join(['R-1', files[0], runid, *[digest(f) for f in files]]) + '\n')
    r = sh('node', '--import', f'file://{TSX}/dist/esm/index.mjs', os.path.join(FX, 'judge.mts'), json.dumps({'shards': shards, 'tsv': tsv, 'missing': ['R-1']}))
    try:
        v = json.loads(r.stdout.strip().splitlines()[-1])
        got, why = ('admitted' if v[0]['admitted'] else 'refused'), v[0]['reason']
    except Exception:  # noqa: BLE001
        got, why = 'error', (r.stderr or r.stdout)[-200:]
    cells.append(('control row: a coherent other control run under this run id', 'other-run', 'refused', got, why))
    return cells


JUDGE_MTS = '''import { isolatedControls } from "%s";
const spec = JSON.parse(process.argv[2]);
console.log(JSON.stringify(isolatedControls(spec.shards, { required: [] }, new Set(spec.missing), spec.tsv)));
''' % os.path.join(HERE, 'isolated-controls.mts')


def consumer_cells():
    """The four consumers on a run gate.py refuses: non-zero, nothing written. The run name cannot exist in V."""
    cells = []
    run = 'nosuchrun-01010000'
    V = gate.official()['V']
    before = set(os.listdir(V))
    r = sh('bash', os.path.join(HERE, 'pagejoin.sh'), run, env=dict(os.environ, JOIN=os.path.join(FX, 'no-such-join.mts')))
    cells.append(('consumer: page join (pagejoin.sh)', 'absent', 'non-zero, nothing written',
                  'non-zero, nothing written' if r.returncode != 0 and set(os.listdir(V)) == before else f'exit {r.returncode}', r.stderr[-160:]))
    r = sh('bash', os.path.join(HERE, 'pagejoin.sh'), 'pairwf-12120602', os.path.join(FX, 'statements'), env=dict(os.environ, JOIN=os.path.join(FX, 'no-such-join.mts')))
    cells.append(('consumer: page join (pagejoin.sh)', 'other-run', 'non-zero, nothing written',
                  'non-zero, nothing written' if r.returncode != 0 and set(os.listdir(V)) == before else f'exit {r.returncode}', 'a second argument (a statements dir) ' + r.stderr[-120:]))
    sr = os.path.join(V, run + '-s0', 'run', 'evidence', 'private', 'results.json')
    kit = os.path.join(gate.official()['CACHE'], 'kit-cc6856f6a355')
    suite = os.path.join(gate.official()['CACHE'], 'suite-46732df0c83e')
    wt(os.path.join(kit, 'conformance', 'vana-personal-server.target.json'), '{}\n')  # run.sh reaches the gate only inside a kit cache
    r = sh('bash', os.path.join(HERE, 'run.sh'), '/nonexistent/report.json', sr, kit, suite)
    cells.append(('consumer: admit (run.sh via admit-gate.sh)', 'absent', 'non-zero, nothing written',
                  'non-zero, nothing written' if r.returncode != 0 and 'SUMMARY-BEGIN' not in r.stdout else f'exit {r.returncode}', r.stderr[-160:]))
    env = dict(os.environ, ADMIT_STATEMENTS_DIR=os.path.join(FX, 'throwaway'))
    r = sh('bash', os.path.join(HERE, 'run.sh'), '/nonexistent/report.json', sr, kit, suite, env=env)
    cells.append(('consumer: admit (run.sh via admit-gate.sh)', 'other-run', 'non-zero, nothing written',
                  'non-zero, nothing written' if r.returncode != 0 and 'SUMMARY-BEGIN' not in r.stdout else f'exit {r.returncode}', 'inherited ADMIT_STATEMENTS_DIR: ' + r.stderr[-120:]))
    spec = importlib.util.spec_from_file_location('aw', os.path.join(HERE, 'admit_write.py'))
    aw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aw)
    aw.OUT = os.path.join(FX, 'admit-out.txt')
    rm(aw.OUT)
    msg = aw.write(run, None, force=True)
    cells.append(('consumer: tally (admit_write.write)', 'absent', 'non-zero, nothing written',
                  'non-zero, nothing written' if not msg.startswith('admit: wrote') and not os.path.exists(aw.OUT) else msg, msg[:160]))
    r = sh('python3', '-c', f'''
import importlib.util, runpy, sys
spec = importlib.util.spec_from_file_location("g", {GATE!r}); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
g.resolve = lambda run, p=None, node=None: (_ for _ in ()).throw(KeyError("unforeseen"))
sys.argv = ["gate.py", "x-01010000"]
sys.exit(g.main(["x-01010000"]))
''')
    cells.append(('gate CLI: an unforeseen exception', 'wrong-subject', 'non-zero, nothing written',
                  'non-zero, nothing written' if r.returncode == 3 else f'exit {r.returncode}', r.stderr[-160:]))
    return cells


FINAL_CHECK_DRIVER = r'''
import importlib.util, json, os, runpy, sys
spec = json.loads(sys.argv[1])
real = importlib.util.spec_from_file_location
seen = {"env_at_load": {}, "writes": 0}
class Refused(Exception): pass
def resolve(run, p=None, node=None):
    if spec["gate"] == "refuse": raise Refused("fixture refusal")
    return {"mode": spec["gate"], "shards": ["a", "b"], "signedDir": spec.get("signedDir")}
def gate_line(g): return f"# gate.py: {g['mode']}, {len(g['shards'])} shards; signed statements: {g['signedDir'] or 'none'}"
def write(run, interim=None, force=False):
    seen["writes"] += 1
    if spec.get("header") is not None:
        with open(spec["out"], "w") as f: f.write(spec["header"] + "\nmissing: 0\n# missing ids: \n")
    return spec.get("msg", "admit: wrote x")
def fake(name, path, *a, **k):
    s = real(name, path, *a, **k)
    if path.endswith("/gate.py"):
        def ex(m):
            seen["env_at_load"]["gate"] = os.environ.get("ADMIT_STATEMENTS_DIR")
            m.__dict__.update(Refused=Refused, resolve=resolve)
        s.loader.exec_module = ex
    if path.endswith("/admit_write.py"):
        def ex(m):
            seen["env_at_load"]["admit_write"] = os.environ.get("ADMIT_STATEMENTS_DIR")
            m.__dict__.update(write=write, OUT=None, gate_line=gate_line)
        s.loader.exec_module = ex
    return s
importlib.util.spec_from_file_location = fake
code = None
try:
    runpy.run_path(spec["final_check"], run_name="__main__")
except SystemExit as e:
    code = e.code
print("RESULT " + json.dumps({"exit": code, "writes": seen["writes"], "env": seen["env_at_load"]}))
'''


def run_final_check(spec, env_extra=None):
    """final-check.py with gate.py and admit_write.py replaced by stubs (the stubs record what they saw). A fixture lead
    state holds one complete run, so final-check reaches the gate."""
    run = 'pairwf-01010000'
    wt(os.path.join(os.environ['PDPP_GATE_LEAD'], 'tally', 'runs.tsv'), 'header\n' + '\t'.join(['x'] * 17 + [run]) + '\n')
    wt(os.path.join(os.environ['PDPP_GATE_V'], run + '.page.json'), '{}\n')
    spec = dict(spec, final_check=os.path.join(HERE, 'final-check.py'), out=os.path.join(os.environ['PDPP_GATE_FINAL_OUT'], 'final-admit', run + '.txt'))
    os.makedirs(os.path.dirname(spec['out']), exist_ok=True)
    rm(spec['out'])
    r = sh('python3', '-c', FINAL_CHECK_DRIVER, json.dumps(spec), env=dict(os.environ, **(env_extra or {})))
    rm(os.path.join(os.environ['PDPP_GATE_V'], run + '.page.json'))
    lines = r.stdout.strip().splitlines()
    res = json.loads(lines[-1][len('RESULT '):]) if lines and lines[-1].startswith('RESULT ') else {}
    return res, [l for l in lines if not l.startswith('RESULT ')], r.stderr[-160:]


def final_check_cells():
    cells = []
    res, out, err = run_final_check({'gate': 'refuse'})
    ok = res.get('exit') == 1 and res.get('writes') == 0 and any('WAIT: gate.py refused' in l for l in out)
    cells.append(('consumer: final-check.py', 'absent', 'non-zero, nothing written',
                  'non-zero, nothing written' if ok else f'{res} {out[-1:]}', ' | '.join(out[-2:])[:160] or err))
    # D2-2: an inherited statements dir is gone before any gate or admissions code is loaded
    res, out, err = run_final_check({'gate': 'unsigned', 'msg': 'admit: REFUSED fixture'}, {'ADMIT_STATEMENTS_DIR': os.path.join(FX, 'throwaway')})
    seen = res.get('env', {})
    cells.append(('final-check.py: inherited ADMIT_STATEMENTS_DIR is gone when gate.py and admit_write.py load', 'other-run',
                  'gate None, admit_write None', f'gate {seen.get("gate", "?")}, admit_write {seen.get("admit_write", "?")}'.replace("'", ''), err))
    # D2-3: the writer's own gate answer must be the one final-check reported on
    sdir = os.path.join(FX, 'signed-dir')
    for label, gate_mode, header in (
            ('final-check.py: the writer gated unsigned but final-check saw signed', 'signed', '# gate.py: unsigned, 2 shards; signed statements: none'),
            ('final-check.py: the writer gated signed but final-check saw unsigned', 'unsigned', f'# gate.py: signed, 2 shards; signed statements: {sdir}'),
            ('final-check.py: the writer wrote no gate line', 'unsigned', '# nothing')):
        res, out, err = run_final_check({'gate': gate_mode, 'signedDir': sdir if gate_mode == 'signed' else None, 'header': header})
        ok = res.get('exit') == 1 and any('WAIT: the gate answered differently' in l for l in out)
        cells.append((label, 'stale-rerun', 'WAIT, exit 1', 'WAIT, exit 1' if ok else f'{res} {out[-1:]}', ' | '.join(out[-1:])[:160] or err))
    return cells


STUB_GATE = '''import json, os, sys
mode = os.environ["STUB_MODE"]
with open(os.environ["STUB_LOG"], "a") as f: f.write(" ".join(sys.argv[1:]) + "\\n")
H = ("a" * 40, "b" * 40)
if sys.argv[2] == "--heads":
    print(*H)
    sys.exit(3 if mode == "heads-print-then-fail" else 0)
if mode == "env-refuse":
    sys.exit(3)
kit = ("c" * 40) if mode == "heads-change" else H[1]
cache = os.environ["PDPP_GATE_CACHE"]
for k, v in (("MODE", "unsigned"), ("SHARDS", ""), ("SUITE", H[0]), ("KIT", kit), ("PS_COMMIT", "d" * 40), ("PS_TREE", "e" * 40),
             ("KIT_CONFORMANCE", cache + "/kit-" + H[1][:12] + "/conformance"), ("SIGNED_DIR", ""), ("SUBJECT_PINS", "")):
    print(f"GATE_{k}={v}")
'''


def pagejoin_cells(kit):
    """pagejoin.sh on the official path with a stub gate.py beside copies of the scripts (they find their gate by their own
    location): the gate's exit status is what decides, whatever it printed, and heads must agree between its two calls."""
    cells = []
    d = os.path.join(FX, 'stub-gate')
    rm(d)
    os.makedirs(d)
    for n in ('pagejoin.sh', 'static-rows-env.sh'):
        shutil.copy(os.path.join(HERE, n), d)
    wt(os.path.join(d, 'gate.py'), STUB_GATE)
    V, CACHE = os.environ['PDPP_GATE_V'], os.environ['PDPP_GATE_CACHE']
    for sub in ('suite-' + 'a' * 12, 'kit-' + 'b' * 12):
        wt(os.path.join(CACHE, sub, '.ok'), '')
    wt(os.path.join(CACHE, 'kit-' + 'b' * 12, 'conformance', 'vana-personal-server.target.json'), '{}\n')
    for label, mode, want_rc, want_calls in (
            ('consumer: page join, gate --heads prints heads then exits non-zero', 'heads-print-then-fail', 75, 'only --heads'),
            ('consumer: page join, gate --env refuses after --heads passed', 'env-refuse', 75, 'heads then env'),
            ('consumer: page join, the gate\'s heads change between its two calls', 'heads-change', 75, 'heads then env')):
        log = os.path.join(d, 'calls.log')
        rm(log)
        before = set(os.listdir(V))
        r = sh('bash', os.path.join(d, 'pagejoin.sh'), 'pairwf-01010000', env=dict(
            os.environ, STUB_MODE=mode, STUB_LOG=log, JOIN=os.path.join(FX, 'no-such-join.mts'), PDPP_GATE_PSR=os.path.join(FX, 'kitrepo'),
            PAGEJOIN_DEPS=os.path.join(FX, 'no-deps')))
        calls = [l.split()[-1] for l in open(log).read().splitlines()] if os.path.exists(log) else []
        got_calls = 'only --heads' if calls == ['--heads'] else ('heads then env' if calls == ['--heads', '--env'] else ' '.join(calls))
        ok = r.returncode == want_rc and got_calls == want_calls and set(os.listdir(V)) == before
        cells.append((label, 'stale-rerun', f'exit {want_rc}, {want_calls}, nothing written',
                      f'exit {want_rc}, {want_calls}, nothing written' if ok else f'exit {r.returncode}, {got_calls}', r.stderr[-160:]))
    return cells


def static_rows_cells():
    """static-rows-env.sh: a bad input or a non-zero repin exit returns non-zero with nothing exported."""
    cells = []
    d = os.path.join(FX, 'static')
    rm(d)
    psr = os.path.join(d, 'psr')
    wt(os.path.join(psr, 'packages', 'x.txt'), 'x\n')
    g = ['git', '-C', psr, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', 'fixture ps']):
        sh(*g, *c)
    commit = sh('git', '-C', psr, 'rev-parse', 'HEAD').stdout.strip()
    tree = sh('git', '-C', psr, 'rev-parse', 'HEAD:packages').stdout.strip()
    kd = os.path.join(d, 'kit')
    for state, script, ps_commit, expect_rc in (
            ('right', f'console.log("HOLDING {tree} fixture");', commit, 0),
            ('absent', None, commit, 74),
            ('empty', '', commit, 75),
            ('wrong-subject', f'console.log("HOLDING {"0" * 40} fixture");', commit, 75),
            ('other-run', f'console.log("HOLDING {tree} fixture"); process.exit(1);', commit, 74),
            ('stale-rerun', f'console.log("HOLDING {tree} fixture");', 'not-a-commit', 71)):
        rm(kd)
        os.makedirs(os.path.join(kd, 'conformance', 'scripts'))
        os.makedirs(os.path.join(kd, 'conformance', 'src'), exist_ok=True)
        if script is not None:
            wt(os.path.join(kd, 'conformance', 'scripts', 'repin-static-rows.mjs'), script)
        cmd = (f'PS_COMMIT={ps_commit} PS_TREE={tree} KD={kd} PSR={psr} CACHE={d}/cache SIGNED_DIR= SUBJECT_PINS= '
               f'source {os.path.join(HERE, "static-rows-env.sh")}; rc=$?; '
               f'echo "RC $rc TREE ${{PDPP_VANA_TARGET_PACKAGES_TREE:-none}}"')
        r = sh('bash', '-c', cmd)
        line = (r.stdout.strip().splitlines() or ['RC ?'])[-1]
        rc = line.split()[1]
        exported = line.split()[-1] != 'none'
        got = 'exported' if rc == '0' and exported else ('non-zero, nothing exported' if rc != '0' and not exported else line)
        cells.append(('static-rows-env.sh (repin exit, inputs)', state,
                      'exported' if state == 'right' else 'non-zero, nothing exported', got, f'{line}; expected rc {expect_rc}'))
    # D1-4: a relative signed dir or pins path would be checked from one directory and read from another: refused, nothing exported
    for label, signed, pins in (('relative SIGNED_DIR', 'rel/signed', os.path.join(d, 'pins.json')),
                                ('relative SUBJECT_PINS', os.path.join(d, 'signed'), 'rel/pins.json')):
        for f in ('signed/subject.json', 'pins.json', 'rel/signed/subject.json', 'rel/pins.json'):  # every path resolves from d
            wt(os.path.join(d, f), '{}\n')
        cmd = (f'PS_COMMIT={commit} PS_TREE={tree} KD={kd} PSR={psr} CACHE={d}/cache SIGNED_DIR={signed} SUBJECT_PINS={pins} '
               f'source {os.path.join(HERE, "static-rows-env.sh")}; rc=$?; echo "RC $rc TREE ${{PDPP_VANA_TARGET_PACKAGES_TREE:-none}} SUBJ ${{PDPP_VANA_SUBJECT:-none}}"')
        line = (sh('bash', '-c', cmd, cwd=d).stdout.strip().splitlines() or ['RC ?'])[-1]
        cells.append(('static-rows-env.sh: ' + label, 'wrong-subject', 'non-zero, nothing exported',
                      'non-zero, nothing exported' if line.split()[1] != '0' and line.endswith('TREE none SUBJ none') else line, line))
    return cells


def _slot_pack(fx, pins=PINS, marker=None, link_to=None):
    """A one-hour slot pack measured in another slot (a real pack dir directly in V), linked in as RUN-s99 with the
    RUN.oneHourSlot marker naming its group, as quota-join.sh does."""
    pack = fx.shard('slotpack-' + fx.run.split('-')[-1], 0, pins=PINS)
    if pins != PINS:
        wj(os.path.join(pack, PINSF), {'artifactSha256': list(pins), 'configSha256': CONF})
    group = json.load(open(os.path.join(pack, MEASURE)))['group']
    if marker is not False:
        wt(os.path.join(fx.p['V'], fx.run + '.oneHourSlot'), (marker if marker is not None else '\n'.join(group)) + '\n')
    if link_to == 'outside':
        out = os.path.join(fx.root, 'outside-pack')
        shutil.copytree(pack, out)
        os.symlink(out, fx.s(99))
    else:
        os.symlink(pack, fx.s(99))


def _three_shards_without_s1(fx):
    wt(os.path.join(fx.p['V'], fx.run + '.nshards'), '3\n')
    fx.shard(fx.run, 2)
    rm(fx.s(1))


def _shard1_measure(fx, **kv):
    def edit(m):
        for k, v in kv.items():
            m[k] = v
    fx.edit(fx.f(MEASURE), edit)


# Dot read 07:0xZ (P1 coverage): one cell per gate condition, so each refusal is proved alone. (label, mutation, expected)
SINGLE = [
    ('run: .nshards holds 0', lambda fx: wt(os.path.join(fx.p['V'], fx.run + '.nshards'), '0\n'), 'refused'),
    ('run: a missing interior shard (s1 of s0..s2)', _three_shards_without_s1, 'refused'),
    ('bound: results.json group alone differs from measure.json group',
     lambda fx: fx.edit(fx.f(RESULTS), lambda r: r.update(group=['family:x'])), 'refused'),
    ('bound: the assessment reports a case results.json did not run',
     lambda fx: fx.edit(fx.f(ASSESS), lambda a: a['required'].append({'caseId': 'family-not-run-here', 'outcome': 'pass'})), 'refused'),
    ('shards differ: kit head of s1 alone',
     lambda fx: (_shard1_measure(fx, kit={'head': 'f' * 40}),
                 fx.edit(fx.f(RESULTS), lambda r: r['identity'].update(targetVersion='kit@' + 'f' * 40))), 'refused'),
    ('shards differ: suite ref of s1 alone', lambda fx: _shard1_measure(fx, suite={'ref': 'e' * 40}), 'refused'),
    ('shards differ: built packages tree of s1 (measure and product.txt agree)',
     lambda fx: fx.shard(fx.run, 1, tree=TREE2), 'refused'),
    ('s99: carried slot pack linked in with its marker (counted)', lambda fx: _slot_pack(fx), 'signed signedDir'),
    ('s99: link without the RUN.oneHourSlot marker', lambda fx: _slot_pack(fx, marker=False), 'refused'),
    ('s99: marker names another group', lambda fx: _slot_pack(fx, marker='family:x'), 'refused'),
    ('s99: link to a pack outside V', lambda fx: _slot_pack(fx, link_to='outside'), 'refused'),
    ('s99: the carried pack records other subject pins', lambda fx: _slot_pack(fx, pins=PINS2), 'refused'),
    ('signed: a shard wrote run/statements-void.txt', lambda fx: wt(fx.f('run/statements-void.txt'), 'void\n'), 'refused'),
    ('signed: subjectPinDigest not lowercase hex (same value, upper case, every shard)',
     lambda fx: all_shards(fx, lambda i: fx.edit(fx.f(ASSESS, i), lambda a: a.update(subjectPinDigest=a['subjectPinDigest'].upper()))),
     'refused'),
    ('noise floor: first line lacks the PS head',
     lambda fx: wt(fx.p['UNSTABLE'], f'# noise floor: kit {fx.kit[:9]} suite {S[:9]}\nrule\tA\n'), 'refused'),
    # lead ruling 07:2xZ (Dot P2): no silent downgrade once signing happened
    ('mode: signed-at.txt absent while SIGNED/statements.json exists', lambda fx: rm(fx.p['SIGNED_AT']), 'refused'),
    ('mode: signed-at.txt blank while SIGNED/statements.json exists', lambda fx: wt(fx.p['SIGNED_AT'], ' \n'), 'refused'),
    ('mode: signed-at.txt absent while SIGNED is an empty folder', lambda fx: (rm(fx.p['SIGNED_AT']), rm(fx.p['SIGNED']), os.makedirs(fx.p['SIGNED'])), 'refused'),
    ('mode: signed-at.txt absent while SIGNED is a dangling link',
     lambda fx: (rm(fx.p['SIGNED_AT']), rm(fx.p['SIGNED']), os.symlink(os.path.join(fx.root, 'nowhere'), fx.p['SIGNED'])), 'refused'),
    ('mode: signed-at.txt absent, no SIGNED folder (unsigned runs stay possible)',
     lambda fx: (rm(fx.p['SIGNED_AT']), rm(fx.p['SIGNED'])), 'unsigned'),
    ('mode: signed-at.txt is a folder (unreadable as text)', lambda fx: (rm(fx.p['SIGNED_AT']), os.makedirs(fx.p['SIGNED_AT'])), 'refused'),
]


def _new_year(signed_mtime, shard_start='2027-01-01T00:05:00Z'):
    """A run named pairwf-12312355 (Dec 31 23:55 UTC) whose shards started at shard_start; the signed files carry signed_mtime."""
    def mut(fx):
        for i in range(2):
            fx.shard(fx.run, i, started=shard_start, ran='2027-01-01T00:06:00Z', finished='2027-01-01T01:05:00Z')
            for rel in (RESULTS, ASSESS):
                t = calendar.timegm(time.strptime('2027-01-01T00:30:00Z', '%Y-%m-%dT%H:%M:%SZ'))
                os.utime(fx.f(rel, i), (t, t))
        t = calendar.timegm(time.strptime(signed_mtime, '%Y-%m-%dT%H:%M:%SZ'))
        for f in ('statements.json', 'trust-root.json', 'subject.json'):
            os.utime(os.path.join(fx.p['SIGNED'], f), (t, t))
    return mut


NEW_YEAR = [
    ('new year: signed files changed 1 Jan 00:10, after a run named for 31 Dec 23:55 (shards started 23:58)',
     _new_year('2027-01-01T00:10:00Z', '2026-12-31T23:58:00Z'), 'refused'),
    ('new year: signed files unchanged since 31 Dec 23:30 (before the run), shards started 1 Jan', _new_year('2026-12-31T23:30:00Z'), 'signed signedDir'),
]


def single_cells(kit, run, other):
    cells = []
    for label, mut, expect in SINGLE:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        mut(fx)
        try:
            g = gate.resolve(fx.run, p=fx.p)
            got, why = g['mode'] + (' signedDir' if g['signedDir'] else ''), ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        except Exception as e:  # noqa: BLE001
            got, why = 'error', f'{e.__class__.__name__}: {e}'
        cells.append((label, 'single', expect, got, why))
    for label, mut, expect in NEW_YEAR:
        fx = Fx(os.path.join(FX, 'cell'), kit, 'pairwf-12312355', 'otherrun-12312355')
        mut(fx)
        try:
            g = gate.resolve(fx.run, p=fx.p)
            got, why = g['mode'] + (' signedDir' if g['signedDir'] else ''), ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        except Exception as e:  # noqa: BLE001
            got, why = 'error', f'{e.__class__.__name__}: {e}'
        cells.append((label, 'single', expect, got, why))
    try:
        gate.resolve('pairwf', p=Fx(os.path.join(FX, 'cell'), kit, run, other).p)
        cells.append(('run: a run name with no -MMDDHHMM start', 'single', 'refused', 'resolved', ''))
    except gate.Refused as e:
        cells.append(('run: a run name with no -MMDDHHMM start', 'single', 'refused', 'refused', str(e)))
    return cells


AUDIT = r'''
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("g", sys.argv[1]); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
p = json.loads(sys.argv[2]); watch = json.loads(sys.argv[3])
opened = []
def hook(event, args):
    if event == "open" and isinstance(args[0], str) and any(os.path.abspath(args[0]).startswith(w) for w in watch):
        opened.append(os.path.abspath(args[0]))
sys.addaudithook(hook)
try:
    r = g.resolve(sys.argv[4], p=p); res = r["mode"]
except g.Refused as e:
    res = "refused"
print(json.dumps({"result": res, "opened": sorted(set(opened))}))
'''


def audit_cells(kit, run, other):
    """What the gate opens, by a Python audit hook on every open() (Dot P1: unsigned mode never opens signed files; the
    private key is never read)."""
    cells = []
    for label, setup, expect in (
            ('unsigned mode (no signed-at, no signed dir) opens no key, noise floor or signed file',
             lambda fx: (rm(fx.p['SIGNED_AT']), rm(fx.p['SIGNED'])), 'unsigned, opened none'),
            ('downgrade refusal (no signed-at, signed dir present) opens no signed file',
             lambda fx: rm(fx.p['SIGNED_AT']), 'refused, opened none'),
            ('signed mode never opens the private key signing-key.pem', lambda fx: None, 'signed, private key not opened')):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        priv = os.path.join(fx.root, 'signing-key.pem')
        wt(priv, 'FIXTURE PRIVATE KEY: never opened\n')
        setup(fx)
        unsigned_watch = [fx.p['SIGNED'], fx.p['PUB'], fx.p['UNSTABLE'], priv]
        r = sh('python3', '-c', AUDIT, GATE, json.dumps(fx.p), json.dumps(unsigned_watch), fx.run)
        try:
            v = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:  # noqa: BLE001
            cells.append((label, 'audit', expect, 'error', r.stderr[-200:]))
            continue
        if expect.startswith('signed'):
            got = f'{v["result"]}, ' + ('private key opened' if priv in v['opened'] else 'private key not opened')
        else:
            got = f'{v["result"]}, ' + ('opened none' if not v['opened'] else 'opened ' + ' '.join(os.path.basename(x) for x in v['opened']))
        cells.append((label, 'audit', expect, got, ' '.join(v['opened'])[:200]))
    return cells


def unit_cells():
    """test-isolated-controls.mts (the control judge's own unit tests; fixtures under TMPDIR), run from the suite checkout so
    tsx resolves. It was found stale on 12-14 (written for the pre-binding API: 8 of 8 failed) and is kept green here."""
    r = subprocess.run(['nice', '-n', '19', 'node', '--import', 'tsx', '--test', '--test-reporter=tap', os.path.join(HERE, 'test-isolated-controls.mts')],
                       cwd=SUITE, capture_output=True, text=True, timeout=600, env=dict(os.environ, TMPDIR=FX))
    n = {k: int((re.search(rf'^# {k} (\d+)', r.stdout, re.M) or [0, -1])[1]) for k in ('tests', 'pass', 'fail')}
    got = 'pass' if r.returncode == 0 and n['fail'] == 0 and n['pass'] == n['tests'] > 0 else f'{n}'
    return [('isolated-controls unit tests (test-isolated-controls.mts)', 'right', 'pass', got, r.stderr[-120:] or f'{n["pass"]} of {n["tests"]} pass')]


def heads_cell():
    """--heads skips the signed checks by design. Its only caller, pagejoin.sh, uses it to build caches and then joins only
    what `gate.py RUN --env` returns, refusing when the heads differ between the two calls (pagejoin.sh:33, 86-88)."""
    text = open(os.path.join(HERE, 'pagejoin.sh')).read()
    callers = []
    for path in tuple(os.path.join(HERE, n) for n in ('pagejoin.sh', 'admit-gate.sh', 'admit_write.py', 'run.sh', 'final-check.py', 'admit_run.py')):
        if '--heads' in open(path).read():
            callers.append(os.path.basename(path))
    ok = callers == ['pagejoin.sh'] and '"$GATE" "$n" --env' in text and 'the gate\'s heads changed between calls' in text
    return [('--heads: only pagejoin.sh calls it, and joins only what --env returns', 'audit', 'heads then --env',
             'heads then --env' if ok else 'callers ' + ' '.join(callers), ' '.join(callers))]


def admit_run_cell():
    """admit_run.py (tick.py's status admit) is a wrapper of admit_write.write, which calls gate.resolve first: a run the
    gate refuses gives 'admit: REFUSED' and no lead/admit-runs file."""
    run = 'nosuchrun-01010000'
    out = os.path.join(os.environ['PDPP_GATE_LEAD'], 'admit-runs', run + '.txt')
    r = sh('python3', os.path.join(HERE, 'admit_run.py'), run)
    got = 'refused, nothing written' if r.stdout.startswith('admit: REFUSED') and not os.path.exists(out) else (r.stdout or r.stderr)[:120]
    return [('consumer: status admit (admit_run.py -> admit_write.write)', 'absent', 'refused, nothing written', got, r.stdout[:160])]


# A row whose test file is not in this suite checkout may carry a reason (4th item): it counts n/a, with that reason, only
# while the file is absent; the day the file is present the row runs and must pass. Without a reason an absent file is an error.
LANE_C = ('the test and its fix are on lane/conf-c-ncontrols2-admit-1212 (suite f8c11e17ce) and not in lane/conf-product-1214; '
          'run against the lane code the test fails (checked 12-14), so this is an open finding of the suite lane, not of the gate')
SUITE_ROWS = [
    # (row, test file, test name pattern) — H3/H3b/NA: an observed result is never replaced by a hold, a rerun, a statement or
    # a declaration. Each is a suite unit test that fails on the code before its fix.
    ('H3 not-run + observedPass vs declaration', 'test/admissions-observed-not-run-1212.test.ts', 'a Not run case with an observed'),
    ('H3 not-run + violation vs declaration', 'test/admissions-observed-not-run-1212.test.ts', 'a Not run case with a witnessed violation'),
    ('H3b-1 rerun: family owner fully deselected keeps its observed result', 'test/rerun-owner-deselected-1212.test.ts', ''),
    ('H3b-1b legacy rerun: a not-run hold does not overwrite the previous error', 'test/rerun-legacy-hold-1212.test.ts', ''),
    ('G-H3-na-agree: observed NA + matching declaration', 'test/na-agree-declaration-1212.test.ts', 'agree', LANE_C),
    ('G-H3-na-parent: NA under a parent condition + declaration', 'test/na-agree-declaration-1212.test.ts', 'parent', LANE_C),
    ('G-H3-na-parent-fixed: per-record NA from the observed raw delivery', 'test/na-agree-declaration-1212.test.ts', 'fixed', LANE_C),
    ('7.15-4: Not run with its reason when only the 2777 security ending is declared absent', 'test/p7-715-4-not-run-reason-1212.test.ts', '', LANE_C),
]


def suite_cells():
    cells = []
    results = {}
    for row, test, pattern, *pending in SUITE_ROWS:
        if not os.path.exists(os.path.join(SUITE, test)):
            if pending:
                cells.append((row, 'wrong-subject', 'n/a', 'n/a', f'{test} absent: {pending[0]}'))
            else:
                cells.append((row, 'wrong-subject', 'pass', 'no test yet', test))
            continue
        if test not in results:
            r = subprocess.run(['nice', '-n', '19', 'node', '--import', 'tsx', '--test', '--test-reporter=tap', test], cwd=SUITE,
                               capture_output=True, text=True, timeout=900)
            results[test] = r.stdout
        tap = results[test]
        oks = [l for l in tap.splitlines() if (l.lstrip().startswith('ok ') or l.lstrip().startswith('not ok ')) and pattern in l and ' - ' in l]
        got = 'pass' if oks and all(l.lstrip().startswith('ok ') for l in oks) else ('no matching test' if not oks else 'fail')
        cells.append((row, 'wrong-subject', 'pass', got, f'{test} ({len(oks)} tests matching {pattern!r})'))
    return cells


def main():
    os.makedirs(FX, exist_ok=True)
    kit = build_kit_repo() if not os.path.isdir(os.path.join(FX, 'kitrepo', '.git')) else \
        sh('git', '-C', os.path.join(FX, 'kitrepo'), 'rev-parse', 'HEAD').stdout.strip()
    # the signed template is written, then the run starts in a later minute (the gate refuses a signed dir changed at or
    # after the run's start minute)
    rm(os.path.join(FX, 'signed-template'))
    wj(os.path.join(FX, 'signed-template', 'statements.json'), {'statements': []})
    wj(os.path.join(FX, 'signed-template', 'trust-root.json'), {'signers': {'fixture': PUBKEY}})
    wj(os.path.join(FX, 'signed-template', 'subject.json'), subject())
    wt(os.path.join(FX, 'judge.mts'), JUDGE_MTS)
    t = time.time()
    time.sleep(60 - t % 60 + 1)
    start = time.strftime('%m%d%H%M', time.gmtime())
    run, other = f'pairwf-{start}', f'otherrun-{start}'
    cells = []
    for name, row in ROWS.items():
        for col in COLS:
            if col != 'right' and row.get(col) is None:
                cells.append((name, col, 'n/a', 'n/a', NA.get((name, col), 'no reason given')))
                continue
            expect = 'unsigned' if (name, col) in UNSIGNED else ('signed signedDir' if col == 'right' else 'refused')
            got, why = gate_cell(name, col, kit, run, other)
            cells.append((name, col, expect, got, why))
    cells += single_cells(kit, run, other) + audit_cells(kit, run, other) + heads_cell() + unit_cells()
    cells += control_cells() + consumer_cells() + admit_run_cell() + final_check_cells() + static_rows_cells() + pagejoin_cells(kit)
    # Dot P2: the H3/H3b/NA rows are suite outcome tests, not signing-gate inputs; they are counted apart
    suite = suite_cells()
    rm(os.path.join(FX, 'cell'))

    def count(cs):
        return (sum(1 for c in cs if c[2] != 'n/a' and c[2] == c[3]), sum(1 for c in cs if c[2] != 'n/a' and c[2] != c[3]),
                sum(1 for c in cs if c[2] == 'n/a'))
    (npass, nfail, nna), (spass, sfail, _) = count(cells), count(suite)
    nerr = sum(1 for c in cells + suite if c[3] == 'error' or c[3] == 'no matching test' or c[3] == 'no test yet')
    lines = []
    for section, cs in (('gate', cells), ('suite', suite)):
        for row, col, exp, got, why in cs:
            ok = 'n/a' if exp == 'n/a' else ('PASS' if exp == got else 'FAIL')
            lines.append((section, row, col, exp, got, ok, ' '.join(str(why).split())[:300]))
    summary = (f'gate cells: {npass} pass, {nfail} fail, {nna} n/a; suite outcome tests: {spass} pass, {sfail} fail; '
               f'error cells (a cell that could not run): {nerr}')
    for section, row, col, exp, got, ok, why in lines:
        print(f'{ok:4} | {section} | {row} | {col} | expected {exp} | observed {got} | {why[:140]}')
    if TSV:
        with open(TSV, 'w') as f:
            f.write(f'# gate table test {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}; gate {GATE}; {summary}\n')
            f.write('section\trow\tcolumn\texpected\tobserved\tpass\tdetail\n')
            for line in lines:
                f.write('\t'.join(line) + '\n')
    print(summary + (f'  ->  {TSV}' if TSV else ''))
    return 0 if nfail == 0 and sfail == 0 and nerr == 0 else 1


if __name__ == '__main__':
    try:
        rc = main()
    finally:
        if not FX_GIVEN:
            shutil.rmtree(FX, ignore_errors=True)
    sys.exit(rc)
