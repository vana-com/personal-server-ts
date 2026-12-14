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
import calendar, importlib.util, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, time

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
os.environ.update(PDPP_GATE_TEST_MODE="1", PDPP_GATE_V=os.path.join(FX, 'cv/V'), PDPP_GATE_PLAN=os.path.join(FX, 'cv/PLAN'),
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

S = 'a' * 40                      # suite ref: replaced in main() by the commit of the fixture suite repo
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


def stamp(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(int(epoch)))


def archive(repo, commit, paths, dest):
    r = subprocess.run(['git', '-C', repo, 'archive', '--format=tar', commit, *paths], capture_output=True, timeout=120)
    assert r.returncode == 0, r.stderr
    os.makedirs(dest, exist_ok=True)
    tarfile.open(fileobj=io.BytesIO(r.stdout)).extractall(dest)
    wt(os.path.join(dest, '.ok'), '')
    os.makedirs(os.path.join(dest, 'node_modules'), exist_ok=True)


class Fx:
    """One fresh fixture world: V with run RUN (2 shards) and run OTHER (same subject, other cases), the plan, the kit cache,
    a git repo holding the kit's subject-pins.mjs at KIT, the signed dir, the public key, signed-at.txt and the unstable list."""

    def __init__(self, root, kit, run, other):
        rm(root)
        self.root, self.kit, self.run, self.other = root, kit, run, other
        self.p = {k: os.path.join(root, k) for k in ('V', 'PLAN', 'CACHE', 'SIGNED')}
        self.p.update(PUB=os.path.join(root, 'signing-key.pem.pub'), SIGNED_AT=os.path.join(root, 'signed-at.txt'),
                      UNSTABLE=os.path.join(root, 'unstable.tsv'), PSR=os.path.join(FX, 'kitrepo'), PDPP=os.path.join(FX, 'pdpprepo'), TEST=False)
        for k in ('V', 'PLAN'):
            os.makedirs(self.p[k])
        # the signed side is copied from a template written a minute before the run started (copy2 keeps its mtime)
        shutil.copytree(os.path.join(FX, 'signed-template'), self.p['SIGNED'], copy_function=shutil.copy2)
        # the caches are what the pagejoin builds: a git archive of the commit (+ the .ok marker and a node_modules link, both ignored)
        archive(os.path.join(FX, 'kitrepo'), kit, ['conformance'], os.path.join(self.p['CACHE'], 'kit-' + kit[:12]))
        archive(os.path.join(FX, 'pdpprepo'), S, list(gate.SUITE_PATHS), os.path.join(self.p['CACHE'], 'suite-' + S[:12]))
        wt(self.p['PUB'], PUBKEY + '\n')
        # signed-at.txt: one UTC stamp, the second the signed files were written (they are copied from the template)
        wt(self.p['SIGNED_AT'], stamp(max(os.path.getmtime(os.path.join(self.p['SIGNED'], f)) for f in gate.SIGNED_FILES)) + '\n')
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


def build_suite_repo():
    repo = os.path.join(FX, 'pdpprepo')
    for rel, text in (('packages/conformance-suite/src/a.ts', 'export const a = 1;\n'), ('packages/reference-contract/b.ts', 'export const b = 2;\n'),
                      ('packages/list-envelope/c.ts', 'export const c = 3;\n'), ('package.json', '{}\n'), ('pnpm-lock.yaml', 'lockfileVersion: 9\n')):
        wt(os.path.join(repo, rel), text)
    g = ['git', '-C', repo, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', 'fixture suite']):
        r = sh(*g, *c)
        assert r.returncode == 0, r.stderr
    return sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()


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
G = {"run": "pairwf-01010000", "mode": spec["gate"], "testRun": bool(spec.get("testRun")), "kit": "k" * 40, "suite": "s" * 40,
     "psCommit": "p" * 40, "shards": ["a", "b"], "shardsHash": "h" * 64, "signedDir": spec.get("signedDir"), "digest": spec.get("digest", "d" * 64)}
def resolve(run, p=None, node=None):
    if spec["gate"] == "refuse": raise Refused("fixture refusal")
    return dict(G)
def page_ok(path, g):
    if spec.get("page") == "bad": raise Refused("fixture: unmarked page")
def write(run, interim=None, force=False):
    seen["writes"] += 1
    if spec.get("edit") is not None:
        line = spec["line"]
        EDITS = {"none": line, "nothing": "# nothing",
                 "unsigned": line.replace(", signed,", ", unsigned,").replace("signed statements: " + str(G["signedDir"]), "signed statements: none"),
                 "digest": line.rsplit("digest ", 1)[0] + "digest " + "e" * 64, "heads": line.replace("kit " + "k" * 12, "kit " + "z" * 12),
                 "shards": line.replace("#" + "h" * 12, "#" + "i" * 12)}
        with open(spec["out"], "w") as f: f.write(EDITS[spec["edit"]] + "\nmissing: 0\n# missing ids: \n")
    return spec.get("msg", "admit: wrote x")
def fake(name, path, *a, **k):
    s = real(name, path, *a, **k)
    if path.endswith("/gate.py"):
        def ex(m):
            seen["env_at_load"]["gate"] = os.environ.get("ADMIT_STATEMENTS_DIR")
            m.__dict__.update(Refused=Refused, resolve=resolve, page_ok=page_ok)
        s.loader.exec_module = ex
    if path.endswith("/admit_write.py"):
        inner = s.loader.exec_module
        def ex(m):
            seen["env_at_load"]["admit_write"] = os.environ.get("ADMIT_STATEMENTS_DIR")
            inner(m)   # the real module (its gate_line is the one under test), with its write replaced
            m.__dict__.update(write=write, OUT=None)
            spec["line"] = m.gate_line(G)
        s.loader.exec_module = ex
    return s
importlib.util.spec_from_file_location = fake
code = None
try:
    runpy.run_path(spec["final_check"], run_name="__main__")
except SystemExit as e:
    code = e.code
print("RESULT " + json.dumps({"exit": code, "writes": seen["writes"], "env": seen["env_at_load"], "line": spec.get("line")}))
'''


def run_final_check(spec, env_extra=None):
    """final-check.py with gate.py replaced by a stub and admit_write.py's write replaced (its gate_line is the real one). A
    fixture lead state holds one complete run, so final-check reaches the gate."""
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
    # P1-1, P1-3: a page not joined under this gate answer, and a test run, are never counted (nothing written)
    for label, spec in (('final-check.py: a page that is not the gated join', {'gate': 'unsigned', 'page': 'bad'}),
                        ('final-check.py: a test run is never counted', {'gate': 'unsigned', 'testRun': True})):
        res, out, err = run_final_check(spec)
        ok = res.get('exit') == 1 and res.get('writes') == 0 and any(l.startswith('WAIT') for l in out)
        cells.append((label, 'other-run', 'WAIT, exit 1, nothing written', 'WAIT, exit 1, nothing written' if ok else f'{res} {out[-1:]}', ' | '.join(out[-1:])[:160] or err))
    # D2-3 / P1-6: the writer's own gate line must be the whole line of final-check's answer (run, heads, shards, dir, digest)
    sdir = os.path.join(FX, 'signed-dir')
    for label, gate_mode, edit in (
            ('the writer gated unsigned but final-check saw signed', 'signed', 'unsigned'),
            ('the writer wrote no gate line', 'unsigned', 'nothing'),
            ('the writer gated another digest (same mode, shard count and dir)', 'unsigned', 'digest'),
            ('the writer gated other heads (same mode, shard count and dir)', 'unsigned', 'heads'),
            ('the writer gated another shard list (same count)', 'unsigned', 'shards')):
        res, out, err = run_final_check({'gate': gate_mode, 'signedDir': sdir if gate_mode == 'signed' else None, 'edit': edit})
        ok = res.get('exit') == 1 and any('WAIT: the gate answered differently' in l for l in out)
        cells.append(('final-check.py: ' + label, 'stale-rerun', 'WAIT, exit 1', 'WAIT, exit 1' if ok else f'{res.get("exit")} {out[-1:]}', ' | '.join(out[-1:])[:160] or err))
    return cells


STUB_GATE = '''import json, os, sys
mode = os.environ["STUB_MODE"]
with open(os.environ["STUB_LOG"], "a") as f: f.write(" ".join(sys.argv[1:]) + "\\n")
if sys.argv[1] == "--verify-cache":
    sys.exit(3 if mode == "cache-bad" else 0)
SUITE, KIT, C, TREE = (os.environ[k] for k in ("STUB_SUITE", "STUB_KIT", "STUB_PSC", "STUB_TREE"))
if sys.argv[2] == "--heads":
    print(SUITE, KIT)
    sys.exit(3 if mode == "heads-print-then-fail" else 0)
if sys.argv[2] == "--verify":
    n = sum(1 for l in open(os.environ["STUB_LOG"]) if " --verify " in l)
    sys.exit(3 if (mode == "verify-fails-first" and n == 1) or (mode == "verify-fails-late" and n == 2) else 0)
if mode == "env-refuse":
    sys.exit(3)
V, cache = os.environ["PDPP_GATE_V"], os.environ["PDPP_GATE_CACHE"]
kit = ("c" * 40) if mode == "heads-change" else KIT
for k, v in (("MODE", "unsigned"), ("SHARDS_JSON", json.dumps([V + "/" + sys.argv[1] + "-s0"])), ("SUITE", SUITE), ("KIT", kit), ("PS_COMMIT", C), ("PS_TREE", TREE),
             ("KIT_CONFORMANCE", cache + "/kit-" + KIT[:12] + "/conformance"), ("SIGNED_DIR", ""), ("SUBJECT_PINS", ""), ("DIGEST", "f" * 64),
             ("TEST", "1" if mode == "test-run" else "")):
    print(f"GATE_{k}='{v}'")
'''
STUB_JOIN = '''import { appendFileSync, writeFileSync } from "node:fs";
const out = process.argv[4];
writeFileSync(out, JSON.stringify({ stub: true }));
writeFileSync(out + ".private.json", JSON.stringify({ counts: { selected: { pass: 1, warning: 0, fail: 0, inconclusive: 0, "not-run": 0, error: 0 } }, records: [], slots: [] }));
writeFileSync(out + ".unrun-family.json", "[]");
writeFileSync(out + ".joinmarker", process.env.NODE_OPTIONS ?? "no NODE_OPTIONS");
'''
PJ_FILES = ('pagejoin.sh', 'admit-gate.sh', 'static-rows-env.sh', 'node-env.sh')


def pagejoin_world():
    """A kit/PS fixture repo (packages/ and conformance/ in one commit), a stub gate.py and join program beside copies of the page
    join scripts (they find their siblings by their own location), and a deps folder that holds the real tsx."""
    d = os.path.join(FX, 'pj')
    rm(d)
    repo = os.path.join(d, 'repo')
    wt(os.path.join(repo, 'packages', 'x.txt'), 'x\n')
    wt(os.path.join(repo, 'conformance', 'vana-personal-server.target.json'), '{"u": "${SOME_URL}", "t": "${SOME_TOKEN}"}\n')
    wt(os.path.join(repo, 'conformance', 'scripts', 'repin-static-rows.mjs'),
       'const i = process.argv.indexOf("--tree"); console.log(`HOLDING ${process.argv[i + 1]} fixture`);\n')
    wt(os.path.join(repo, 'conformance', 'src', 'vana-ps-inapplicable.ts'), 'export {};\n')
    g = ['git', '-C', repo, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', 'fixture pj']):
        assert sh(*g, *c).returncode == 0
    commit = sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()
    tree = sh('git', '-C', repo, 'rev-parse', 'HEAD:packages').stdout.strip()
    gd = os.path.join(d, 'gatedir')
    for n in PJ_FILES:
        shutil.copy(os.path.join(HERE, n), gd + '/' if os.path.isdir(gd) else (os.makedirs(gd) or gd + '/'))
    wt(os.path.join(gd, 'gate.py'), STUB_GATE)
    wt(os.path.join(gd, 'join-group-packs.mts'), STUB_JOIN)
    os.makedirs(os.path.join(d, 'deps', 'node_modules'))
    os.symlink(TSX, os.path.join(d, 'deps', 'node_modules', 'tsx'))
    return d, repo, commit, tree, gd


def pagejoin_cell(world, label, mode, want, scratch=False):
    d, repo, commit, tree, gd = world
    run = 'pairwf-01010000'
    V, CACHE = os.path.join(d, 'V'), os.path.join(d, 'CACHE')
    for x in (V, CACHE):
        rm(x)
        os.makedirs(x)
    shard = os.path.join(V, run + '-s0')
    wj(os.path.join(shard, 'measure.json'), {'suite': {'ref': S}, 'kit': {'head': commit}})
    wj(os.path.join(shard, 'run', 'evidence', 'private', 'results.json'), {})
    wt(os.path.join(shard, 'product.txt'), f'product: PS fixture {commit} (packages tree {tree})\n')
    log = os.path.join(d, 'calls.log')
    rm(log)
    before = set(os.listdir(V))
    env = dict(os.environ, STUB_MODE=mode, STUB_LOG=log, STUB_SUITE=S, STUB_KIT=commit, STUB_PSC=commit, STUB_TREE=tree,
               PDPP_GATE_V=V if not scratch else os.path.join(d, 'officialV'), PDPP_GATE_CACHE=CACHE, PDPP_GATE_PSR=repo,
               PDPP_GATE_PDPP=os.path.join(FX, 'pdpprepo'), PAGEJOIN_DEPS=os.path.join(d, 'deps'), NODE_OPTIONS='--no-warnings')
    if scratch:
        env['V'] = V
        os.makedirs(env['PDPP_GATE_V'], exist_ok=True)
    r = sh('bash', os.path.join(gd, 'pagejoin.sh'), run, env=env)
    page = os.path.join(V, run + '.page.json')
    files = {n: os.path.exists(page + e) for n, e in (('page', ''), ('private', '.private.json'), ('unrun', '.unrun-family.json'))}
    files['txt'] = os.path.exists(os.path.join(V, run + '.page.txt'))
    joined = os.path.exists(page + '.joinmarker')
    mark = None
    if files['private']:
        mark = json.load(open(page + '.private.json')).get('gateAnswer')
    calls = [l.split() for l in open(log).read().splitlines()] if os.path.exists(log) else []
    got = {'rc': r.returncode, 'joined': joined, 'pages': sorted(k for k, v in files.items() if v), 'mark': mark,
           'node_options_leaked': joined and open(page + '.joinmarker').read() != 'no NODE_OPTIONS'}
    ok = all(got.get(k) == v for k, v in want.items())
    return (label, 'stale-rerun', json.dumps(want, sort_keys=True), json.dumps({k: got[k] for k in want}, sort_keys=True) if not ok else json.dumps(want, sort_keys=True),
            ' '.join(r.stderr.split())[-160:] + (' ' + ' '.join(open(os.path.join(V, run + '.page.err')).read().split())[:300] if os.path.exists(os.path.join(V, run + '.page.err')) else ''))


def admit_gate_cells():
    """admit-gate.sh (sourced by run.sh) on a stub gate: the caller's gate-answer digest is compared at read time; a test run is not counted."""
    cells = []
    d, repo, commit, tree, gd = pagejoin_world()
    run = 'pairwf-01010000'
    V, CACHE = os.path.join(d, 'V'), os.path.join(d, 'CACHE')
    os.makedirs(V)
    kd = os.path.join(CACHE, 'kit-' + commit[:12])
    shutil.copytree(os.path.join(repo, 'conformance'), os.path.join(kd, 'conformance'))
    wt(os.path.join(kd, 'conformance', 'vana-personal-server.target.json'), '{}\n')
    sr = os.path.join(V, run + '-s0', 'run', 'evidence', 'private', 'results.json')
    wj(sr, {})
    log = os.path.join(d, 'calls.log')
    for label, mode, extra, expect in (
            ('the caller\'s digest is the gate\'s', 'ok', {'PDPP_GATE_EXPECT_DIGEST': 'f' * 64}, 'rc 0'),
            ('the gate answers another digest than the caller\'s', 'ok', {'PDPP_GATE_EXPECT_DIGEST': 'a' * 64}, 'rc 15'),
            ('the gate answers a test run', 'test-run', {}, 'rc 15'),
            ('an inherited ADMIT_STATEMENTS_DIR', 'ok', {'ADMIT_STATEMENTS_DIR': os.path.join(d, 'throwaway')}, 'rc 10')):
        rm(log)
        env = dict(os.environ, STUB_MODE=mode, STUB_LOG=log, STUB_SUITE=S, STUB_KIT=commit, STUB_PSC=commit, STUB_TREE=tree,
                   PDPP_GATE_V=V, PDPP_GATE_CACHE=CACHE, PDPP_GATE_PSR=repo, **extra)
        env.pop('ADMIT_STATEMENTS_DIR', None) if 'ADMIT_STATEMENTS_DIR' not in extra else None
        r = sh('bash', '-c', f'cd {kd}/conformance; SR={sr}; KD={kd}; source {gd}/admit-gate.sh; echo "RC $? SHARDS ${{ADMIT_SHARDS:-none}}"', env=env)
        line = (r.stdout.strip().splitlines() or ['RC ?'])[-1]
        got = 'rc ' + line.split()[1] if len(line.split()) > 1 else line
        cells.append((f'P1-6: admit-gate.sh: {label}', 'round2', expect, got, (line + ' ' + ' '.join(r.stderr.split())[-100:])))
    return cells


def pagejoin_cells(kit):
    world = pagejoin_world()
    OFF = {'scratch': False, 'run': 'pairwf-01010000', 'digest': 'f' * 64, 'mode': 'unsigned'}
    cells = [
        pagejoin_cell(world, 'consumer: page join, gate --heads prints heads then exits non-zero', 'heads-print-then-fail', {'rc': 75, 'joined': False, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, gate --env refuses after --heads passed', 'env-refuse', {'rc': 75, 'joined': False, 'pages': []}),
        pagejoin_cell(world, "consumer: page join, the gate's heads change between its two calls", 'heads-change', {'rc': 75, 'joined': False, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, the gate answers a test run', 'test-run', {'rc': 75, 'joined': False, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, a cache that does not match its commit after the build', 'cache-bad', {'rc': 67, 'joined': False, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, the answer changed before the join read', 'verify-fails-first', {'rc': 75, 'joined': False, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, the answer changed while the join read (page removed)', 'verify-fails-late', {'rc': 75, 'joined': True, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, official page carries the gate answer digest; join child has no NODE_OPTIONS', 'ok',
                      {'rc': 0, 'joined': True, 'mark': OFF, 'node_options_leaked': False}),
        pagejoin_cell(world, 'consumer: page join, a scratch join marks its page scratch', 'ok', {'rc': 0, 'joined': True, 'mark': {'scratch': True}}, scratch=True)]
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
    # P2-14: an existing checkout that is dirty, or at another commit, is refused (rc 73); inherited subject settings are cleared
    psd = os.path.join(d, 'cache', 'ps-' + commit[:12])
    base = (f'PS_COMMIT={commit} PS_TREE={tree} KD={kd} PSR={psr} CACHE={d}/cache SIGNED_DIR= SUBJECT_PINS= '
            f'source {os.path.join(HERE, "static-rows-env.sh")}; rc=$?; echo "RC $rc TREE ${{PDPP_VANA_TARGET_PACKAGES_TREE:-none}} SUBJ ${{PDPP_VANA_SUBJECT:-none}}"')
    rm(kd)
    os.makedirs(os.path.join(kd, 'conformance', 'scripts'))
    os.makedirs(os.path.join(kd, 'conformance', 'src'), exist_ok=True)
    wt(os.path.join(kd, 'conformance', 'scripts', 'repin-static-rows.mjs'), f'console.log("HOLDING {tree} fixture");')
    line = (sh('bash', '-c', base, env=dict(os.environ, PDPP_VANA_SUBJECT='/evil/subject.json')).stdout.strip().splitlines() or ['RC ?'])[-1]
    cells.append(('P2-12: static-rows-env.sh clears an inherited PDPP_VANA_SUBJECT', 'round2', 'cleared',
                  'cleared' if line.endswith('SUBJ none') and ' 0 ' in line else line, line))
    wt(os.path.join(psd, 'untracked.txt'), 'dirty\n')
    line = (sh('bash', '-c', base).stdout.strip().splitlines() or ['RC ?'])[-1]
    cells.append(('P2-14: static-rows-env.sh refuses an existing checkout that is dirty', 'round2', 'rc 73, nothing exported',
                  'rc 73, nothing exported' if line.split()[1] == '73' and line.split()[3] == 'none' else line, line))
    rm(os.path.join(psd, 'untracked.txt'))
    sh('git', '-C', psd, '-c', 'user.name=f', '-c', 'user.email=f@invalid', 'commit', '-q', '--allow-empty', '-m', 'foreign')
    line = (sh('bash', '-c', base).stdout.strip().splitlines() or ['RC ?'])[-1]
    cells.append(('P2-14: static-rows-env.sh refuses an existing checkout at another commit', 'round2', 'rc 73, nothing exported',
                  'rc 73, nothing exported' if line.split()[1] == '73' and line.split()[3] == 'none' else line, line))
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


def _slot_pack(fx, pins=PINS, marker=None, link_to=None, ps=PS):
    """A one-hour slot pack measured in another slot (a real pack dir directly in V), linked in as RUN-s99 with the
    RUN.oneHourSlot marker naming its group, as quota-join.sh does."""
    pack = fx.shard('slotpack-' + fx.run.split('-')[-1], 0, pins=PINS, ps=ps)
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
        wt(fx.p['SIGNED_AT'], signed_mtime + '\n')
    return mut


NEW_YEAR = [
    ('new year: signed files changed 1 Jan 00:10, after a run named for 31 Dec 23:55 (shards started 23:58)',
     _new_year('2027-01-01T00:10:00Z', '2026-12-31T23:58:00Z'), 'refused'),
    ('new year: shards started 1 Jan, signed files changed 1 Jan 00:20 (after the run started)', _new_year('2027-01-01T00:20:00Z'), 'refused'),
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
    got = 'pass' if r.returncode == 0 and n['fail'] == 0 and n['pass'] == n['tests'] >= 9 else f'{n}'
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


# ---- round 2 (independent read at 73a7c52a1): one cell per finding, each failing on the code before it ----
def _link_away(path):
    """Replace a gate input by a link to a copy of it (the same bytes): a regular file is required."""
    os.rename(path, path + '.real')
    os.symlink(path + '.real', path)


def _same_size_edit_keep_mtime(path, old, new):
    assert len(old) == len(new)
    st = os.stat(path)
    with open(path) as f:
        text = f.read()
    assert old in text, (path, old)
    with open(path, 'w') as f:
        f.write(text.replace(old, new, 1))
    os.utime(path, (st.st_atime, st.st_mtime))


def _unsigned(fx):
    rm(fx.p['SIGNED_AT'])
    rm(fx.p['SIGNED'])


def _window(fx, started, finished):
    for i in range(2):
        fx.shard(fx.run, i, started=started, ran=started, finished=finished)


def _later(h):
    return stamp(time.time() + h * 3600)


def _unstable_line(fx, line):
    wt(fx.p['UNSTABLE'], line + '\nrule\tA\tB\n')


def _first_line(fx, kit=None, suite=None, ps=None, glue=False):
    kit, suite, ps = kit or fx.kit[:8], suite or S[:8], ps or PS[:8]
    return f'# noise floor fixture: kit{kit} suite {suite} PS {ps}' if glue else f'# noise floor fixture: kit {kit} suite {suite} PS {ps}'


def _cache_file(fx, kind):
    root = os.path.join(fx.p['CACHE'], (f'kit-{fx.kit[:12]}' if kind == 'kit' else f'suite-{S[:12]}'))
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != 'node_modules']
        for n in sorted(fn):
            if n != '.ok':
                return os.path.join(dp, n)
    raise AssertionError(root)


def _append(path, text):
    with open(path, 'a') as f:
        f.write(text)


def _emptied_cache(fx, kind):
    root = os.path.join(fx.p['CACHE'], (f'kit-{fx.kit[:12]}' if kind == 'kit' else f'suite-{S[:12]}'))
    for n in sorted(os.listdir(root)):
        if n != '.ok':
            rm(os.path.join(root, n))


def _pack_assessment(subject):
    def fn(fx):
        path = os.path.join(os.path.realpath(fx.s(99)), ASSESS)
        with open(path) as f:
            a = json.load(f)
        a['subject']['id'] = subject
        wj(path, a)
    return fn


def _signed_at_minus(secs):
    def fn(fx):
        newest = max(os.path.getmtime(os.path.join(fx.p['SIGNED'], f)) for f in gate.SIGNED_FILES)
        wt(fx.p['SIGNED_AT'], stamp(newest - secs) + '\n')
    return fn


def _signed_after_start_inside_slack(fx):
    began = calendar.timegm(time.strptime(f'{time.gmtime().tm_year}{fx.run[-8:]}', '%Y%m%d%H%M'))
    wt(fx.p['SIGNED_AT'], stamp(began - 3) + '\n')
    for f in gate.SIGNED_FILES:
        os.utime(os.path.join(fx.p['SIGNED'], f), (began + 2, began + 2))


ROUND2 = [
    # P1-2: the carried one-hour pack
    ('P1-2', 'nshards 100 with a carried pack at s99', lambda fx: (_slot_pack(fx), wt(os.path.join(fx.p['V'], fx.run + '.nshards'), '100\n')),
     'refused', 'at most 99'),
    ('P1-2', 'carried pack of another product (signed)', lambda fx: _slot_pack(fx, ps=PS2), 'refused', 'another product'),
    ('P1-2', 'carried pack of another product (unsigned)', lambda fx: (_unsigned(fx), _slot_pack(fx, ps=PS2)), 'refused', 'another product'),
    ('P1-2', 'carried pack of another subject id (unsigned)',
     lambda fx: (_unsigned(fx), _slot_pack(fx), _pack_assessment('sha256:foreign')(fx)), 'refused', 'another subject'),
    ('P1-2', 'a carried pack of this product and subject still counts (unsigned)', lambda fx: (_unsigned(fx), _slot_pack(fx)), 'unsigned', None),
    # P1-5: the time window
    ('P1-5', 'a shard started 3 h after the run start minute', lambda fx: _window(fx, _later(3), _later(4)), 'refused', 'run start'),
    ('P1-5', 'a shard finished 7 h after the run start minute', lambda fx: _window(fx, stamp(time.time()), _later(7)), 'refused', 'finished more than'),
    ('P1-5', 'signed-at.txt is not a stamp', lambda fx: wt(fx.p['SIGNED_AT'], 'yesterday\n'), 'refused', 'not a UTC stamp'),
    ('P1-5', 'signed-at.txt names a time after the run started', lambda fx: wt(fx.p['SIGNED_AT'], _later(1) + '\n'), 'refused', 'not before the run'),
    ('P1-5', 'a signed file 30 s newer than signed-at.txt', _signed_at_minus(30), 'refused', 'newer than'),
    ('P1-5', 'a signed file 5 s newer than signed-at.txt (inside the slack)', _signed_at_minus(5), 'signed signedDir', None),
    ('P1-5', 'a signed file written 2 s after the run start minute (inside the signed-at slack)', _signed_after_start_inside_slack, 'refused', 'at or after the run started'),
    # P1-4: the caches are trees of their commits
    ('P1-4', 'kit cache: a script changed in place', lambda fx: _append(_cache_file(fx, 'kit'), '\n// changed\n'), 'refused', 'commit'),
    ('P1-4', 'kit cache: an extra file beside the conformance folder', lambda fx: wt(os.path.join(fx.p['CACHE'], f'kit-{fx.kit[:12]}', 'extra.mjs'), 'x\n'),
     'refused', 'commit'),
    ('P1-4', 'kit cache: only the .ok marker is left', lambda fx: _emptied_cache(fx, 'kit'), 'refused', 'commit'),
    ('P1-4', 'suite cache: a file changed in place', lambda fx: _append(_cache_file(fx, 'suite'), '\n// changed\n'), 'refused', 'commit'),
    ('P1-4', 'suite cache: an extra top-level file', lambda fx: wt(os.path.join(fx.p['CACHE'], f'suite-{S[:12]}', 'evil.js'), 'x\n'), 'refused', 'commit'),
    ('P1-4', 'suite cache: an extra file in packages/', lambda fx: wt(os.path.join(fx.p['CACHE'], f'suite-{S[:12]}', 'packages', 'evil', 'x.js'), 'x\n'),
     'refused', 'commit'),
    ('P1-4', 'suite cache: only the .ok marker is left', lambda fx: _emptied_cache(fx, 'suite'), 'refused', 'commit'),
    # P2-7: malformed dates and types are a clean refusal
    ('P2-7', 'measure.json startedAt has month 99', lambda fx: fx.edit(fx.f(MEASURE), lambda m: m.update(startedAt='2026-99-01T00:00:00Z')), 'refused', 'not a real date'),
    ('P2-7', 'measure.json finishedAt is not a date', lambda fx: fx.edit(fx.f(MEASURE), lambda m: m.update(finishedAt='tomorrow')), 'refused', 'not a UTC stamp'),
    ('P2-7', 'measure.json is a list', lambda fx: wt(fx.f(MEASURE), '[]\n'), 'refused', 'not a measure record'),
    ('P2-7', 'results.json family holds a string', lambda fx: fx.edit(fx.f(RESULTS), lambda r: r.update(family=['x'])), 'refused', 'family entry'),
    ('P2-7', 'measure.json suite is a list (an error nobody foresaw)', lambda fx: fx.edit(fx.f(MEASURE), lambda m: m.update(suite=['x'])), 'refused', 'could not judge'),
    ('P2-7', 'results.json runs holds a number', lambda fx: fx.edit(fx.f(RESULTS), lambda r: r.update(runs=[1])), 'refused', None),
    ('P2-7', 'assessment.json is a list', lambda fx: wt(fx.f(ASSESS), '[]\n'), 'refused', None),
    # P2-8: links are refused for every gate input
    ('P2-8', 'measure.json is a link', lambda fx: _link_away(fx.f(MEASURE)), 'refused', 'not a regular file'),
    ('P2-8', 'product.txt is a link', lambda fx: _link_away(fx.f('product.txt')), 'refused', 'not a regular file'),
    ('P2-8', 'results.json is a link', lambda fx: _link_away(fx.f(RESULTS)), 'refused', 'not a regular file'),
    ('P2-8', 'a plan file is a link', lambda fx: _link_away(os.path.join(fx.p['PLAN'], f'cshard-{fx.run}-1.txt')), 'refused', 'not a regular file'),
    ('P2-8', 'nshards is a link', lambda fx: _link_away(os.path.join(fx.p['V'], fx.run + '.nshards')), 'refused', 'not a regular file'),
    ('P2-8', 'signed statements.json is a link', lambda fx: _link_away(os.path.join(fx.p['SIGNED'], 'statements.json')), 'refused', 'not a regular file'),
    ('P2-8', 'the public key file is a link', lambda fx: _link_away(fx.p['PUB']), 'refused', 'not a regular file'),
    ('P2-8', 'signed-at.txt is a link', lambda fx: _link_away(fx.p['SIGNED_AT']), 'refused', 'not a regular file'),
    ('P2-8', 'the unstable list is a link', lambda fx: _link_away(fx.p['UNSTABLE']), 'refused', 'not a regular file'),
    # P2-13: the unstable list's first line names the heads as whole hex tokens
    ('P2-13', 'unstable list: a kit token with trailing non-hex text', lambda fx: _unstable_line(fx, _first_line(fx, kit=fx.kit[:8] + 'zzzz')), 'refused', 'noise floor'),
    ('P2-13', 'unstable list: a kit token of another commit', lambda fx: _unstable_line(fx, _first_line(fx, kit='deadbeef')), 'refused', 'noise floor'),
    ('P2-13', 'unstable list: a kit token of 7 characters', lambda fx: _unstable_line(fx, _first_line(fx, kit=fx.kit[:7])), 'refused', 'noise floor'),
    ('P2-13', 'unstable list: the word kit glued to the hash', lambda fx: _unstable_line(fx, _first_line(fx, glue=True)), 'refused', 'noise floor'),
    ('P2-13', 'unstable list: a long hex token that is not a prefix of the head',
     lambda fx: _unstable_line(fx, _first_line(fx, kit=fx.kit[:8] + '0' * 32)), 'refused', 'noise floor'),
    ('P2-13', 'unstable list: whole 40-hex heads are accepted', lambda fx: _unstable_line(fx, _first_line(fx, kit=fx.kit, suite=S, ps=PS)), 'signed signedDir', None),
    # P2-9 (part): the group is compared as a list, so a case twice is not a case once
    ('P2-9', 'measure.json and results.json list a case twice, the plan once',
     lambda fx: (fx.edit(fx.f(MEASURE), lambda m: m.update(group=m['group'] * 2)), fx.edit(fx.f(RESULTS), lambda r: r.update(group=r['group'] * 2))),
     'refused', 'group is not'),
]


def _quoted(s):
    import shlex
    parts = shlex.split(s)
    return parts[0] if parts else ''


def round2_cells(kit, run, other):
    cells = []
    for finding, label, mut, expect, reason in ROUND2:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        mut(fx)
        try:
            g = gate.resolve(fx.run, p=fx.p)
            got, why = g['mode'] + (' signedDir' if g['signedDir'] else ''), ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
            if reason and reason not in why:
                got = 'refused for another reason'
        except Exception as e:  # noqa: BLE001
            got, why = 'error', f'{e.__class__.__name__}: {e}'
        cells.append((f'{finding}: {label}', 'round2', expect, got, why))
    # P1-2: the answer records where the carried pack came from, signed and unsigned
    for mode, pre in (('signed', lambda fx: None), ('unsigned', _unsigned)):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        pre(fx)
        _slot_pack(fx)
        g = gate.resolve(fx.run, p=fx.p)
        o = (g.get('carried') or [{}])[0]
        ok = str(o.get('sourceRun', '')).startswith('slotpack-') and o.get('suite') == S and o.get('kit') == kit
        cells.append((f'P1-2: the answer records the carried pack\'s source run and heads ({mode})', 'round2', 'recorded',
                      'recorded' if ok else f'missing: {o}', ''))
    # P1-6: what the answer covered is re-read when a consumer verifies it (same size, mtime kept)
    swaps = [
        ('a shard results.json byte changed', lambda fx: _same_size_edit_keep_mtime(fx.f(RESULTS, 0), '"pass"', '"fail"'), 'refused'),
        ('signed statements.json changed', lambda fx: _same_size_edit_keep_mtime(os.path.join(fx.p['SIGNED'], 'statements.json'), '[]', '{}'), 'refused'),
        ('the kit cache changed', lambda fx: _append(_cache_file(fx, 'kit'), '\n// changed\n'), 'refused'),
        ('the unstable list gained a comment line', lambda fx: _append(fx.p['UNSTABLE'], '# edited\n'), 'refused'),
        ('nothing changed', lambda fx: None, 'valid'),
    ]
    for label, mut, expect in swaps:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        g = gate.resolve(fx.run, p=fx.p)
        mut(fx)
        try:
            gate.verify(fx.run, g['digest'], p=fx.p)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'P1-6: verify after a change since the answer: {label}', 'round2', expect, got, why))
    # P1-3: the environment is not the trust root
    base = {'PDPP_GATE_V': '/x/V', 'PDPP_GATE_PLAN': '/x/PLAN', 'PDPP_GATE_CACHE': '/x/CACHE'}
    for name in ('SIGNED', 'PUB', 'SIGNED_AT', 'UNSTABLE', 'PSR', 'PDPP'):
        try:
            gate.official(dict(base, **{f'PDPP_GATE_{name}': '/elsewhere'}))
            got = 'accepted'
        except gate.Refused as e:
            got = 'refused' if 'PDPP_GATE_TEST_MODE' in str(e) else f'refused: {e}'
        cells.append((f'P1-3: PDPP_GATE_{name} overridden outside test mode', 'round2', 'refused', got, ''))
        p = gate.official(dict(base, **{f'PDPP_GATE_{name}': '/elsewhere'}, PDPP_GATE_TEST_MODE='1'))
        cells.append((f'P1-3: PDPP_GATE_{name} overridden in test mode is a test run', 'round2', 'test run',
                      'test run' if p['TEST'] and p[name] == '/elsewhere' else 'not marked', ''))
    p = gate.official(base)
    cells.append(('P1-3: no override uses the fixed defaults and is no test run', 'round2', 'official',
                  'official' if not p['TEST'] and p['SIGNED'].endswith('/.config/pdpp-conformance/signed') else f'{p}', ''))
    for label, env in (('whitespace in the V path', dict(base, PDPP_GATE_V='/x/a b')), ('a relative CACHE path', dict(base, PDPP_GATE_CACHE='cache'))):
        try:
            gate.official(env)
            got = 'accepted'
        except gate.Refused:
            got = 'refused'
        cells.append((f'P2-11: {label}', 'round2', 'refused', got, ''))
    # P1-3 + P2-11 on the command line: --env names the test run and gives the shard list as JSON
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    env = {k: v for k, v in os.environ.items() if not k.startswith('PDPP_GATE_')}
    env.update(PDPP_GATE_V=fx.p['V'], PDPP_GATE_PLAN=fx.p['PLAN'], PDPP_GATE_CACHE=fx.p['CACHE'], PDPP_GATE_SIGNED=fx.p['SIGNED'],
               PDPP_GATE_PUB=fx.p['PUB'], PDPP_GATE_SIGNED_AT=fx.p['SIGNED_AT'], PDPP_GATE_UNSTABLE=fx.p['UNSTABLE'],
               PDPP_GATE_PSR=fx.p['PSR'], PDPP_GATE_PDPP=fx.p['PDPP'])
    r = sh('python3', '-I', GATE, fx.run, '--env', env=env)
    cells.append(('P1-3: the CLI refuses fixed-path overrides without test mode', 'round2', 'exit 3', f'exit {r.returncode}', r.stderr[-120:]))
    r = sh('python3', '-I', GATE, fx.run, '--env', env=dict(env, PDPP_GATE_TEST_MODE='1'))
    kv = dict(l.split('=', 1) for l in r.stdout.splitlines() if l.startswith('GATE_'))
    try:
        shards = json.loads(_quoted(kv.get('GATE_SHARDS_JSON', '')))
        ok = r.returncode == 0 and _quoted(kv.get('GATE_TEST', '')) == '1' and isinstance(shards, list) and len(shards) == 2
    except ValueError:
        ok = False
    cells.append(('P1-3 + P2-11: --env in test mode says GATE_TEST=1 and gives the shard list as JSON', 'round2', 'test run, json list',
                  'test run, json list' if ok else f'rc {r.returncode}: {sorted(kv)}', r.stderr[-120:]))
    return cells


def page_cells(kit, run, other):
    """P1-1: what admit_write counts is a page the join marked as an official join under the current gate answer."""
    cells = []
    spec = importlib.util.spec_from_file_location('aw_page', os.path.join(HERE, 'admit_write.py'))
    aw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aw)
    stub = os.path.join(FX, 'stub-run.sh')
    wt(stub, '#!/bin/bash\necho SUMMARY-BEGIN\necho ok\necho SUMMARY-END\n')
    aw.RUN = stub
    aw.OUT = os.path.join(FX, 'page-out.txt')
    variants = [
        ('the join marked it, under this answer', lambda g, r: {'gateAnswer': {'scratch': False, 'run': r, 'digest': g['digest'], 'mode': g['mode']}}, 'written', {}),
        ('an unmarked page', lambda g, r: {}, 'refused', {}),
        ('a scratch page', lambda g, r: {'gateAnswer': {'scratch': True}}, 'refused', {}),
        ('a scratch page carrying the right digest', lambda g, r: {'gateAnswer': {'scratch': True, 'run': r, 'digest': g['digest']}}, 'refused', {}),
        ('a page joined under another digest', lambda g, r: {'gateAnswer': {'scratch': False, 'run': r, 'digest': '0' * 64}}, 'refused', {}),
        ('a page joined for another run', lambda g, r: {'gateAnswer': {'scratch': False, 'run': other, 'digest': g['digest']}}, 'refused', {}),
        ('a marked page of a test run', lambda g, r: {'gateAnswer': {'scratch': False, 'run': r, 'digest': g['digest']}}, 'refused', {'TEST': True}),
    ]
    for label, mark, expect, extra in variants:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        pp = dict(fx.p, **extra)
        aw.gate.official = lambda env=None, pp=pp: pp
        g = aw.gate.resolve(run)
        wj(os.path.join(fx.p['V'], run + '.page.json.private.json'), dict({'x': 1}, **mark(g, run)))
        rm(aw.OUT)
        msg = aw.write(run, None, force=True)
        got = 'written' if msg.startswith('admit: wrote') and os.path.exists(aw.OUT) else ('refused' if 'REFUSED' in msg and not os.path.exists(aw.OUT) else msg[:120])
        cells.append((f'P1-1: tally of {label}', 'round2', expect, got, msg[:140]))
    # P2-16: the tally is redone when the page changed in content only (same size, same mtime), and left alone when nothing changed
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    aw.gate.official = lambda env=None, pp=fx.p: pp
    g = aw.gate.resolve(run)
    page = os.path.join(fx.p['V'], run + '.page.json.private.json')
    wj(page, {'x': 1, 'gateAnswer': {'scratch': False, 'run': run, 'digest': g['digest'], 'mode': g['mode']}})
    rm(aw.OUT)
    first = aw.write(run, None)
    second = aw.write(run, None)
    _same_size_edit_keep_mtime(page, '"x": 1', '"x": 2')
    third = aw.write(run, None)
    got = ', '.join(m.split(' ')[1] if m.startswith('admit: ') else m[:30] for m in (first, second, third))
    cells.append(('P2-16: tally of a page changed in content only (size and mtime kept)', 'round2', 'wrote, unchanged, wrote', got, f'{first[:40]} | {second[:40]} | {third[:40]}'))
    # P2-7: a malformed run is a refusal from the tally, not a crash
    fx = Fx(os.path.join(FX, 'cell'), kit, 'pairwf-99999999', 'otherrun-99999999')
    aw.gate.official = lambda env=None: fx.p
    rm(aw.OUT)
    try:
        msg = aw.write('pairwf-99999999', None, force=True)
    except Exception as e:  # noqa: BLE001
        msg = f'crash {e.__class__.__name__}'
    cells.append(('P2-7: tally of a run named for month 99', 'round2', 'refused',
                  'refused' if msg.startswith('admit: REFUSED') and not os.path.exists(aw.OUT) else msg[:100], msg[:140]))
    # P2-12: the run.sh child inherits no stray settings
    saved = dict(os.environ)
    try:
        os.environ.update(NODE_OPTIONS='--inspect', ADMIT_STATEMENTS_DIR='/evil', SOME_TOKEN='real', PDPP_VANA_SUBJECT='/evil', ADMIT_MISSIDS='')
        child = aw._child_env('a' * 64)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    bad = [k for k in ('NODE_OPTIONS', 'ADMIT_STATEMENTS_DIR', 'SOME_TOKEN', 'PDPP_VANA_SUBJECT', 'ADMIT_MISSIDS') if k in child]
    cells.append(('P2-12: admit_write.write gives its run.sh child no stray setting', 'round2', 'none leaked',
                  'none leaked' if not bad and child.get('PDPP_GATE_EXPECT_DIGEST') == 'a' * 64 else f'leaked {bad}', ''))
    return cells


def env_cells():
    """P2-12: node children of the gate run under an allow-listed environment."""
    cells = []
    d = os.path.join(FX, 'nodeenv')
    rm(d)
    wt(os.path.join(d, 'vana-personal-server.target.json'), '{"u": "${SOME_URL}", "t": "${SOME_TOKEN}"}\n')
    env = dict(os.environ, NODE_OPTIONS='--inspect', PDPP_GATE_X='1', ADMIT_STATEMENTS_DIR='/evil', SOME_TOKEN='real', SOME_URL='http://real.invalid',
               PDPP_GATE_V='/evil')
    r = sh('bash', '-c', f'cd {d}; source {os.path.join(HERE, "node-env.sh")}; gate_node_env EXTRA=1; env -i "${{NODE_ENV[@]}}" env', env=env)
    seen = dict(l.split('=', 1) for l in r.stdout.splitlines() if '=' in l)
    leaked = [k for k in ('NODE_OPTIONS', 'PDPP_GATE_X', 'PDPP_GATE_V', 'ADMIT_STATEMENTS_DIR') if k in seen]
    ok = not leaked and seen.get('SOME_TOKEN') == '1' and seen.get('SOME_URL') == 'http://127.0.0.1:1' and seen.get('EXTRA') == '1'
    cells.append(('P2-12: gate_node_env hands a node child the allow-list and dummy target settings only', 'round2', 'allow-list only',
                  'allow-list only' if ok else f'leaked {leaked}; token {seen.get("SOME_TOKEN")}, url {seen.get("SOME_URL")}', r.stderr[-120:]))
    return cells


def main():
    global S
    os.makedirs(FX, exist_ok=True)
    S = build_suite_repo()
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
    cells += round2_cells(kit, run, other) + page_cells(kit, run, other) + env_cells() + admit_gate_cells()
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
