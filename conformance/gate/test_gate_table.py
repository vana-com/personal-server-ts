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
import inspect, calendar, hashlib, importlib.util, io, json, os, re, shlex, shutil, subprocess, sys, tarfile, tempfile, time
sys.dont_write_bytecode = True   # a __pycache__ in the gate folder is a file the gate refuses

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = {'GATE_NODE': os.path.realpath(shutil.which('node') or '/nonexistent'), 'GATE_GIT': os.path.realpath(shutil.which('git') or '/nonexistent'),
       'GATE_PY': os.path.realpath(sys.executable)}   # what gate.py resolves; scripts that expect the gate's binaries get them from here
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
def _copy_or_link(src, dst, **kw):
    try:
        if os.path.getsize(src) > (1 << 20):
            os.link(src, dst)
            return dst
    except OSError:
        pass
    return shutil.copy2(src, dst)


def _pnpm_closure():
    """The folders of the real .pnpm that tsx's own folder leads to by links (esbuild and its platform binary): copied into every fixture tree."""
    pnpm = os.path.dirname(os.path.dirname(os.path.dirname(TSX)))
    if os.path.basename(pnpm) != '.pnpm':
        print(f'harness: tsx under --suite is not in a pnpm isolated install ({TSX})', file=sys.stderr)
        sys.exit(2)
    names, todo = set(), [os.path.basename(os.path.dirname(os.path.dirname(TSX)))]
    while todo:
        n = todo.pop()
        if n in names:
            continue
        names.add(n)
        for root, dirs, files in os.walk(os.path.join(pnpm, n)):
            for e in dirs + files:
                f = os.path.join(root, e)
                if os.path.islink(f):
                    rp = os.path.realpath(f)
                    if rp.startswith(pnpm + os.sep):
                        todo.append(os.path.relpath(rp, pnpm).split(os.sep)[0])
    return pnpm, os.path.basename(os.path.dirname(os.path.dirname(TSX))), names


REAL_PNPM, TSX_NAME, TSX_CLOSURE = _pnpm_closure()
# the three files build-deps-tree.sh extracts from the suite commit beside the install; the fixture suite repo holds the same
ROOT_FILES = {'package.json': '{"packageManager": "pnpm@12.6.0"}\n', 'pnpm-lock.yaml': 'lockfileVersion: 9\n', 'pnpm-workspace.yaml': 'packages:\n  - packages/*\n'}
# the suite folders build-deps-tree.sh extracts from the suite commit into the tree (the fixture suite repo holds the same; h.ts is moved into harness/ by the rename cell)
SUITE_FOLDERS = {'packages/conformance-suite/src/a.ts': 'export const a = 1;\n', 'packages/reference-contract/b.ts': 'export const b = 2;\n',
                 'packages/list-envelope/c.ts': 'export const c = 3;\n',
                 'packages/conformance-suite/src/lib/h.ts': ''.join(f'export const h{i} = {i};\n' for i in range(20))}


def build_deps(d):
    """A fixture deps tree shaped like the real one (a pnpm node_modules, the workspace package's node_modules, the real tsx loader)."""
    for rel in ('node_modules/.pnpm/foo@1.0.0/node_modules/foo', 'node_modules/.pnpm/foo@1.0.1/node_modules/foo', 'node_modules/.pnpm/node_modules/@types',
                'node_modules/@scope', 'packages/conformance-suite/node_modules'):
        os.makedirs(os.path.join(d, rel), exist_ok=True)
    for v in ('1.0.0', '1.0.1'):
        with open(os.path.join(d, f'node_modules/.pnpm/foo@{v}/node_modules/foo/package.json'), 'w') as f:
            f.write('{"name": "foo", "version": "%s"}\n' % v)
    # a scoped name and a hoisted @types entry: which installed version each resolves to is part of what the deps tree is
    os.symlink(os.path.join(d, 'node_modules/.pnpm/foo@1.0.0/node_modules/foo'), os.path.join(d, 'node_modules/@scope/pkg'))
    os.symlink(os.path.join(d, 'node_modules/.pnpm/foo@1.0.0/node_modules/foo'), os.path.join(d, 'node_modules/.pnpm/node_modules/@types/foo'))
    # the tsx loader and what it needs sit in the fixture's own .pnpm (every link of the deps tree leads inside it): the .pnpm folders
    # of the real install that tsx links to, copied with their relative links; the one big file (esbuild's binary) is hardlinked, as pnpm does
    fp = os.path.join(d, 'node_modules', '.pnpm')
    for name in sorted(TSX_CLOSURE):
        shutil.copytree(os.path.join(REAL_PNPM, name), os.path.join(fp, name), symlinks=True, copy_function=_copy_or_link, dirs_exist_ok=True)
    os.symlink(os.path.join(fp, TSX_NAME, 'node_modules', 'tsx'), os.path.join(d, 'node_modules', 'tsx'))
    for name, text in ROOT_FILES.items():   # what build-deps-tree.sh extracts from the suite commit
        with open(os.path.join(d, name), 'w') as f:
            f.write(text)
    for rel, text in SUITE_FOLDERS.items():   # and the workspace folders it extracts (the gate compares each, linked or not, with the suite's own)
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        with open(os.path.join(d, rel), 'w') as f:
            f.write(text)
    os.symlink(os.path.join(d, 'node_modules/.pnpm/foo@1.0.0/node_modules/foo'), os.path.join(d, 'packages/conformance-suite/node_modules/foo'))


# the consumers read PDPP_GATE_* ; every one points at an empty fixture folder (never the operator's run folder)
for _d in ('cv/V', 'cv/PLAN', 'cv/CACHE', 'cv/lead'):
    os.makedirs(os.path.join(FX, _d), exist_ok=True)
build_deps(os.path.join(FX, 'cv/deps'))
os.environ.update(PDPP_GATE_TEST_MODE="1", PDPP_GATE_V=os.path.join(FX, 'cv/V'), PDPP_GATE_PLAN=os.path.join(FX, 'cv/PLAN'),
                  PDPP_GATE_CACHE=os.path.join(FX, 'cv/CACHE'), PDPP_GATE_DEPS=os.path.join(FX, 'cv/deps'),
                  PDPP_GATE_SIGNED=os.path.join(FX, 'cv/SIGNED'), PDPP_GATE_PUB=os.path.join(FX, 'cv/pub'),
                  PDPP_GATE_SIGNED_AT=os.path.join(FX, 'cv/lead/signed-at.txt'),
                  PDPP_GATE_CONTROLS_TSV=os.environ.get('PDPP_GATE_CONTROLS_TSV_FOR_TABLE', ''),
                  PDPP_GATE_UNSTABLE=os.path.join(FX, 'cv/lead/unstable.tsv'), PDPP_GATE_PDPP=PDPP)
os.environ.pop('PDPP_GATE_PSR', None)
_spec = importlib.util.spec_from_file_location('gate_under_test', GATE)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)
gate.ELF_ONLY = False   # the fixtures run script stubs as git and node; the R12-b cell turns the rule on

S = 'a' * 40                      # suite ref: replaced in main() by the commit of the fixture suite repo
PS, PS2 = 'b' * 40, 'd' * 40      # PS commit of this subject / another subject
TREE, TREE2 = 'c' * 40, '9' * 40  # built packages tree / an earlier build
PINS = ['1' * 64, '2' * 64]
PINS2 = ['3' * 64, '2' * 64]
CONF = '4' * 64
PUBKEY = 'FIXTURE-PUBLIC-KEY'
WS_PACKAGE_JSON, WS_INDEX = '{"name": "ws", "version": "1.0.0"}\n', 'export const w = 1;\n'
SUBJECT_PINS_MJS = '''import { readFileSync } from "node:fs";
const [flag, a, b] = process.argv.slice(2);
if (flag !== "--same-subject") process.exit(2);
const [x, y] = [a, b].map((f) => JSON.parse(readFileSync(f, "utf8")));
process.exit(JSON.stringify(x.artifactSha256) === JSON.stringify(y.artifactSha256) && x.configSha256 === y.configSha256 ? 0 : 1);
'''


def write_built_from(deps, **over):
    """built-from.json as build-deps-tree.sh writes it: the fixture suite commit, the blob and sha256 of its pnpm-lock.yaml, pnpm."""
    blob = sh('git', '-C', os.path.join(FX, 'pdpprepo'), 'rev-parse', f'{S}:pnpm-lock.yaml').stdout.strip()
    b = {'suite': S, 'lockfileBlob': blob, 'lockfileSha256': hashlib.sha256(b'lockfileVersion: 9\n').hexdigest(), 'pnpm': '12.6.0'}
    b.update(over)
    wj(os.path.join(deps, 'built-from.json'), b)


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


def link_caches(cache, kit, suite, deps):
    """The links the page join makes into the caches (suite: the deps tree; kit: this run's suite cache)."""
    sd = os.path.join(cache, 'suite-' + suite[:12])
    os.symlink(os.path.join(deps, 'node_modules'), os.path.join(sd, 'node_modules'))
    os.symlink(os.path.join(deps, 'packages', 'conformance-suite', 'node_modules'), os.path.join(sd, 'packages', 'conformance-suite', 'node_modules'))
    nm = os.path.join(cache, 'kit-' + kit[:12], 'conformance', 'node_modules')
    os.makedirs(os.path.join(nm, '@pdpp'))
    os.symlink(os.path.join(sd, 'packages', 'conformance-suite'), os.path.join(nm, '@pdpp', 'conformance-suite'))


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
        self.p['DEPS'] = os.path.join(root, 'deps')
        build_deps(self.p['DEPS'])
        write_built_from(self.p['DEPS'])
        # the signed side is copied from a template written a minute before the run started (copy2 keeps its mtime)
        shutil.copytree(os.path.join(FX, 'signed-template'), self.p['SIGNED'], copy_function=shutil.copy2)
        # the caches are what the pagejoin builds: a git archive of the commit (+ the .ok marker and a node_modules link, both ignored)
        archive(os.path.join(FX, 'kitrepo'), kit, ['conformance'], os.path.join(self.p['CACHE'], 'kit-' + kit[:12]))
        archive(os.path.join(FX, 'pdpprepo'), S, list(gate.SUITE_PATHS), os.path.join(self.p['CACHE'], 'suite-' + S[:12]))
        link_caches(self.p['CACHE'], kit, S, self.p['DEPS'])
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
    'kit cache subject-pins.mjs (no longer launched; the cache is still checked against its commit)': {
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


def _git_init(path, message='fixture gate folder'):
    g = ['git', '-C', path, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', message]):
        r = sh(*g, *c)
        assert r.returncode == 0, r.stderr


def _git_commit(path, message='fixture edit'):
    g = ['git', '-C', path, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['add', '-A'], ['commit', '-q', '-m', message]):
        r = sh(*g, *c)
        assert r.returncode == 0, r.stderr


def build_suite_repo():
    repo = os.path.join(FX, 'pdpprepo')
    for rel, text in (*SUITE_FOLDERS.items(), *ROOT_FILES.items(),
                      # a workspace package of the suite (the fixture deps tree's DEPS/packages/ws is a copy of it: _workspace_pkg)
                      ('packages/ws/package.json', WS_PACKAGE_JSON), ('packages/ws/index.ts', WS_INDEX)):
        wt(os.path.join(repo, rel), text)
    g = ['git', '-C', repo, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    for c in (['init', '-q'], ['add', '-A'], ['commit', '-q', '-m', 'fixture suite']):
        r = sh(*g, *c)
        assert r.returncode == 0, r.stderr
    return sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()


def build_kit_repo():
    repo = os.path.join(FX, 'kitrepo')
    wt(os.path.join(repo, 'conformance', 'scripts', 'subject-pins.mjs'), SUBJECT_PINS_MJS)
    wt(os.path.join(repo, 'conformance', 'run2.sh'), '#!/bin/bash\n' + ''.join(f'echo step {i} of the measure\n' for i in range(20)))   # renamed to run.sh by the rename cell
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
    os.environ['JUDGE_SUITE'] = S   # the counted run's suite head, for judge.mts
    C1, C2 = 'ab' * 20, 'cd' * 20  # Personal Server commits of the control run and of another control run
    runid, otherid = f'20261212T000000-1-{C1[:8]}', f'20261212T000001-2-{C2[:8]}'

    def make(root, pins=PINS, rid=runid, commit=C1):
        # as a real control run writes them (n-errs/run-inreq4): the pins name the Personal Server commit, the assessment's
        # subject.version is the published digest of the target version, the log names commit and run dir on one line
        version = 'sha256:' + hashlib.sha256(f'personal-server-ts@{commit} {commit[:8]}'.encode()).hexdigest()
        wj(os.path.join(root, 'run', 'assessment.json'), {'suite': {'revision': S}, 'subject': {'id': 'sha256:fixture', 'version': version}, 'records': [{'record': {'id': 'R-1'}, 'state': 'selected', 'verdict': 'pass', 'evidenceMode': 'observed'}]})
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
// the counted run started an hour after the controls' run id stamp, at the control's heads
const bound = { began: Date.UTC(2026, 11, 12, 1, 0, 0) / 1000, windowSeconds: 72 * 3600, suite: process.env.JUDGE_SUITE ?? "", kit: "ab".repeat(20), carries: () => false };
console.log(JSON.stringify(isolatedControls(spec.shards, { required: [] }, new Set(spec.missing), spec.tsv, bound)));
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
    msg = aw.write(run, aw.OUT)
    cells.append(('consumer: tally (admit_write.write)', 'absent', 'non-zero, nothing written',
                  'non-zero, nothing written' if not msg.startswith('admit: wrote') and not os.path.exists(aw.OUT) else msg, msg[:160]))
    r = sh('python3', '-c', f'''
import importlib.util, runpy, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("g", {GATE!r}); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
g.resolve = lambda run, p=None, node=None: (_ for _ in ()).throw(KeyError("unforeseen"))
sys.argv = ["gate.py", "x-01010000"]
sys.exit(g.main(["x-01010000"]))
''')
    cells.append(('gate CLI: an unforeseen exception', 'wrong-subject', 'non-zero, nothing written',
                  'non-zero, nothing written' if r.returncode == 3 else f'exit {r.returncode}', r.stderr[-160:]))
    return cells


STUB_GATE = '''import json, os, re, shutil, sys
class Refused(Exception): pass
HEX40 = re.compile(r'[0-9a-f]{40}')
def official(required=True): return {}
def carries(p, kind, then, now): return then.startswith('1')   # the stub's carry rule: a head that starts with 1 carries
def main():
    mode = os.environ["STUB_MODE"]
    with open(os.environ["STUB_LOG"], "a") as f: f.write(" ".join(sys.argv[1:]) + "\\n")
    if sys.argv[1] == "--verify-cache":
        sys.exit(3 if mode == "cache-bad" else 0)
    SUITE, KIT, C, TREE = (os.environ[k] for k in ("STUB_SUITE", "STUB_KIT", "STUB_PSC", "STUB_TREE"))
    PDPP, PSR, DEPS = (os.environ[k] for k in ("STUB_PDPP", "STUB_PSR", "STUB_DEPS"))
    V, cache = os.environ["PDPP_GATE_V"], os.environ["PDPP_GATE_CACHE"]
    git = os.path.realpath(shutil.which("git"))
    if sys.argv[2] == "--heads":
        print(SUITE, KIT, PDPP, PSR, cache, DEPS, "1" if mode == "heads-test" else "0", git)
        sys.exit(3 if mode == "heads-print-then-fail" else 0)
    if sys.argv[2] == "--verify":
        n = sum(1 for l in open(os.environ["STUB_LOG"]) if " --verify " in l)
        sys.exit(3 if (mode == "verify-fails-first" and n == 1) or (mode == "verify-fails-late" and n == 2) else 0)
    if mode == "env-refuse":
        sys.exit(3)
    kit = ("c" * 40) if mode == "heads-change" else KIT
    for k, v in (("MODE", "unsigned"), ("SHARDS_JSON", json.dumps([V + "/" + sys.argv[1] + "-s0"])), ("SUITE", SUITE), ("KIT", kit), ("PS_COMMIT", C), ("PS_TREE", TREE),
                 ("KIT_CONFORMANCE", cache + "/kit-" + KIT[:12] + "/conformance"), ("SIGNED_DIR", ""), ("SUBJECT_PINS", ""), ("DIGEST", "f" * 64),
                 ("V", V), ("CACHE", cache), ("PDPP", PDPP), ("PSR", PSR), ("DEPS", DEPS), ("TSX", os.path.realpath(DEPS + "/node_modules/tsx")),
                 ("NODE", os.path.realpath(shutil.which("node"))), ("GIT", git), ("HOME", os.environ.get("HOME", "/")), ("PYTHON", os.path.realpath(sys.executable)),
                 ("BEGAN", "1234"), ("CARRY_WINDOW", "259200"), ("COUNTABLE", ""), ("TEST", "1" if mode == "test-run" else "")):
        print(f"GATE_{k}='{v}'")
if __name__ == "__main__":
    main()
'''
STUB_JOIN = '''import { writeFileSync } from "node:fs";
const out = process.argv[4];
writeFileSync(out, JSON.stringify({ stub: true }));
writeFileSync(out + ".private.json", JSON.stringify({ counts: { selected: { pass: 1, warning: 0, fail: 0, inconclusive: 0, "not-run": 0, error: 0 } }, records: [], slots: [] }));
writeFileSync(out + ".unrun-family.json", "[]");
console.error("JOINMARKER " + (process.env.NODE_OPTIONS ?? "no NODE_OPTIONS"));   // the page files are the only files the join may write
'''
PJ_FILES = ('pagejoin.sh', 'admit-gate.sh', 'static-rows-env.sh', 'node-env.sh', 'package.json', 'git-replay.mjs', 'git_replay.py', 'carries_answer.py')


def pagejoin_world(join_src=None, repo_files=None):
    """A kit/PS fixture repo (packages/ and conformance/ in one commit), a stub gate.py and join program beside copies of the page
    join scripts (they find their siblings by their own location), and a deps folder that holds the real tsx."""
    d = os.path.join(FX, 'pj')
    rm(d)
    repo = os.path.join(d, 'repo')
    for rel, text in (repo_files or {}).items():
        wt(os.path.join(repo, rel), text)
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
    wt(os.path.join(gd, 'join-group-packs.mts'), join_src or STUB_JOIN)
    build_deps(os.path.join(d, 'deps'))
    return d, repo, commit, tree, gd


def pj_env(d, repo, commit, tree, mode, log, V, CACHE, **extra):
    return dict(os.environ, STUB_MODE=mode, STUB_LOG=log, STUB_SUITE=S, STUB_KIT=commit, STUB_PSC=commit, STUB_TREE=tree,
                STUB_PDPP=os.path.join(FX, 'pdpprepo'), STUB_PSR=repo, STUB_DEPS=os.path.join(d, 'deps'),
                PDPP_GATE_V=V, PDPP_GATE_CACHE=CACHE, NODE_OPTIONS='--no-warnings', **extra)


def pagejoin_cell(world, label, mode, want):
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
    wj(os.path.join(shard, 'run', 'report.json'), {'answeringBuild': {'kind': 'equal'}})
    log = os.path.join(d, 'calls.log')
    rm(log)
    r = sh('bash', os.path.join(gd, 'pagejoin.sh'), run, env=pj_env(d, repo, commit, tree, mode, log, V, CACHE))
    page = os.path.join(V, run + '.page.json')
    files = {n: os.path.exists(page + e) for n, e in (('page', ''), ('private', '.private.json'), ('unrun', '.unrun-family.json'))}
    files['txt'] = os.path.exists(os.path.join(V, run + '.page.txt'))
    err = os.path.join(V, run + '.page.err')
    marker = [l for l in (open(err).read().splitlines() if os.path.exists(err) else []) if l.startswith('JOINMARKER ')]
    joined = bool(marker)
    mark = pair = None
    if files['private']:
        mark = json.load(open(page + '.private.json')).get('gateAnswer')
        import hashlib
        pair = json.load(open(page)).get('gateAnswer', {}).get('privateSha256') == hashlib.sha256(open(page + '.private.json', 'rb').read()).hexdigest()
    got = {'rc': r.returncode, 'joined': joined, 'pages': sorted(k for k, v in files.items() if v), 'mark': mark, 'pair_bound': pair,
           'cache_built': bool(os.listdir(CACHE)), 'node_options_leaked': joined and marker[0] != 'JOINMARKER no NODE_OPTIONS'}
    ok = all(got.get(k) == v for k, v in want.items())
    return (label, 'stale-rerun', json.dumps(want, sort_keys=True), json.dumps({k: got[k] for k in want}, sort_keys=True) if not ok else json.dumps(want, sort_keys=True),
            ' '.join(r.stderr.split())[-160:] + (' ' + ' '.join(open(os.path.join(V, run + '.page.err')).read().split())[:300] if os.path.exists(os.path.join(V, run + '.page.err')) else ''))


def admit_gate_cells():
    """admit-gate.sh (sourced by run.sh) on a stub gate: the caller's gate-answer digest is compared at read time, a test run is not
    counted, a shard spelled through a link is judged by its physical path, a scratch shard and another suite cache are refused."""
    cells = []
    d, repo, commit, tree, gd = pagejoin_world()
    run = 'pairwf-01010000'
    V, CACHE = os.path.join(d, 'V'), os.path.join(d, 'CACHE')
    os.makedirs(V)
    kd = os.path.join(CACHE, 'kit-' + commit[:12])
    shutil.copytree(os.path.join(repo, 'conformance'), os.path.join(kd, 'conformance'))
    wt(os.path.join(kd, 'conformance', 'vana-personal-server.target.json'), '{}\n')
    sd = os.path.join(CACHE, 'suite-' + S[:12])
    os.makedirs(sd)
    shard = os.path.join(V, run + '-s0')
    sr = os.path.join(shard, 'run', 'evidence', 'private', 'results.json')
    wj(sr, {})
    os.symlink(shard, os.path.join(d, 'linkshard'))
    shutil.copytree(shard, os.path.join(d, 'copy', run + '-s0'))
    log = os.path.join(d, 'calls.log')
    cases = (
        ('the caller\'s digest is the gate\'s', 'ok', {'PDPP_GATE_EXPECT_DIGEST': 'f' * 64}, sr, sd, 'rc 0 gated'),
        ('the gate answers another digest than the caller\'s', 'ok', {'PDPP_GATE_EXPECT_DIGEST': 'a' * 64}, sr, sd, 'rc 15'),
        ('the gate answers a test run', 'test-run', {}, sr, sd, 'rc 15'),
        ('an inherited ADMIT_STATEMENTS_DIR', 'ok', {'ADMIT_STATEMENTS_DIR': os.path.join(d, 'throwaway')}, sr, sd, 'rc 10'),
        ('the shard is spelled through a link into V (judged by its physical path)', 'ok', {}, os.path.join(d, 'linkshard', 'run', 'evidence', 'private', 'results.json'), sd, 'rc 0 gated'),
        ('the shard is a copy outside V (no scratch mode)', 'ok', {}, os.path.join(d, 'copy', run + '-s0', 'run', 'evidence', 'private', 'results.json'), sd, 'rc 12'),
        ('the suite cache is not the run\'s', 'ok', {}, sr, os.path.join(CACHE, 'suite-' + 'e' * 12), 'rc 13'))
    for label, mode, extra, sr_, sd_, expect in cases:
        rm(log)
        env = pj_env(d, repo, commit, tree, mode, log, V, CACHE, **extra)
        if 'ADMIT_STATEMENTS_DIR' not in extra:
            env.pop('ADMIT_STATEMENTS_DIR', None)
        r = sh('bash', '-c', f'cd {kd}/conformance; SR={sr_}; KD={kd}; SD={sd_}; source {gd}/admit-gate.sh; echo "RC $? SHARDS ${{ADMIT_SHARDS:-none}} BOUND ${{ADMIT_BEGAN:-none}} ${{ADMIT_SUITE_HEAD:-none}} ${{ADMIT_KIT_HEAD:-none}} ${{ADMIT_CARRY_WINDOW:-none}}"', env=env)
        line = (r.stdout.strip().splitlines() or ['RC ?'])[-1]
        parts = line.split()
        got = 'rc ' + parts[1] + (' gated' if parts[1] == '0' and parts[3] != 'none' else '') if len(parts) > 3 else line
        cells.append((f'P1-6: admit-gate.sh: {label}', 'round2', expect, got, (line + ' ' + ' '.join(r.stderr.split())[-100:])))
        if label.startswith('the caller\'s digest is the gate'):
            bound = parts[parts.index('BOUND') + 1:] if 'BOUND' in parts else []
            want = ['1234', S, commit, '259200']
            cells.append(('P1-4: admit-gate.sh hands the control judge the run\'s start, heads and carry window (the carry rule is answered outside node)', 'round4', 'handed over',
                          'handed over' if bound == want else f'got {bound}', line[-200:]))
    return cells


def pagejoin_cells(kit):
    world = pagejoin_world()
    OFF = {'scratch': False, 'run': 'pairwf-01010000', 'digest': 'f' * 64, 'mode': 'unsigned'}
    refused = {'rc': 75, 'joined': False, 'pages': []}
    cells = [
        pagejoin_cell(world, 'consumer: page join, gate --heads prints heads then exits non-zero', 'heads-print-then-fail', refused),
        pagejoin_cell(world, 'consumer: page join, a test run is refused before any cache is built', 'heads-test', dict(refused, cache_built=False)),
        pagejoin_cell(world, 'consumer: page join, gate --env refuses after --heads passed', 'env-refuse', refused),
        pagejoin_cell(world, "consumer: page join, the gate's heads change between its two calls", 'heads-change', refused),
        pagejoin_cell(world, 'consumer: page join, the gate answers a test run', 'test-run', refused),
        pagejoin_cell(world, 'consumer: page join, a cache that does not match its commit after the build', 'cache-bad', {'rc': 67, 'joined': False, 'pages': []}),
        pagejoin_cell(world, 'consumer: page join, the answer changed before the join read', 'verify-fails-first', refused),
        pagejoin_cell(world, 'consumer: page join, the answer changed while the join read (page removed)', 'verify-fails-late', dict(refused, joined=True)),
        pagejoin_cell(world, 'consumer: page join, official page carries the gate answer digest, the public page names the private page; join child has no NODE_OPTIONS', 'ok',
                      {'rc': 0, 'joined': True, 'mark': OFF, 'pair_bound': True, 'node_options_leaked': False})]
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
        r = sh('bash', '-c', cmd, env=dict(os.environ, **BIN))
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
    line = (sh('bash', '-c', base, env=dict(os.environ, PDPP_VANA_SUBJECT='/evil/subject.json', **BIN)).stdout.strip().splitlines() or ['RC ?'])[-1]
    cells.append(('P2-12: static-rows-env.sh clears an inherited PDPP_VANA_SUBJECT', 'round2', 'cleared',
                  'cleared' if line.endswith('SUBJ none') and ' 0 ' in line else line, line))
    wt(os.path.join(psd, 'untracked.txt'), 'dirty\n')
    line = (sh('bash', '-c', base, env=dict(os.environ, **BIN)).stdout.strip().splitlines() or ['RC ?'])[-1]
    cells.append(('P2-14: static-rows-env.sh refuses an existing checkout that is dirty', 'round2', 'rc 73, nothing exported',
                  'rc 73, nothing exported' if line.split()[1] == '73' and line.split()[3] == 'none' else line, line))
    rm(os.path.join(psd, 'untracked.txt'))
    sh('git', '-C', psd, '-c', 'user.name=f', '-c', 'user.email=f@invalid', 'commit', '-q', '--allow-empty', '-m', 'foreign')
    line = (sh('bash', '-c', base, env=dict(os.environ, **BIN)).stdout.strip().splitlines() or ['RC ?'])[-1]
    cells.append(('P2-14: static-rows-env.sh refuses an existing checkout at another commit', 'round2', 'rc 73, nothing exported',
                  'rc 73, nothing exported' if line.split()[1] == '73' and line.split()[3] == 'none' else line, line))
    # D1-4: a relative signed dir or pins path would be checked from one directory and read from another: refused, nothing exported
    for label, signed, pins in (('relative SIGNED_DIR', 'rel/signed', os.path.join(d, 'pins.json')),
                                ('relative SUBJECT_PINS', os.path.join(d, 'signed'), 'rel/pins.json')):
        for f in ('signed/subject.json', 'pins.json', 'rel/signed/subject.json', 'rel/pins.json'):  # every path resolves from d
            wt(os.path.join(d, f), '{}\n')
        cmd = (f'PS_COMMIT={commit} PS_TREE={tree} KD={kd} PSR={psr} CACHE={d}/cache SIGNED_DIR={signed} SUBJECT_PINS={pins} '
               f'source {os.path.join(HERE, "static-rows-env.sh")}; rc=$?; echo "RC $rc TREE ${{PDPP_VANA_TARGET_PACKAGES_TREE:-none}} SUBJ ${{PDPP_VANA_SUBJECT:-none}}"')
        line = (sh('bash', '-c', cmd, cwd=d, env=dict(os.environ, **BIN)).stdout.strip().splitlines() or ['RC ?'])[-1]
        cells.append(('static-rows-env.sh: ' + label, 'wrong-subject', 'non-zero, nothing exported',
                      'non-zero, nothing exported' if line.split()[1] != '0' and line.endswith('TREE none SUBJ none') else line, line))
    return cells


def _slot_pack(fx, pins=PINS, marker=None, link_to=None, ps=PS, started=None):
    """A one-hour slot pack measured in another slot (a real pack dir directly in V), linked in as RUN-s99 with the
    RUN.oneHourSlot marker naming its group, as quota-join.sh does."""
    t0 = time.time() - 7200   # a real carried pack was measured before the run (P1-D: one measured after it refuses)
    when = dict(zip(('started', 'ran', 'finished'), started)) if started else dict(started=stamp(t0), ran=stamp(t0), finished=stamp(t0 + 600))
    pack = fx.shard('slotpack-' + fx.run.split('-')[-1], 0, pins=PINS, ps=ps, **when)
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
sys.dont_write_bytecode = True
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
    got = 'pass' if r.returncode == 0 and n['fail'] == 0 and n['pass'] == n['tests'] >= 16 else f'{n}'
    p14 = re.findall(r'^ok \d+ - (.*\(P1-4 [a-z]+\))', r.stdout, re.M)
    return [('isolated-controls unit tests (test-isolated-controls.mts)', 'right', 'pass', got, r.stderr[-120:] or f'{n["pass"]} of {n["tests"]} pass'),
            ('P1-4: an isolated control older than the carry window, or run at heads that do not carry, is not admitted (unit tests)', 'round4', 'age and instrument pass',
             'age and instrument pass' if len(p14) == 2 and got == 'pass' else f'{p14}', '; '.join(p14))]


def heads_cell():
    """--heads skips the signed checks by design. Its only caller, pagejoin.sh, uses it to build caches and then joins only
    what `gate.py RUN --env` returns, refusing when the heads differ between the two calls (pagejoin.sh:33, 86-88)."""
    text = open(os.path.join(HERE, 'pagejoin.sh')).read()
    callers = []
    for path in tuple(os.path.join(HERE, n) for n in ('pagejoin.sh', 'admit-gate.sh', 'admit_write.py', 'run.sh', 'admit_run.py')):
        if '--heads' in open(path).read():
            callers.append(os.path.basename(path))
    ok = callers == ['pagejoin.sh'] and '"$GATE" "$n" --env' in text and 'the gate\'s heads changed between calls' in text
    return [('--heads: only pagejoin.sh calls it, and joins only what --env returns', 'audit', 'heads then --env',
             'heads then --env' if ok else 'callers ' + ' '.join(callers), ' '.join(callers))]


def admit_run_cell():
    """admit_run.py is a wrapper of admit_write.write, which calls gate.resolve first: a run the gate refuses gives 'admit: REFUSED',
    exit status 1 and no tally file."""
    run = 'nosuchrun-01010000'
    out = os.path.join(FX, 'cv', 'tally-admit-run.txt')
    rm(out)
    r = sh('python3', '-I', os.path.join(HERE, 'admit_run.py'), run, out)
    got = 'refused, exit 1, nothing written' if r.stdout.startswith('admit: REFUSED') and r.returncode == 1 and not os.path.exists(out) else f'exit {r.returncode}: {(r.stdout or r.stderr)[:100]}'
    return [('consumer: status admit (admit_run.py -> admit_write.write)', 'absent', 'refused, exit 1, nothing written', got, r.stdout[:160])]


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


# ---- round 3 (second independent read at 1fb25849c) ----
def _new_commit(repo, rel, text):
    wt(os.path.join(repo, rel), text)
    g = ['git', '-C', repo, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    assert sh(*g, 'add', '-A').returncode == 0 and sh(*g, 'commit', '-q', '-m', 'fixture change').returncode == 0
    return sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()


def _repoint_product(fx, pack, kit=None, suite=None):
    """The pack's product line names the kit and suite it was measured at (as the kit's own measure writes it)."""
    text = json.load(open(os.path.join(pack, MEASURE)))['product']
    if kit:
        text = re.sub(r'; kit [0-9a-f]{40}', f'; kit {kit}', text)
    if suite:
        text = re.sub(r'; suite [0-9a-f]{40}', f'; suite {suite}', text)
    fx.edit(os.path.join(pack, MEASURE), lambda m: m.update(product=text))
    wt(os.path.join(pack, 'product.txt'), text + '\n')


def _carried_heads(kit_repo=None, suite_repo=None, kit_file=None, suite_file=None):
    """A one-hour pack measured at another kit and/or suite commit (a new commit that changes kit_file / suite_file)."""
    def fn(fx):
        _slot_pack(fx)
        pack = os.path.realpath(fx.s(99))
        k = _new_commit(os.path.join(FX, 'kitrepo'), kit_file, 'changed\n') if kit_file else None
        u = _new_commit(os.path.join(FX, 'pdpprepo'), suite_file, 'changed\n') if suite_file else None
        def m(x):
            if k: x['kit'] = {'head': k}
            if u: x['suite'] = {'ref': u}
        fx.edit(os.path.join(pack, MEASURE), m)
        _repoint_product(fx, pack, kit=k, suite=u)
        if k:
            fx.edit(os.path.join(pack, RESULTS), lambda r: r['identity'].update(targetVersion='kit@' + k))
    return fn


def _old_pack(fx):
    old = time.time() - 30 * 86400
    _slot_pack(fx, started=(stamp(old), stamp(old), stamp(old + 3600)))


def _self_carry(fx):
    group = json.load(open(fx.f(MEASURE)))['group']
    os.symlink(fx.s(1), fx.s(99))
    wt(os.path.join(fx.p['V'], fx.run + '.oneHourSlot'), '\n'.join(group) + '\n')


def _revocations(fx, text='{"revocations": []}\n', old=True):
    path = os.path.join(fx.p['SIGNED'], 'revocations.json')
    wt(path, text)
    if old:
        t = max(os.path.getmtime(os.path.join(fx.p['SIGNED'], f)) for f in gate.SIGNED_FILES)
        os.utime(path, (t, t))


def _revocations_newer(fx):
    _revocations(fx)
    t = max(os.path.getmtime(os.path.join(fx.p['SIGNED'], f)) for f in gate.SIGNED_FILES + gate.OPTIONAL_SIGNED)
    for f in gate.SIGNED_FILES:
        os.utime(os.path.join(fx.p['SIGNED'], f), (t - 60, t - 60))
    wt(fx.p['SIGNED_AT'], stamp(t - 30) + '\n')


def _assessment_all(outcome):
    def fn(fx):
        fx.edit(fx.f(ASSESS), lambda a: a.update(required=[{'caseId': c['caseId'], 'outcome': outcome} for c in a['required']] if outcome else []))
    return fn


def _product_text(extra):
    def fn(fx):
        text = fx.product() + extra
        fx.edit(fx.f(MEASURE), lambda m: m.update(product=text.strip()))
        wt(fx.f('product.txt'), text)
    return fn


def _cache_link(fx, rel, kind):
    root = os.path.join(fx.p['CACHE'], f'kit-{fx.kit[:12]}' if kind == 'kit' else f'suite-{S[:12]}')
    path = os.path.join(root, rel)
    rm(path)
    os.makedirs(os.path.join(fx.root, 'elsewhere-deps'), exist_ok=True)
    os.symlink(os.path.join(fx.root, 'elsewhere-deps'), path)


ROUND3 = [
    # P1-A: revocations are a signed file
    ('P1-A', 'a revocations.json beside the signed files (same age) counts as signed', lambda fx: _revocations(fx), 'signed signedDir', None),
    ('P1-A', 'revocations.json written after the run started', lambda fx: _revocations(fx, old=False), 'refused', 'at or after the run started'),
    ('P1-A', 'revocations.json 30 s newer than signed-at.txt (the other signed files are not)', _revocations_newer, 'refused', 'newer than'),
    ('P1-A', 'revocations.json is not JSON', lambda fx: _revocations(fx, 'not json'), 'refused', 'not JSON'),
    ('P1-A', 'revocations.json is a link', lambda fx: (_revocations(fx), _link_away(os.path.join(fx.p['SIGNED'], 'revocations.json'))), 'refused', 'not a regular file'),
    # P1-B: the home folder is the passwd entry's; deps tree; paths
    ('P1-B', 'the deps tree is missing its tsx loader', lambda fx: rm(os.path.join(fx.p['DEPS'], 'node_modules', 'tsx')), 'refused', None),
    # P1-C: the code that runs
    ('P1-C', 'suite cache: node_modules is a link to another folder', lambda fx: _cache_link(fx, 'node_modules', 'suite'), 'refused', 'link to the deps'),
    ('P1-C', 'suite cache: a second node_modules folder', lambda fx: wt(os.path.join(fx.p['CACHE'], f'suite-{S[:12]}', 'packages', 'list-envelope', 'node_modules', 'x.js'), 'x\n'), 'refused', 'node_modules'),
    ('P1-C', 'kit cache: the suite link points elsewhere', lambda fx: _cache_link(fx, os.path.join('conformance', 'node_modules', '@pdpp', 'conformance-suite'), 'kit'), 'refused', 'suite cache'),
    ('P1-C', 'kit cache: an extra package in node_modules', lambda fx: wt(os.path.join(fx.p['CACHE'], f'kit-{fx.kit[:12]}', 'conformance', 'node_modules', 'evil', 'index.js'), 'x\n'), 'refused', 'holds more'),
    # P1-D: the carried one-hour pack
    ('P1-D', 'carried pack measured a month ago', _old_pack, 'refused', 'not measured within'),
    ('P1-D', 'carried pack that is one of the run\'s own shards', _self_carry, 'refused', 'shard of this run'),
    ('P1-D', 'carried pack at another kit commit, no frozen file changed (carries)', _carried_heads(kit_file='conformance/notes.txt'), 'signed signedDir', None),
    ('P1-D', 'carried pack at another kit commit, a frozen file changed', _carried_heads(kit_file='conformance/run.sh'), 'refused', 'a file the one-hour case loads'),
    ('P1-D', 'carried pack at another suite commit, no frozen file changed (carries)', _carried_heads(suite_file='packages/conformance-suite/src/b.ts'), 'signed signedDir', None),
    ('P1-D', 'carried pack at another suite commit, the harness changed', _carried_heads(suite_file='packages/conformance-suite/src/harness/h.ts'), 'refused', 'a file the one-hour case loads'),
    # P2-C: what counts
    ('P2-C', 'a shard whose assessment has no case that ran (every case not run)', _assessment_all('not-run'), 'refused', 'no case that ran'),
    ('P2-C', 'a shard whose assessment is empty', _assessment_all(None), 'refused', 'no case that ran'),
    ('P2-C', 'product.txt has a second line', _product_text('\nproduct: another line'), 'refused', 'no 40-hex'),
    ('P2-C', 'product.txt has text after the product', _product_text(' (extra)'), 'refused', 'no 40-hex'),
]


# ---- round 4 (third independent read at be0c23152) ----
def _from_base(repo, base, edit):
    """A commit on top of BASE (not on the fixture repo's HEAD, which earlier cells moved), fetched into REPO."""
    clone = os.path.join(FX, 'clone-' + os.path.basename(repo))
    rm(clone)
    assert sh('git', 'clone', '-q', '--no-checkout', repo, clone).returncode == 0
    g = ['git', '-C', clone, '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false']
    assert sh(*g, 'checkout', '-q', base).returncode == 0
    edit(clone)
    assert sh(*g, 'add', '-A').returncode == 0 and sh(*g, 'commit', '-q', '-m', 'fixture rename').returncode == 0
    assert sh('git', '-C', repo, 'fetch', '-q', clone, 'HEAD').returncode == 0
    return sh('git', '-C', clone, 'rev-parse', 'HEAD').stdout.strip()


def _rename_kit(c):
    os.rename(os.path.join(c, 'conformance', 'run2.sh'), os.path.join(c, 'conformance', 'run.sh'))


def _rename_suite(c):
    os.makedirs(os.path.join(c, 'packages', 'conformance-suite', 'src', 'harness'))
    os.rename(os.path.join(c, 'packages', 'conformance-suite', 'src', 'lib', 'h.ts'), os.path.join(c, 'packages', 'conformance-suite', 'src', 'harness', 'h.ts'))


def _carried_renamed(kind):
    """A one-hour pack measured at a commit that moved a frozen file (the run's head has it under another name)."""
    def fn(fx):
        _slot_pack(fx)
        pack = os.path.realpath(fx.s(99))
        if kind == 'kit':
            k = _from_base(os.path.join(FX, 'kitrepo'), fx.kit, _rename_kit)
            fx.edit(os.path.join(pack, MEASURE), lambda m: m.update(kit={'head': k}))
            _repoint_product(fx, pack, kit=k)
            fx.edit(os.path.join(pack, RESULTS), lambda r: r['identity'].update(targetVersion='kit@' + k))
        else:
            u = _from_base(os.path.join(FX, 'pdpprepo'), S, _rename_suite)
            fx.edit(os.path.join(pack, MEASURE), lambda m: m.update(suite={'ref': u}))
            _repoint_product(fx, pack, suite=u)
    return fn


def _future_pack(fx):
    # a later slot's pack linked in by mistake: it started a few seconds after the run's start minute
    t = gate._run_start(fx.run.rsplit('-', 1)[1], time.time()) + 5
    _slot_pack(fx, started=(stamp(t), stamp(t), stamp(t + 30)))


def _hoisted_without_json(fx):
    os.makedirs(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'bar@1.0.0', 'node_modules', 'bar'))


def _scoped_without_json(fx):
    os.makedirs(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'bar@1.0.0', 'node_modules', '@bar', 'baz'))


def _dot_folder_without_json(fx):
    os.makedirs(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'bar@1.0.0', 'node_modules', '.evil'))


def _real_pkg(fx, rel):
    """A package entry that is a real folder, not a link into .pnpm: node resolves the name from it, whatever its package.json says."""
    wt(os.path.join(fx.p['DEPS'], rel, 'package.json'), '{"name": "real", "version": "1.0.0"}\n')


def _outside_pkg(fx, name='out'):
    """A package folder outside the deps tree (a stale checkout's, a local build)."""
    wt(os.path.join(fx.root, 'outside', name, 'package.json'), '{"name": "out", "version": "1.0.0"}\n')
    return os.path.join(fx.root, 'outside', name)


def _link_out(rel, name='out'):
    def mut(fx):
        os.symlink(_outside_pkg(fx, name), os.path.join(fx.p['DEPS'], rel))
    return mut


def _link_chain(fx):
    os.symlink(_outside_pkg(fx), os.path.join(fx.root, 'outside', 'hop'))
    os.symlink(os.path.join(fx.root, 'outside', 'hop'), os.path.join(fx.p['DEPS'], 'node_modules', 'chain'))


def _linked_scope(fx):
    wt(os.path.join(fx.root, 'outside', 'scope', 'real', 'package.json'), '{"name": "real", "version": "1.0.0"}\n')
    os.symlink(os.path.join(fx.root, 'outside', 'scope'), os.path.join(fx.p['DEPS'], 'node_modules', '@linked'))


def _workspace_pkg(fx, version='1.0.0'):
    """A workspace folder of the deps tree (DEPS/packages/ws), linked from the suite workspace node_modules as pnpm does."""
    wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'package.json'), WS_PACKAGE_JSON.replace('1.0.0', version))
    wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'index.ts'), WS_INDEX)
    os.symlink(os.path.join('..', '..', 'ws'), os.path.join(fx.p['DEPS'], 'packages', 'conformance-suite', 'node_modules', 'ws'))


def _link_inside_without_json(fx):
    os.makedirs(os.path.join(fx.p['DEPS'], 'packages', 'nopj'))
    os.symlink(os.path.join('..', '..', 'nopj'), os.path.join(fx.p['DEPS'], 'packages', 'conformance-suite', 'node_modules', 'nopj'))


def _link_dangling(fx):
    os.symlink(os.path.join('..', '..', 'missing'), os.path.join(fx.p['DEPS'], 'packages', 'conformance-suite', 'node_modules', 'missing'))


def _outer_node_modules(fx):
    os.makedirs(os.path.join(fx.root, 'node_modules'))


def _product_other_kit(fx):
    text = f'product: PS fixture {PS} (packages tree {TREE}); kit {"7" * 40}; suite {S}'
    fx.edit(fx.f(MEASURE), lambda m: m.update(product=text))
    wt(fx.f('product.txt'), text + '\n')


def _case_ends_before_it_starts(fx):
    t = time.time() + 30
    fx.edit(fx.f(RESULTS), lambda r: r['runs'].__setitem__(0, {'startedAt': stamp(t), 'finishedAt': stamp(t - 20)}))


def _shard_spelled_s01(fx):
    shutil.copytree(fx.s(1), os.path.join(fx.p['V'], fx.run + '-s01'))


ROUND4 = [
    ('P1-D', 'carried pack at a kit commit that moved a frozen file (a rename)', _carried_renamed('kit'), 'refused', 'a file the one-hour case loads'),
    ('P1-D', 'carried pack at a suite commit that moved a frozen file into harness/ (a rename)', _carried_renamed('suite'), 'refused', 'a file the one-hour case loads'),
    ('P1-D', 'carried pack that started after the run did', _future_pack, 'refused', 'not measured within'),
    ('P1-C', 'an installed package folder without package.json', _hoisted_without_json, 'refused', 'without package.json'),
    ('R5-1', 'a package entry of DEPS/node_modules that is a real folder', lambda fx: _real_pkg(fx, 'node_modules/real'), 'refused', 'pnpm isolated install'),
    ('R5-1', 'a scoped package entry of DEPS/node_modules that is a real folder', lambda fx: _real_pkg(fx, 'node_modules/@scope/real'), 'refused', 'pnpm isolated install'),
    ('R5-1', 'a package entry of the suite workspace node_modules that is a real folder', lambda fx: _real_pkg(fx, 'packages/conformance-suite/node_modules/real'), 'refused', 'pnpm isolated install'),
    ('R5-1', 'a package entry of the hoisted .pnpm/node_modules that is a real folder', lambda fx: _real_pkg(fx, 'node_modules/.pnpm/node_modules/real'), 'refused', 'pnpm isolated install'),
    ('R5-1', 'a scoped package entry of the hoisted .pnpm/node_modules that is a real folder', lambda fx: _real_pkg(fx, 'node_modules/.pnpm/node_modules/@types/real'), 'refused', 'pnpm isolated install'),
    ('R5-1', 'a file that is not a link among the entries of DEPS/node_modules', lambda fx: wt(os.path.join(fx.p['DEPS'], 'node_modules', 'stray.js'), 'x\n'), 'refused', 'pnpm isolated install'),
    ('R6-1', 'a link of DEPS/node_modules to a folder outside the deps tree', _link_out('node_modules/out'), 'refused', 'outside the deps tree'),
    ('R6-1', 'a link of the suite workspace node_modules to a folder outside the deps tree', _link_out('packages/conformance-suite/node_modules/out'), 'refused', 'outside the deps tree'),
    ('R6-1', 'a link of the hoisted .pnpm/node_modules to a folder outside the deps tree', _link_out('node_modules/.pnpm/node_modules/out'), 'refused', 'outside the deps tree'),
    ('R6-1', 'a link to a link that ends outside the deps tree', _link_chain, 'refused', 'outside the deps tree'),
    ('R6-1', 'a scope name of DEPS/node_modules that is a link', _linked_scope, 'refused', 'scope name that is a link'),
    ('R6-1', 'a link to a folder of the deps tree that has no package.json', _link_inside_without_json, 'refused', 'not a folder with a package.json'),
    ('R6-1', 'a link to a folder of the deps tree that does not exist (it could appear later)', _link_dangling, 'refused', 'not a folder with a package.json'),
    ('R5-2', 'a scoped installed package folder without package.json', _scoped_without_json, 'refused', 'without package.json'),
    ('R5-2', 'a dot-named folder without package.json under .pnpm that pnpm does not leave', _dot_folder_without_json, 'refused', 'without package.json'),
    ('P2-A', 'a node_modules folder above the cache folder (node would resolve from it)', _outer_node_modules, 'refused', 'sits above the caches'),
    ('P2-A', 'product.txt names another kit than measure.json', _product_other_kit, 'refused', 'another kit or suite'),
    ('P2-A', 'a case run that ends before it starts', _case_ends_before_it_starts, 'refused', 'outside the measured window'),
    ('P2-A', 'a shard folder spelled RUN-s01 beside RUN-s1', _shard_spelled_s01, 'refused', 'not in the counted set'),
]


def anchor_cells():
    """P1-3: a link in the path of a trust anchor, and the gate folder reached through a link."""
    cells = []
    env = dict(os.environ)
    real = os.path.join(FX, 'anchors-real')
    rm(real)
    os.makedirs(os.path.join(real, 'lead'))
    link = os.path.join(FX, 'anchors-link')
    rm(link)
    os.symlink(real, link)
    for name, var in (('the signed folder', 'PDPP_GATE_SIGNED'), ('the deps tree', 'PDPP_GATE_DEPS'), ('signed-at.txt', 'PDPP_GATE_SIGNED_AT')):
        try:
            gate.official(dict(env, **{var: os.path.join(link, 'lead', 'x')}))
            got, why = 'accepted', ''
        except gate.Refused as e:
            got, why = ('refused' if 'link in its path' in str(e) else 'refused for another reason'), str(e)
        cells.append((f'P1-3: {name} reached through a link in its path', 'round4', 'refused', got, why))
    # the gate folder reached through a link: PSR is still the checkout that holds the real folder
    lg = os.path.join(FX, 'linked-gate')
    rm(lg)
    os.symlink(os.path.dirname(os.path.realpath(GATE)), lg)
    probe = (f'import importlib.util, os, sys\nsys.dont_write_bytecode = True\nspec = importlib.util.spec_from_file_location("g", {os.path.join(lg, os.path.basename(GATE))!r})\n'
             'g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n'
             'p = g.official({"PDPP_GATE_V": "/v", "PDPP_GATE_PLAN": "/p", "PDPP_GATE_CACHE": "/c"})\nprint(p["PSR"])\n')
    out = subprocess.run(['python3', '-I', '-c', probe], capture_output=True, text=True, timeout=60)
    want = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(GATE))))
    cells.append(('P1-3: gate.py reached through a link to its folder judges against the checkout that holds the real folder', 'round4', want,
                  out.stdout.strip() or out.stderr.strip()[-120:], out.stderr[-120:]))
    return cells


def carries_cells(kit):
    """gate.py --carries (the control judge's call to the suite's carry rule), on the fixture repos."""
    cells = []
    env = dict(os.environ, PDPP_GATE_TEST_MODE='1', PDPP_GATE_PSR=os.path.join(FX, 'kitrepo'), PDPP_GATE_PDPP=os.path.join(FX, 'pdpprepo'))
    for k in ('PDPP_GATE_V', 'PDPP_GATE_PLAN', 'PDPP_GATE_CACHE'):
        env.pop(k, None)   # --carries needs no run folders
    renamed = _from_base(os.path.join(FX, 'kitrepo'), kit, _rename_kit)
    cases = (('a kit commit that moved a frozen file', 'kit', renamed, kit, 3), ('the same head', 'kit', kit, kit, 0),
             ('an unknown head', 'kit', 'e' * 40, kit, 3), ('a head that is not 40 hex', 'kit', 'abc', kit, 3))
    for label, kind, then, now, rc in cases:
        r = subprocess.run(['python3', '-I', GATE, '--carries', kind, then, now], capture_output=True, text=True, timeout=60, env=env)
        cells.append((f'P1-4: gate.py --carries: {label}', 'round4', f'exit {rc}', f'exit {r.returncode}', r.stderr[-120:]))
    return cells


def real_heads_cell(kit, run, other):
    """pagejoin.sh parses `gate.py RUN --heads` itself: the REAL gate's output, read by pagejoin.sh's own read line."""
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    env = dict(os.environ, PDPP_GATE_TEST_MODE='1', PDPP_GATE_V=fx.p['V'], PDPP_GATE_PLAN=fx.p['PLAN'], PDPP_GATE_CACHE=fx.p['CACHE'], PDPP_GATE_DEPS=fx.p['DEPS'],
               PDPP_GATE_SIGNED=fx.p['SIGNED'], PDPP_GATE_PUB=fx.p['PUB'], PDPP_GATE_SIGNED_AT=fx.p['SIGNED_AT'], PDPP_GATE_UNSTABLE=fx.p['UNSTABLE'],
               PDPP_GATE_PSR=fx.p['PSR'], PDPP_GATE_PDPP=fx.p['PDPP'])
    out = subprocess.run(['python3', '-I', GATE, fx.run, '--heads'], capture_output=True, text=True, timeout=120, env=env)
    line = [l for l in open(os.path.join(HERE, 'pagejoin.sh')).read().splitlines() if l.startswith('read -r SUITE_SHA')]
    if out.returncode != 0 or len(line) != 1:
        return [('P2-A: gate.py --heads, read by pagejoin.sh\'s own read line: DEPS and the test flag land in their variables', 'round4', 'DEPS and TEST_FLAG right',
                 f'rc {out.returncode} {len(line)} read lines', out.stderr[-120:])]
    r = sh('bash', '-c', f'HEADS={shlex.quote(out.stdout.strip())}\n{line[0]}\necho "DEPS=$DEPS TEST=$TEST_FLAG"')
    want = f'DEPS={fx.p["DEPS"]} TEST=1'
    return [('P2-A: gate.py --heads, read by pagejoin.sh\'s own read line: DEPS and the test flag land in their variables', 'round4', want,
             r.stdout.strip(), r.stderr[-120:])]


def _quoted(s):
    import shlex
    parts = shlex.split(s)
    return parts[0] if parts else ''


def round2_cells(kit, run, other):
    cells = []
    for finding, label, mut, expect, reason in ROUND2 + ROUND3 + ROUND4:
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
        ok = str(o.get('pack', '')).startswith('slotpack-') and o.get('suite') == S and o.get('kit') == kit
        cells.append((f'P1-2: the answer records the carried pack\'s source run and heads ({mode})', 'round2', 'recorded',
                      'recorded' if ok else f'missing: {o}', ''))
    # P1-6: what the answer covered is re-read when a consumer verifies it (same size, mtime kept)
    def _deps_pkg(fx):
        _same_size_edit_keep_mtime(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'foo', 'package.json'), '1.0.0', '1.0.1')

    def _tsx_swapped(fx):
        link = os.path.join(fx.p['DEPS'], 'node_modules', 'tsx')
        rm(link)
        wt(os.path.join(link, 'dist', 'esm', 'index.mjs'), 'export {};\n')

    def _relink(fx, rel):
        link = os.path.join(fx.p['DEPS'], rel)
        rm(link)
        os.symlink(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.1', 'node_modules', 'foo'), link)

    swaps = [
        ('a shard results.json byte changed', None, lambda fx: _same_size_edit_keep_mtime(fx.f(RESULTS, 0), '"pass"', '"fail"'), 'refused'),
        ('signed statements.json changed', None, lambda fx: _same_size_edit_keep_mtime(os.path.join(fx.p['SIGNED'], 'statements.json'), '[]', '{}'), 'refused'),
        ('a revocations.json appears beside the signed files (P1-A)', None, lambda fx: _revocations(fx), 'refused'),
        ('the revocations.json of the answer is removed (P1-A)', lambda fx: _revocations(fx), lambda fx: rm(os.path.join(fx.p['SIGNED'], 'revocations.json')), 'refused'),
        ('the kit cache changed', None, lambda fx: _append(_cache_file(fx, 'kit'), '\n// changed\n'), 'refused'),
        ('the unstable list gained a comment line', None, lambda fx: _append(fx.p['UNSTABLE'], '# edited\n'), 'refused'),
        ('a package of the deps tree changed version (P1-C)', None, _deps_pkg, 'refused'),
        ('the tsx loader was swapped (P1-C)', None, _tsx_swapped, 'refused'),
        ('a scoped link moved to another installed version (P1-2)', None, lambda fx: _relink(fx, os.path.join('node_modules', '@scope', 'pkg')), 'refused'),
        ('a hoisted @types entry moved to another installed version (P1-2)', None, lambda fx: _relink(fx, os.path.join('node_modules', '.pnpm', 'node_modules', '@types', 'foo')), 'refused'),
        ('a shard report.json appears (P2-A)', None, lambda fx: wj(fx.f('run/report.json', 0), {'answeringBuild': {'kind': 'equal'}}), 'refused'),
        ('the subject pins of a shard changed, same size (P2-A, unsigned)', _unsigned,
         lambda fx: _same_size_edit_keep_mtime(fx.f(PINSF, 0), '1' * 64, '5' * 64), 'refused'),
        ('nothing changed', None, lambda fx: None, 'valid'),
    ]
    for label, pre, mut, expect in swaps:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        if pre:
            pre(fx)
        g = gate.resolve(fx.run, p=fx.p)
        mut(fx)
        try:
            gate.verify(fx.run, g['digest'], p=fx.p)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'P1-6: verify after a change since the answer: {label}', 'round2', expect, got, why))
    # R5-1, R6-1: a package node would resolve (a real folder; a link to a folder outside the deps tree, through a link, or in a
    # linked scope; a workspace link) is there when the answer is made and its package.json is replaced after (same size,
    # mtime kept): the answer must refuse at resolve, or at verify
    def _setup(prep, rel):
        def go(fx):
            prep(fx)
            return os.path.join(rel(fx) if callable(rel) else os.path.join(fx.p['DEPS'], rel), 'package.json')
        return go
    outside = lambda name: (lambda fx: os.path.join(fx.root, 'outside', name))   # noqa: E731
    swapped = [
        ('R5-1', 'a real-folder package of DEPS/node_modules', _setup(lambda fx: _real_pkg(fx, 'node_modules/real'), 'node_modules/real')),
        ('R5-1', 'a real-folder package of a scoped name of DEPS/node_modules', _setup(lambda fx: _real_pkg(fx, 'node_modules/@scope/real'), 'node_modules/@scope/real')),
        ('R5-1', 'a real-folder package of the suite workspace node_modules', _setup(lambda fx: _real_pkg(fx, 'packages/conformance-suite/node_modules/real'), 'packages/conformance-suite/node_modules/real')),
        ('R5-1', 'a real-folder package of the hoisted .pnpm/node_modules', _setup(lambda fx: _real_pkg(fx, 'node_modules/.pnpm/node_modules/real'), 'node_modules/.pnpm/node_modules/real')),
        ('R6-1', 'a link of DEPS/node_modules to a folder outside the deps tree', _setup(_link_out('node_modules/out'), outside('out'))),
        ('R6-1', 'a link to a link that ends outside the deps tree', _setup(_link_chain, outside('out'))),
        ('R6-1', 'a member of a linked scope folder', _setup(_linked_scope, outside('scope/real'))),
        ('R6-1', 'a workspace link whose target is a folder of the deps tree', _setup(_workspace_pkg, 'packages/ws')),
    ]
    for finding, label, setup in swapped:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        try:
            pj = setup(fx)
            g = gate.resolve(fx.run, p=fx.p)
            _same_size_edit_keep_mtime(pj, '"1.0.0"', '"1.0.1"')
            gate.verify(fx.run, g['digest'], p=fx.p)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'{finding}: {label} has its package.json replaced after the answer', 'round5', 'refused', got, why))
    # R6-1: a workspace link to a folder of the deps tree holding a package.json is what pnpm makes: it is accepted
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    _workspace_pkg(fx)
    try:
        gate.verify(fx.run, gate.resolve(fx.run, p=fx.p)['digest'], p=fx.p)
        got, why = 'valid', ''
    except gate.Refused as e:
        got, why = 'refused', str(e)
    cells.append(('R6-1: a workspace link to a folder of the deps tree that holds a package.json is accepted', 'round5', 'valid', got, why))
    # R7-1: the tree says what it was built from (build-deps-tree.sh writes built-from.json); no such file, or one that is not
    # {suite, lockfileBlob, lockfileSha256, pnpm}, refuses
    def _bf(edit):
        def go(fx):
            path = os.path.join(fx.p['DEPS'], 'built-from.json')
            if edit == 'absent':
                os.remove(path)
            elif edit == 'not json':
                wt(path, 'not json\n')
            elif edit == 'link':
                os.rename(path, path + '.real')
                os.symlink(path + '.real', path)
            elif edit == 'a folder':
                os.remove(path)
                os.makedirs(path)
            else:
                write_built_from(fx.p['DEPS'], **edit)
        return go
    for label, edit in (('is absent', 'absent'), ('is not JSON', 'not json'), ('is a link', 'link'), ('is a folder', 'a folder'),
                        ('has a suite that is not 40 hex', {'suite': 'abc'}), ('has a lockfile blob that is not 40 hex', {'lockfileBlob': 'abc'}),
                        ('has a lockfile sha256 that is not 64 hex', {'lockfileSha256': 'f' * 40}), ('has no pnpm version', {'pnpm': None})):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        _bf(edit)(fx)
        try:
            gate.resolve(fx.run, p=fx.p)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'R7-1: built-from.json of the deps tree {label}', 'round7', 'refused', got, why))
    # R7-2: the tree was installed from the lockfile of the run's suite commit; another lockfile refuses (with the message that names it)
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    write_built_from(fx.p['DEPS'], lockfileBlob='e' * 40)
    try:
        gate.resolve(fx.run, p=fx.p)
        got, why = 'valid', ''
    except gate.Refused as e:
        got, why = 'refused', str(e)
    cells.append(('R7-2: a deps tree built from another lockfile than the run suite\'s refuses', 'round7', 'refused', got, why))
    # R7-3: a workspace folder the tree links to is the run suite's own folder (the same git tree id): its source runs in the join
    for label, prep in (('a file added to it', lambda fx: wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'extra.ts'), 'export const x = 1;\n')),
                        ('a source file changed', lambda fx: wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'index.ts'), 'export const w = 2;\n')),
                        ('its executable bit set on a source file', lambda fx: os.chmod(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'index.ts'), 0o755))):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        _workspace_pkg(fx)
        prep(fx)
        try:
            gate.resolve(fx.run, p=fx.p)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'R7-3: a workspace folder of the deps tree with {label} is not the run suite\'s folder', 'round7', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['DEPS'], 'packages', 'nosuite', 'package.json'), '{"name": "nosuite", "version": "1.0.0"}\n')
    os.symlink(os.path.join('..', '..', 'nosuite'), os.path.join(fx.p['DEPS'], 'packages', 'conformance-suite', 'node_modules', 'nosuite'))
    try:
        gate.resolve(fx.run, p=fx.p)
        got, why = 'valid', ''
    except gate.Refused as e:
        got, why = 'refused', str(e)
    cells.append(('R7-3: a workspace folder of the deps tree that the run suite does not have refuses', 'round7', 'refused', got, why))
    # R7-3: a source file of a workspace folder (same size, mtime kept) and built-from.json replaced after the answer: verify refuses
    for label, setup, path, old, new in (
            ('a source file of a workspace folder', _workspace_pkg, ('packages', 'ws', 'index.ts'), 'w = 1', 'w = 2'),
            ('built-from.json', lambda fx: None, ('built-from.json',), '12.6.0', '12.6.1')):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        try:
            setup(fx)
            g = gate.resolve(fx.run, p=fx.p)
            _same_size_edit_keep_mtime(os.path.join(fx.p['DEPS'], *path), old, new)
            gate.verify(fx.run, g['digest'], p=fx.p)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'R7-3: {label} replaced after the answer', 'round7', 'refused', got, why))
    # R7-4: the answer records what the tree was built from, and the build script is one of the gate scripts the answer hashes
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    g = gate.resolve(fx.run, p=fx.p)
    want = {'suite': S, 'lockfileBlob': sh('git', '-C', os.path.join(FX, 'pdpprepo'), 'rev-parse', f'{S}:pnpm-lock.yaml').stdout.strip(),
            'lockfileSha256': hashlib.sha256(b'lockfileVersion: 9\n').hexdigest(), 'pnpm': '12.6.0', 'npmrcBlob': None, 'pnpmPath': None, 'pnpmSha256': None}
    cells.append(('R7-4: the answer records the suite commit, lockfile blob and sha256 and pnpm version the deps tree was built from',
                  'round7', 'recorded', 'recorded' if g.get('depsBuiltFrom') == want else f'{g.get("depsBuiltFrom")}', ''))
    cells.append(('R7-4: build-deps-tree.sh is one of the gate scripts the answer hashes', 'round7', 'hashed',
                  'hashed' if 'build-deps-tree.sh' in g.get('scripts', {}) else 'not hashed', ''))
    # R8-1 (class): every link anywhere in the deps tree stays inside it, and every file of it is in the digest
    def _foo(fx, rel=''):
        return os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'foo', rel)

    def _ws_nm(fx):   # the workspace folder packages/ws (the suite's own: _workspace_pkg) and its own node_modules, which pnpm makes for it
        _workspace_pkg(fx)
        nm = os.path.join(fx.p['DEPS'], 'packages', 'ws', 'node_modules')
        os.makedirs(nm)
        return nm

    def _resolve(fx):
        try:
            g = gate.resolve(fx.run, p=fx.p)
            return g, 'valid', ''
        except gate.Refused as e:
            return None, 'refused', str(e)
    leaving = (
        ('a link in another workspace folder\'s own node_modules to a folder outside the tree', lambda fx: os.symlink(_outside_pkg(fx), os.path.join(_ws_nm(fx), 'leak'))),
        ('a link in a .pnpm package\'s own node_modules to a folder outside the tree', lambda fx: os.symlink(_outside_pkg(fx), os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'leak'))),
        ('a link in a folder that is no node_modules at all to a folder outside the tree', lambda fx: os.symlink(_outside_pkg(fx), os.path.join(fx.p['DEPS'], 'packages', 'anywhere'))),
        ('a link that leaves the tree and comes back (the first hop is outside)', lambda fx: (
            os.symlink(_foo(fx), os.path.join(fx.root, 'outside-hop')),
            os.symlink(os.path.join(fx.root, 'outside-hop'), os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'hop')))),
        ('a link in another workspace folder\'s own node_modules that does not resolve', lambda fx: os.symlink(os.path.join('..', 'missing'), os.path.join(_ws_nm(fx), 'gone'))),
        ('a named pipe', lambda fx: os.mkfifo(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'pipe'))),
    )
    for label, prep in leaving:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        prep(fx)
        _, got, why = _resolve(fx)
        cells.append((f'R8-1: {label} refuses', 'round8', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    os.symlink(os.path.join('..', '..', '..', 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'foo'), os.path.join(_ws_nm(fx), 'foo'))
    _, got, why = _resolve(fx)
    cells.append(('R8-1: a link in another workspace folder\'s own node_modules into .pnpm (what pnpm makes) is accepted', 'round8', 'valid', got, why))
    # R8-1: what the digest binds is the whole tree: each of these changes after the answer is made (same size, mtime kept where a file is edited)
    alt = lambda fx: (shutil.copytree(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules'), os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0-alt', 'node_modules'), symlinks=True),   # noqa: E731
                      wt(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0-alt', 'node_modules', 'foo', 'index.js'), 'module.exports = 2;\n'))
    def _dep_link(fx):
        wt(_foo(fx, 'index.js'), 'module.exports = 1;\n')
        alt(fx)
        os.symlink(os.path.join('..', '..', 'foo@1.0.0', 'node_modules', 'foo'), os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'dep'))
    changes = (
        ('a file of a package changes, its package.json the same', lambda fx: wt(_foo(fx, 'index.js'), 'module.exports = 1;\n'),
         lambda fx: _same_size_edit_keep_mtime(_foo(fx, 'index.js'), '= 1', '= 2')),
        ('a file is added to a package', lambda fx: None, lambda fx: wt(_foo(fx, 'added.js'), 'module.exports = 3;\n')),
        ('a file of a package is removed', lambda fx: wt(_foo(fx, 'index.js'), 'module.exports = 1;\n'), lambda fx: os.remove(_foo(fx, 'index.js'))),
        ('a file of a workspace folder\'s own node_modules changes', lambda fx: wt(os.path.join(_ws_nm(fx), 'note.txt'), 'one\n'),
         lambda fx: _same_size_edit_keep_mtime(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'node_modules', 'note.txt'), 'one', 'two')),
        ('a link inside a .pnpm package folder is moved to another present package with the same package.json', _dep_link,
         lambda fx: (os.remove(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'dep')),
                     os.symlink(os.path.join('..', '..', 'foo@1.0.0-alt', 'node_modules', 'foo'), os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'dep')))),
    )
    for label, prep, change in changes:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        prep(fx)
        g, got, why = _resolve(fx)
        if g:
            change(fx)
            try:
                gate.verify(fx.run, g['digest'], p=fx.p)
                got, why = 'valid', ''
            except gate.Refused as e:
                got, why = 'refused', str(e)
        cells.append((f'R8-1: {label}, after the answer', 'round8', 'refused', got, why))
    # R8-1: the deps digest differs when one file of the tree differs, the package.json being the same
    digs = []
    for text in ('module.exports = 1;\n', 'module.exports = 2;\n'):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        wt(_foo(fx, 'index.js'), text)
        digs.append(gate.resolve(fx.run, p=fx.p)['depsDigest'])
    cells.append(('R8-1: the deps digest changes when one file of a package changes and its package.json does not', 'round8', 'differs', 'differs' if digs[0] != digs[1] else 'same digest', ''))
    # R8-7: the one command that prints the deps digest of a tree agrees with the answer (and refuses what the answer refuses)
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    env = dict(os.environ, PDPP_GATE_TEST_MODE='1', PDPP_GATE_DEPS=fx.p['DEPS'], PDPP_GATE_PDPP=os.path.join(FX, 'pdpprepo'))
    r = sh('python3', '-I', GATE, '--deps-digest', S, env=env)
    cells.append(('R8-7: gate.py --deps-digest SUITE prints the deps digest the answer carries', 'round8', gate.resolve(fx.run, p=fx.p)['depsDigest'], r.stdout.strip(), r.stderr[-200:]))
    wt(os.path.join(fx.p['DEPS'], 'built-from.json'), 'not json\n')
    r = sh('python3', '-I', GATE, '--deps-digest', S, env=env)
    cells.append(('R8-7: gate.py --deps-digest SUITE refuses a tree the answer refuses (exit 3)', 'round8', 'exit 3', f'exit {r.returncode}', r.stderr[-200:]))
    # R8-2: every field of built-from.json is checked against the run suite, and the tree's own lockfile, package.json and
    # pnpm-workspace.yaml are the suite commit's blobs
    for label, over in (('suite is another commit', {'suite': 'e' * 40}), ('lockfile sha256 is not the lockfile\'s', {'lockfileSha256': 'f' * 64}),
                        ('pnpm is not the version the suite names', {'pnpm': '12.7.0'}), ('lockfile blob is not the suite\'s', {'lockfileBlob': 'e' * 40})):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        write_built_from(fx.p['DEPS'], **over)
        _, got, why = _resolve(fx)
        cells.append((f'R8-2: built-from.json whose {label} refuses', 'round8', 'refused', got, why))
    for name in ROOT_FILES:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        with open(os.path.join(fx.p['DEPS'], name), 'a') as f:
            f.write('# tampered\n')
        _, got, why = _resolve(fx)
        cells.append((f'R8-2: the tree\'s own {name} differs from the suite commit\'s refuses', 'round8', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)   # a lockfile and a built-from.json that agree with each other but not with the suite commit
    with open(os.path.join(fx.p['DEPS'], 'pnpm-lock.yaml'), 'a') as f:
        f.write('# another lockfile\n')
    with open(os.path.join(fx.p['DEPS'], 'pnpm-lock.yaml'), 'rb') as f:
        data = f.read()
    write_built_from(fx.p['DEPS'], lockfileBlob=hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest(), lockfileSha256=hashlib.sha256(data).hexdigest())
    _, got, why = _resolve(fx)
    cells.append(('R8-2: a lockfile and a built-from.json that agree with each other but not with the suite commit refuses', 'round8', 'refused', got, why))
    # R5-1: the names pnpm leaves that are not packages (.bin, .modules.yaml, workspace state, .bin under .pnpm) do not refuse
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    for rel in ('node_modules/.bin', 'packages/conformance-suite/node_modules/.bin', 'node_modules/.pnpm/node_modules/.bin',
                'node_modules/.pnpm/foo@1.0.0/node_modules/.bin'):
        os.makedirs(os.path.join(fx.p['DEPS'], rel))
    for n in ('.modules.yaml', '.pnpm-workspace-state-v1.json'):
        wt(os.path.join(fx.p['DEPS'], 'node_modules', n), 'x\n')
    try:
        gate.verify(fx.run, gate.resolve(fx.run, p=fx.p)['digest'], p=fx.p)
        got, why = 'valid', ''
    except gate.Refused as e:
        got, why = 'refused', str(e)
    cells.append(('R5-1: the entries pnpm leaves that are not packages (.bin, .modules.yaml, workspace state) are accepted', 'round5', 'valid', got, why))
    # P1-C: the gate's own scripts are in the answer (another version of the folder gives another digest)
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    copy = os.path.join(FX, 'gatecopy')
    rm(copy)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns('__pycache__'))
    _git_init(copy)   # a gate folder is a git checkout (gate.py refuses files git does not track)
    digests = []
    for i in range(2):
        sp = importlib.util.spec_from_file_location(f'gate_copy_{i}', os.path.join(copy, 'gate.py'))
        gm = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(gm)
        digests.append(gm.resolve(fx.run, p=fx.p)['digest'])
        _append(os.path.join(copy, 'admit-gate.sh'), '# another version\n')
        _git_commit(copy)   # round 11: the folder must equal its HEAD, so a changed version is a new commit
    cells.append(('P1-C: the gate answer changes when one script of the gate folder changes', 'round2', 'differs',
                  'differs' if digests[0] != digests[1] else 'same digest', ''))
    # P1-3: the environment is not the trust root
    base = {'PDPP_GATE_V': '/x/V', 'PDPP_GATE_PLAN': '/x/PLAN', 'PDPP_GATE_CACHE': '/x/CACHE'}
    for name in ('SIGNED', 'PUB', 'SIGNED_AT', 'UNSTABLE', 'PSR', 'PDPP', 'DEPS'):
        try:
            gate.official(dict(base, **{f'PDPP_GATE_{name}': '/elsewhere'}))
            got = 'accepted'
        except gate.Refused as e:
            got = 'refused' if 'PDPP_GATE_TEST_MODE' in str(e) else f'refused: {e}'
        cells.append((f'P1-3: PDPP_GATE_{name} overridden outside test mode', 'round2', 'refused', got, ''))
        p = gate.official(dict(base, **{f'PDPP_GATE_{name}': '/elsewhere'}, PDPP_GATE_TEST_MODE='1'))
        cells.append((f'P1-3: PDPP_GATE_{name} overridden in test mode is a test run', 'round2', 'test run',
                      'test run' if p['TEST'] and p[name] == '/elsewhere' else 'not marked', ''))
    for label, home in (('HOME moved to another folder', '/elsewhere'),):
        try:
            gate.official(dict(base, HOME=home))
            got = 'accepted'
        except gate.Refused as e:
            got = 'refused' if 'passwd' in str(e) else f'refused: {e}'
        cells.append((f'P1-B: {label} (outside test mode)', 'round2', 'refused', got, ''))
        p = gate.official(dict(base, HOME=home, PDPP_GATE_TEST_MODE='1'))
        cells.append((f'P1-B: {label} (in test mode) is a test run', 'round2', 'test run', 'test run' if p['TEST'] else 'not marked', ''))
    import pwd
    p = gate.official(dict(base, HOME=pwd.getpwuid(os.getuid()).pw_dir))
    cells.append(('P1-B: HOME equal to the passwd entry is no override', 'round2', 'official', 'official' if not p['TEST'] else 'test run', ''))
    r = sh('python3', '-I', '-c', f'import importlib.util as u, sys; sys.dont_write_bytecode = True; s = u.spec_from_file_location("g", {GATE!r}); m = u.module_from_spec(s); s.loader.exec_module(m); print(m._HOME)',
           env=dict(os.environ, HOME='/elsewhere'))
    cells.append(('P1-B: the home folder of the fixed anchors is the passwd entry\'s, whatever $HOME says', 'round2', 'passwd home',
                  'passwd home' if r.stdout.strip() == pwd.getpwuid(os.getuid()).pw_dir else r.stdout.strip() or r.stderr[-100:], ''))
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
               PDPP_GATE_PSR=fx.p['PSR'], PDPP_GATE_PDPP=fx.p['PDPP'], PDPP_GATE_DEPS=fx.p['DEPS'])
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


def _put_pages(fx, run, priv_mark, pub_mark, pub_sha=None, priv_body=None):
    """Write the public and private page the way the join does: marks, and the public page naming the private page's hash."""
    import hashlib
    base = os.path.join(fx.p['V'], run + '.page.json')
    priv = dict(priv_body or {'x': 1})
    if priv_mark is not None:
        priv['gateAnswer'] = priv_mark
    wj(base + '.private.json', priv)
    pub = {'y': 1}
    if pub_mark is not None:
        pub['gateAnswer'] = dict(pub_mark, privateSha256=pub_sha or hashlib.sha256(open(base + '.private.json', 'rb').read()).hexdigest())
    wj(base, pub)


def page_cells(kit, run, other):
    """P1-1, P2-B, P2-C, P1-E: what admit_write counts is a signed run's pages, marked as one official join of the current gate
    answer (public and private bound to each other); every failure is a refusal string and nothing is written."""
    import types
    cells = []
    spec = importlib.util.spec_from_file_location('aw_page', os.path.join(HERE, 'admit_write.py'))
    aw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aw)
    stub = os.path.join(FX, 'stub-run.sh')
    wt(stub, '#!/bin/bash\necho SUMMARY-BEGIN\necho ok\necho SUMMARY-END\n')
    aw.RUN = stub
    OUT = os.path.join(FX, 'page-out.txt')
    M = lambda g, r=run, **over: dict({'scratch': False, 'run': r, 'digest': g['digest'], 'mode': g['mode']}, **over)
    variants = [
        ('P1-1', 'the join marked both pages, under this answer', lambda g: (M(g), M(g)), 'written', {}, None),
        ('P1-1', 'an unmarked private page', lambda g: (None, M(g)), 'refused', {}, None),
        ('P1-1', 'an unmarked public page', lambda g: (M(g), None), 'refused', {}, None),
        ('P1-1', 'a scratch private page', lambda g: ({'scratch': True}, M(g)), 'refused', {}, None),
        ('P1-1', 'a scratch page carrying the right digest', lambda g: (M(g, scratch=True), M(g)), 'refused', {}, None),
        ('P1-1', 'a page joined under another digest', lambda g: (M(g, digest='0' * 64), M(g)), 'refused', {}, None),
        ('P1-1', 'a page joined for another run', lambda g: (M(g, r=other), M(g)), 'refused', {}, None),
        ('P1-1', 'a marked page of a test run', lambda g: (M(g), M(g)), 'refused', {'TEST': True}, None),
        ('P2-B', 'a page marked with another mode than the answer\'s', lambda g: (M(g, mode='unsigned'), M(g, mode='unsigned')), 'refused', {}, None),
        ('P2-B', 'a public page that names another private page (two joins mixed)', lambda g: (M(g), M(g)), 'refused', {}, '0' * 64),
        ('P2-C', 'a run in unsigned mode (never counted)', lambda g: (M(g), M(g)), 'refused', {}, 'unsigned'),
    ]
    for finding, label, marks, expect, extra, special in variants:
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        if special == 'unsigned':
            _unsigned(fx)
        pp = dict(fx.p, **extra)
        aw.gate.official = lambda env=None, pp=pp: pp
        g = aw.gate.resolve(run)
        priv_mark, pub_mark = marks(g)
        _put_pages(fx, run, priv_mark, pub_mark, pub_sha=special if special and special != 'unsigned' else None)
        rm(OUT)
        msg = aw.write(run, OUT)
        got = 'written' if msg.startswith('admit: wrote') and os.path.exists(OUT) else ('refused' if msg.startswith('admit: REFUSED') and not os.path.exists(OUT) else msg[:120])
        cells.append((f'{finding}: tally of {label}', 'round2', expect, got, msg[:140]))
    # P2-16: the stamp holds the content hash of the page: a page changed in content only (size and mtime kept) is another tally
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    aw.gate.official = lambda env=None, pp=fx.p: pp
    g = aw.gate.resolve(run)
    _put_pages(fx, run, M(g), M(g))
    rm(OUT)
    first = aw.write(run, OUT)
    stamp1 = [l for l in open(OUT).read().splitlines() if l.startswith('# source')]
    priv = os.path.join(fx.p['V'], run + '.page.json.private.json')
    keep = os.stat(priv)
    _same_size_edit_keep_mtime(priv, '"x": 1', '"x": 2')
    os.utime(priv, (keep.st_atime, keep.st_mtime))
    import hashlib
    pub = os.path.join(fx.p['V'], run + '.page.json')
    pj_ = json.load(open(pub)); pj_['gateAnswer']['privateSha256'] = hashlib.sha256(open(priv, 'rb').read()).hexdigest(); wj(pub, pj_)
    second = aw.write(run, OUT)
    stamp2 = [l for l in open(OUT).read().splitlines() if l.startswith('# source')]
    cells.append(('P2-16: the tally of a page changed in content only (size and mtime kept) is stamped with the new content hash', 'round2', 'wrote twice, stamp changed',
                  'wrote twice, stamp changed' if first.startswith('admit: wrote') and second.startswith('admit: wrote') and stamp1 != stamp2 and 'sha256' in stamp2[0] else f'{first[:30]} {second[:30]} {stamp1 == stamp2}',
                  f'{stamp1} {stamp2}'[:200]))
    # P1-E / P2-7: a timeout, an unwritable tally file and a malformed run are refusals, never an exception
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    aw.gate.official = lambda env=None, pp=fx.p: pp
    g = aw.gate.resolve(run)
    _put_pages(fx, run, M(g), M(g))
    real_sub = aw.subprocess
    aw.subprocess = types.SimpleNamespace(run=lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired('run.sh', 900)), TimeoutExpired=subprocess.TimeoutExpired)
    try:
        msg = aw.write(run, OUT)
    except Exception as e:  # noqa: BLE001
        msg = f'crash {e.__class__.__name__}'
    aw.subprocess = real_sub
    cells.append(('P1-E: the admissions check runs out of time', 'round2', 'refused', 'refused' if msg.startswith('admit: REFUSED') else msg[:100], msg[:140]))
    for label, out in (('the tally file is in a folder that does not exist', os.path.join(FX, 'no', 'such', 'dir', 'out.txt')), ('the tally file is a relative path', 'out.txt')):
        try:
            msg = aw.write(run, out)
        except Exception as e:  # noqa: BLE001
            msg = f'crash {e.__class__.__name__}'
        cells.append((f'P1-E: {label}', 'round2', 'refused', 'refused' if msg.startswith('admit: REFUSED') else msg[:100], msg[:140]))
    fx = Fx(os.path.join(FX, 'cell'), kit, 'pairwf-99999999', 'otherrun-99999999')
    aw.gate.official = lambda env=None: fx.p
    rm(OUT)
    try:
        msg = aw.write('pairwf-99999999', OUT)
    except Exception as e:  # noqa: BLE001
        msg = f'crash {e.__class__.__name__}'
    cells.append(('P2-7: tally of a run named for month 99', 'round2', 'refused',
                  'refused' if msg.startswith('admit: REFUSED') and not os.path.exists(OUT) else msg[:100], msg[:140]))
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


def source_audit_cells():
    """Two rules that live in TypeScript the table cannot run against a real suite here: read from the source (weaker than a run)."""
    join = open(os.path.join(HERE, 'join-group-packs.mts')).read()
    admit = open(os.path.join(HERE, 'admit.mts')).read()
    rev = re.compile(r'\.\.\.\(existsSync\(`\$\{(?:statementsDir|sd)\}/revocations\.json`\) && \{ revocations: rd\("revocations\.json"\) \}\)')
    ok = len(rev.findall(join)) == 2 and len(rev.findall(admit)) == 1
    cells = [('P1-A: the tally (admit.mts) builds its attestation context with the revocations, exactly as the join does (source audit)', 'audit', 'same call',
              'same call' if ok else f'join {len(rev.findall(join))}, admit {len(rev.findall(admit))}', '')]
    ok = 'throw new Error(`registeredCheck could not be written' in join and 'registeredCheck: not written' not in join
    cells.append(('P2-B: an official join fails when registeredCheck cannot be written (source audit)', 'audit', 'throws', 'throws' if ok else 'writes the page without it', ''))
    pj = open(os.path.join(HERE, 'pagejoin.sh')).read()
    cells.append(('P2-A: the page join runs its node child under a timeout (source audit)', 'audit', 'timeout', 'timeout' if 'gate_node_launch 900' in pj and 'exec timeout "$t" env -i' in open(os.path.join(HERE, 'node-env.sh')).read() else 'no timeout', ''))
    aw = open(os.path.join(HERE, 'admit_write.py')).read()
    ok = aw.index('page_sha = _sha(src)') < aw.index("subprocess.run(['nice'") and 'changed while the admissions check read it' in aw
    cells.append(('P2-A: the tally names the page hashed before the admissions check read it (source audit)', 'audit', 'hashed before', 'hashed before' if ok else 'hashed after', ''))
    return cells


def env_cells():
    """P2-12: node children of the gate run under an allow-listed environment."""
    cells = []
    d = os.path.join(FX, 'nodeenv')
    rm(d)
    wt(os.path.join(d, 'vana-personal-server.target.json'), '{"u": "${SOME_URL}", "t": "${SOME_TOKEN}"}\n')
    env = dict(os.environ, NODE_OPTIONS='--inspect', PDPP_GATE_X='1', ADMIT_STATEMENTS_DIR='/evil', SOME_TOKEN='real', SOME_URL='http://real.invalid',
               PDPP_GATE_V='/evil')
    r = sh('bash', '-c', f'cd {d}; GATE_TARGET_JSON={d}/vana-personal-server.target.json; source {os.path.join(HERE, "node-env.sh")}; gate_node_env EXTRA=1; env -i "${{NODE_ENV[@]}}" /usr/bin/env', env=dict(env, **BIN))
    seen = dict(l.split('=', 1) for l in r.stdout.splitlines() if '=' in l)
    leaked = [k for k in ('NODE_OPTIONS', 'PDPP_GATE_X', 'PDPP_GATE_V', 'ADMIT_STATEMENTS_DIR') if k in seen]
    ok = not leaked and seen.get('SOME_TOKEN') == '1' and seen.get('SOME_URL') == 'http://127.0.0.1:1' and seen.get('EXTRA') == '1'
    cells.append(('P2-12: gate_node_env hands a node child the allow-list and dummy target settings only', 'round2', 'allow-list only',
                  'allow-list only' if ok else f'leaked {leaked}; token {seen.get("SOME_TOKEN")}, url {seen.get("SOME_URL")}', r.stderr[-120:]))
    return cells


PROBE_HEAD = """import { createRequire } from "node:module";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { tmpdir } from "node:os";
import { Worker } from "node:worker_threads";
const out = process.argv[4];
const d = dirname(dirname(out));   // the world folder; the run folder is d/V
const req = createRequire(d + "/deps/probe/x.cjs");
async function risky(): Promise<unknown> {
"""
PROBE_TAIL = """}
try {
  console.error("PROBE LOADED " + String(await risky()));
} catch (e: any) {
  console.error("PROBE REFUSED " + (e?.code ?? e?.message));
  process.exit(1);
}
writeFileSync(out, JSON.stringify({ stub: true }));
writeFileSync(out + ".private.json", JSON.stringify({ counts: { selected: { pass: 1, warning: 0, fail: 0, inconclusive: 0, "not-run": 0, error: 0 } }, records: [], slots: [] }));
writeFileSync(out + ".unrun-family.json", "[]");
"""
KIT_PROBE_FILES = {'conformance/package.json': '{"type": "module"}\n',
                   'conformance/tsconfig.json': '{"extends": "../../outside/tsconfig.base.json", "include": ["src/**/*.ts"]}\n',
                   'conformance/src/probe-ext.ts': 'import o from "@o/x.mjs";\nexport default o;\n'}


def probe_cell(label, body, setup=None, env=None, repo_files=None, loads=False, loader_refusal=False):
    """The real pagejoin.sh with a join program that tries one load or call and reports it: the join must end in a refusal or a
    failed join with no page written, never a load. loads=True is the control: an ordinary load inside the trees works."""
    d, repo, commit, tree, gd = pagejoin_world(PROBE_HEAD + body + PROBE_TAIL, repo_files)
    run = 'pairwf-01010000'
    V, CACHE = os.path.join(d, 'V'), os.path.join(d, 'CACHE')
    for x in (V, CACHE):
        rm(x)
        os.makedirs(x)
    shard = os.path.join(V, run + '-s0')
    wj(os.path.join(shard, 'measure.json'), {'suite': {'ref': S}, 'kit': {'head': commit}})
    wj(os.path.join(shard, 'run', 'evidence', 'private', 'results.json'), {})
    wt(os.path.join(shard, 'product.txt'), f'product: PS fixture {commit} (packages tree {tree})\n')
    wj(os.path.join(shard, 'run', 'report.json'), {'answeringBuild': {'kind': 'equal'}})
    wt(os.path.join(d, 'sibling', 's.cjs'), 'module.exports = "OUTSIDE";\n')
    wt(os.path.join(d, 'sibling', 'secret.txt'), 'secret\n')
    wt(os.path.join(d, 'deps', 'probe', 'inside.cjs'), 'module.exports = "inside";\n')
    extra = (setup or (lambda d: {}))(d) or {}
    log = os.path.join(d, 'calls.log')
    rm(log)
    r = sh('bash', os.path.join(gd, 'pagejoin.sh'), run, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, **{**(env or {}), **extra}))
    page = os.path.join(V, run + '.page.json')
    pages = sorted(n for n, e in (('page', ''), ('private', '.private.json'), ('unrun', '.unrun-family.json')) if os.path.exists(page + e))
    err_path = os.path.join(V, run + '.page.err')
    err = ' '.join(open(err_path).read().split()) if os.path.exists(err_path) else ''
    if loads:
        want = 'loads, pages written'
        got = want if 'PROBE LOADED inside' in err and r.returncode == 0 and len(pages) == 3 else f'rc {r.returncode} pages {pages}: {err[:120]}'
    else:
        want = 'refused, no page'
        # loader_refusal: the loader itself stops, before the probe runs, when the tsconfig it is given by path extends a file outside the
        # allow-list ("File ... not found": the read is denied): still no load and no page
        refused = 'PROBE REFUSED' in err or (loader_refusal and ('ERR_ACCESS_DENIED' in err or "tsconfig.base.json' not found" in err))
        got = want if refused and 'PROBE LOADED' not in err and r.returncode != 0 and not pages else \
            f'rc {r.returncode} pages {pages}: {err[:120]}'
    return (label, 'round9', want, got, ' '.join(r.stderr.split())[-100:] + ' ' + err[:100])


def _home_pkg(d):
    wt(os.path.join(d, 'home', '.node_modules', 'hpkg', 'index.js'), 'module.exports = "HOME";\n')
    wt(os.path.join(d, 'deps', 'probe', 'needs-hpkg.cjs'), 'module.exports = require("hpkg");\n')
    return {'HOME': os.path.join(d, 'home')}


def _stale_above(d):
    wt(os.path.join(d, 'node_modules', 'stale', 'index.js'), 'module.exports = "STALE";\n')
    wt(os.path.join(d, 'node_modules', 'stale', 'package.json'), '{"name": "stale", "main": "index.js"}\n')
    wt(os.path.join(d, 'deps', 'probe', 'needs-stale.cjs'), 'module.exports = require("stale");\n')


def _imports_pointer(d):
    wt(os.path.join(d, 'node_modules', 'stale2', 'index.js'), 'module.exports = "STALE2";\n')
    wt(os.path.join(d, 'node_modules', 'stale2', 'package.json'), '{"name": "stale2", "main": "index.js"}\n')
    wt(os.path.join(d, 'deps', 'probe', 'imp', 'package.json'), '{"name": "imp", "imports": {"#o": "stale2"}}\n')
    wt(os.path.join(d, 'deps', 'probe', 'imp', 'a.cjs'), 'module.exports = require("#o");\n')


def _main_pointer(d):
    wt(os.path.join(d, 'deps', 'node_modules', 'legacy', 'package.json'), '{"name": "legacy", "main": "../../../sibling/s.cjs"}\n')


def _extends_outside(d):
    wt(os.path.join(d, 'CACHE', 'outside', 'tsconfig.base.json'), '{"compilerOptions": {"baseUrl": ".", "paths": {"@o/*": ["./*"]}}}\n')
    wt(os.path.join(d, 'CACHE', 'outside', 'x.mjs'), 'export default "OUTSIDE-X";\n')


def _package_above_gate(d):
    wt(os.path.join(d, 'package.json'), '{"imports": {"#g": "./gatedir/ok.mjs"}}\n')
    wt(os.path.join(d, 'gatedir', 'ok.mjs'), 'export default "ABOVE";\n')


def _tmp_planted(d):
    wt(os.path.join(d, 'optmp', 'planted'), 'x\n')
    return {'TMPDIR': os.path.join(d, 'optmp')}


def round9_probe_cells():
    pr = 'req(d + "/deps/probe/'
    out = [
        probe_cell('R9-1: control: an ordinary load from inside the deps tree works under the permission flags', 'return req(d + "/deps/probe/inside.cjs");', loads=True),
        probe_cell('R9-1: a stale node_modules in an ancestor of the deps tree is not loaded', 'return ' + pr + 'needs-stale.cjs");', _stale_above),
        probe_cell('R9-1: a package in the HOME folder\'s .node_modules is not loaded', 'return ' + pr + 'needs-hpkg.cjs");', _home_pkg),
        probe_cell('R9-1: an "imports" pointer to a package outside the tree is not loaded', 'return ' + pr + 'imp/a.cjs");', _imports_pointer),
        probe_cell('R9-1: a package.json "main" that points outside the tree is not loaded', 'return req(d + "/deps/node_modules/legacy");', _main_pointer),
        probe_cell('R9-1: a link inside the deps tree that leads outside it is not followed',
                   'return req(d + "/deps/node_modules/linkout/s.cjs");', lambda d: os.symlink(os.path.join('..', '..', 'sibling'), os.path.join(d, 'deps', 'node_modules', 'linkout'))),
        probe_cell('R9-1: a tsconfig "extends" that points outside the trees is not read (its "paths" do not apply)',
                   'return (await import(dirname(process.argv[3]) + "/probe-ext.ts")).default;', _extends_outside, repo_files=KIT_PROBE_FILES, loader_refusal=True),
        probe_cell('R9-1: a package.json above the gate folder does not govern the gate\'s own .mts files',
                   'return (await import("#g")).default;', _package_above_gate),
        probe_cell('R9-1: a file outside the allow-list cannot be read', 'return readFileSync(d + "/sibling/secret.txt", "utf8");'),
        probe_cell('R9-1: a child process cannot be started', 'return (await import("node:child_process")).execSync("echo hi").toString();'),
        probe_cell('R9-1: a worker thread (which tsx needs) is held to the same limits',
                   'return await new Promise((ok, no) => { const w = new Worker(`require("fs").readFileSync(${JSON.stringify(d + "/sibling/secret.txt")});`, { eval: true }); w.on("error", no); w.on("exit", () => ok("worker ended")); });'),
        probe_cell('R9-1: nothing can be written but the three page files', 'writeFileSync(d + "/V/evil.txt", "x"); return "wrote";'),
        probe_cell('R9-1: the join\'s temp folder is its own, not the operator\'s (a file planted in the operator\'s TMPDIR is not there)',
                   'if (readdirSync(tmpdir()).includes("planted")) return "sees the operator\'s temp folder"; throw Object.assign(new Error("fresh"), { code: "FRESH" });', _tmp_planted),
    ]
    return out


ADMIT_PROBE = """import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname } from "node:path";
let d = process.argv[4];   // SR is d/V/<run>-s0/run/evidence/private/results.json: the world folder is six folders up
for (let i = 0; i < 6; i++) d = dirname(d);
const req = createRequire(d + "/deps/probe/x.cjs");
try {
  const what = readFileSync(d + "/deps/probe/mode", "utf8").trim();   // the child runs under an empty environment: the mode comes from a file in the deps tree
  let v: unknown;
  if (what === "inside") v = req(d + "/deps/probe/inside.cjs");
  else if (what === "stale") v = req(d + "/deps/probe/needs-stale.cjs");
  else if (what === "bare") v = (await import("stale")).default;   // a bare name from a script of the gate folder: d/node_modules is above it
  else if (what === "read") v = readFileSync(d + "/sibling/secret.txt", "utf8");
  else v = (await import("node:child_process")).execSync("echo hi").toString().trim();
  console.log("PROBE LOADED " + String(v));
} catch (e: any) {
  console.log("PROBE REFUSED " + (e?.code ?? e?.message) + " " + String(e?.message).slice(0, 160) + " d=" + d);
  process.exit(1);
}
"""


CARRY_PROBE = """import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { controlBound } from "./isolated-controls.mts";
let d = process.argv[4];   // the world folder is six folders up from the shard's results.json
for (let i = 0; i < 6; i++) d = dirname(d);
const then = readFileSync(d + "/deps/probe/then", "utf8").trim();   // the child runs under an empty environment: the question comes from a file in the deps tree
const bound = controlBound(process.env);
console.log("PROBE CARRIES " + String(bound?.carries("kit", then, process.env.ADMIT_KIT_HEAD as string)));
"""


def round9_admit_cells():
    """run.sh (the admission) on a stub gate and a probe admit.mts: the same deny-by-default launch as the page join."""
    cells = []
    d, repo, commit, tree, gd = pagejoin_world()
    shutil.copy(os.path.join(HERE, 'run.sh'), gd)
    wt(os.path.join(gd, 'admit.mts'), ADMIT_PROBE)
    run = 'pairwf-01010000'
    V, CACHE = os.path.join(d, 'V'), os.path.join(d, 'CACHE')
    os.makedirs(V)
    kd = os.path.join(CACHE, 'kit-' + commit[:12])
    shutil.copytree(os.path.join(repo, 'conformance'), os.path.join(kd, 'conformance'))
    wt(os.path.join(kd, 'conformance', 'vana-personal-server.target.json'), '{}\n')
    sd = os.path.join(CACHE, 'suite-' + S[:12])
    os.makedirs(sd)
    sr = os.path.join(V, run + '-s0', 'run', 'evidence', 'private', 'results.json')
    wj(sr, {})
    wt(os.path.join(d, 'sibling', 'secret.txt'), 'secret\n')
    wt(os.path.join(d, 'deps', 'probe', 'inside.cjs'), 'module.exports = "inside";\n')
    wt(os.path.join(d, 'node_modules', 'stale', 'index.js'), 'module.exports = "STALE";\n')
    wt(os.path.join(d, 'node_modules', 'stale', 'package.json'), '{"name": "stale", "main": "index.js"}\n')
    wt(os.path.join(d, 'deps', 'probe', 'needs-stale.cjs'), 'module.exports = require("stale");\n')
    log = os.path.join(d, 'calls.log')
    for label, probe, extra, want in (
            ('control: an ordinary load from inside the deps tree works', 'inside', {}, 'PROBE LOADED inside'),
            ('a stale node_modules in an ancestor of the deps tree is not loaded', 'stale', {}, 'PROBE REFUSED'),
            ('R12-2: a package planted in a node_modules above the gate folder is not loaded by a bare import from a gate script', 'bare', {}, 'PROBE REFUSED'),
            ('a file outside the allow-list cannot be read', 'read', {}, 'PROBE REFUSED'),
            ('a child process cannot be started', 'child', {}, 'PROBE REFUSED'),
            ('the tally (ADMIT_SUMMARY) cannot start a child process either (round 10: it asks no gate.py child; the carry rule is answered by run.sh)', 'child', {'ADMIT_SUMMARY': '1'}, 'PROBE REFUSED')):
        rm(log)
        wt(os.path.join(d, 'deps', 'probe', 'mode'), probe + '\n')
        r = sh('bash', os.path.join(gd, 'run.sh'), os.path.join(d, 'report.json'), sr, kd, sd, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, **extra))
        got = next((l for l in r.stdout.splitlines() if l.startswith('PROBE ')), f'rc {r.returncode}: ' + ' '.join(r.stderr.split())[-120:])
        cells.append((f'R9-1: admission (run.sh): {label}', 'round9', want, want if got.startswith(want) else got, got[:160]))
    # round 10 (P1-2): the carry question is answered outside node, between two passes. The probe asks one control-run question whose
    # head the stub gate's carry rule accepts (a head that starts with 1) and one it does not; the first pass cannot answer, run.sh does.
    shutil.copy(os.path.join(HERE, 'isolated-controls.mts'), gd)
    wt(os.path.join(gd, 'admit.mts'), CARRY_PROBE)
    for label, then, want in (('a question the stub gate\'s carry rule accepts is answered true by the second pass', '1' * 40, 'PROBE CARRIES true'),
                              ('a question it does not accept is answered false', '2' * 40, 'PROBE CARRIES false')):
        rm(log)
        wt(os.path.join(d, 'deps', 'probe', 'then'), then + '\n')
        r = sh('bash', os.path.join(gd, 'run.sh'), os.path.join(d, 'report.json'), sr, kd, sd, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, ADMIT_SUMMARY='1'))
        got = next((l for l in r.stdout.splitlines() if l.startswith('PROBE ')), f'rc {r.returncode}: ' + ' '.join(r.stderr.split())[-160:])
        cells.append((f'R10-2: admission (run.sh): {label}', 'round10', want, got, got[:160]))
    return cells


def round9_cells(kit, run, other):
    """Round 9: the deps tree is named by its digest; unlinked workspace folders are compared with the suite; the deps tree's ancestors
    hold no node_modules; the npm settings the tree was built with are the suite commit's; the build stops when git fails; every node
    launch of the gate carries the permission flags."""
    cells = []

    def resolve(fx):
        try:
            return gate.resolve(fx.run, p=fx.p), 'valid', ''
        except gate.Refused as e:
            return None, 'refused', str(e)

    def named(fx):
        """Name the tree as it is now (what a commit that points the gate at a built tree carries)."""
        fx.p['DEPS_DIGEST'] = gate.deps_digest(fx.p, S)[0]
    # P2-1: the digest of the tree is compared with the one committed with its path
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    named(fx)
    _, got, why = resolve(fx)
    cells.append(('R9-5: a tree whose digest is the one committed with its path is accepted', 'round9', 'valid', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'foo', 'index.js'), 'module.exports = 1;\n')
    named(fx)
    _same_size_edit_keep_mtime(os.path.join(fx.p['DEPS'], 'node_modules', '.pnpm', 'foo@1.0.0', 'node_modules', 'foo', 'index.js'), '= 1', '= 2')
    _, got, why = resolve(fx)
    cells.append(('R9-5: a file of the tree changed after the gate named its digest (same size, mtime kept) refuses', 'round9', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    fx.p['DEPS_DIGEST'] = 'f' * 64
    _, got, why = resolve(fx)
    cells.append(('R9-5: a tree whose digest is not the committed one refuses', 'round9', 'refused', got, why))
    env = {k: v for k, v in os.environ.items() if not k.startswith('PDPP_GATE_')}
    env.update({n: os.environ[n] for n in gate._REQUIRED.values()})
    try:
        d = gate.official(env)['DEPS_DIGEST']
    except gate.Refused as e:
        d = str(e)
    cells.append(('R9-5: the official gate carries a 64-hex digest of the deps tree', 'round9', 'carried', 'carried' if re.fullmatch(r'[0-9a-f]{64}', str(d)) and d == gate.DEPS_DIGEST else f'{d}', ''))
    try:
        gate.official(dict(env, PDPP_GATE_DEPS_DIGEST='f' * 64))
        got = 'accepted'
    except gate.Refused as e:
        got = 'refused'
    cells.append(('R9-5: another expected digest without the test mode is refused', 'round9', 'refused', got, ''))
    # P2-1: a workspace folder no link points at is compared with the suite's
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['DEPS'], 'packages', 'loose', 'package.json'), '{"name": "loose"}\n')
    _, got, why = resolve(fx)
    cells.append(('R9-5: a workspace folder that no link leads to and the suite does not have refuses', 'round9', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'package.json'), WS_PACKAGE_JSON)
    wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'index.ts'), WS_INDEX)
    _, got, why = resolve(fx)
    cells.append(('R9-5: a workspace folder that no link leads to, identical to the suite\'s, is accepted', 'round9', 'valid', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'package.json'), WS_PACKAGE_JSON.replace('1.0.0', '1.0.1'))
    wt(os.path.join(fx.p['DEPS'], 'packages', 'ws', 'index.ts'), WS_INDEX)
    _, got, why = resolve(fx)
    cells.append(('R9-5: a workspace folder that no link leads to, changed from the suite\'s, refuses', 'round9', 'refused', got, why))
    # P1-1: node_modules above the deps tree (the early, plain refusal; the launch cannot read it either: R9-1)
    for label, plant, want in (('a node_modules above the deps tree refuses', True, 'refused'), ('no node_modules above the deps tree is accepted', False, 'passed')):
        holder = os.path.join(FX, 'anc')
        rm(holder)
        os.makedirs(os.path.join(holder, 'deps'))
        if plant:
            os.makedirs(os.path.join(holder, 'node_modules'))
        try:
            gate._no_outer_node_modules({'CACHE': os.path.join(FX, 'cell', 'CACHE'), 'DEPS': os.path.join(holder, 'deps')})
            got, why = 'passed', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'R9-2: {label}', 'round9', want, got, why))
    # P2-2: the npm settings the tree was built with are the suite commit's
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['DEPS'], '.npmrc'), 'registry=https://example.invalid/\n')
    _, got, why = resolve(fx)
    cells.append(('R9-6: a .npmrc in the tree that the suite commit does not have refuses', 'round9', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    write_built_from(fx.p['DEPS'], npmrcBlob='a' * 40)
    _, got, why = resolve(fx)
    cells.append(('R9-6: a tree that says it was built with an .npmrc the suite commit does not have refuses', 'round9', 'refused', got, why))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    write_built_from(fx.p['DEPS'], npmrcBlob=None)
    _, got, why = resolve(fx)
    cells.append(('R9-6: a tree that says it was built with no .npmrc, where the suite commit has none, is accepted (an older tree has no such field)', 'round9', 'valid', got, why))
    npmrc_repo = os.path.join(FX, 'npmrcrepo')
    rm(npmrc_repo)
    shutil.copytree(os.path.join(FX, 'pdpprepo'), npmrc_repo, symlinks=True)
    assert sh('git', '-C', npmrc_repo, 'checkout', '-q', '--detach', S).returncode == 0   # the copy's HEAD may have moved on: the new commit is S plus an .npmrc
    s2 = _new_commit(npmrc_repo, '.npmrc', 'registry=https://example.invalid/\n')
    blob = sh('git', '-C', npmrc_repo, 'rev-parse', f'{s2}:.npmrc').stdout.strip()
    for label, setup, want in (
            ('a tree built with the .npmrc of its suite commit is accepted', lambda d: (wt(os.path.join(d, '.npmrc'), 'registry=https://example.invalid/\n'), write_built_from(d, suite=s2, npmrcBlob=blob)), 'accepted'),
            ('a tree built from a suite commit that has an .npmrc, without it, refuses', lambda d: write_built_from(d, suite=s2, npmrcBlob=None), 'refused'),
            ('a tree whose .npmrc differs from the suite commit\'s refuses', lambda d: (wt(os.path.join(d, '.npmrc'), 'registry=https://other.invalid/\n'), write_built_from(d, suite=s2, npmrcBlob=blob)), 'refused')):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        setup(fx.p['DEPS'])
        q = dict(fx.p, PDPP=npmrc_repo)
        try:
            gate.deps_digest(q, s2)
            got, why = 'accepted', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'R9-6: {label}', 'round9', want, got, why))
    # P3-1: build-deps-tree.sh stops when git cannot give the lockfile (a git that fails on that one command), and makes no tree
    pdpp = gate._FIXED['PDPP'][1]
    head = sh('git', '-C', pdpp, 'rev-parse', 'HEAD').stdout.strip()
    shim = os.path.join(FX, 'shim')
    rm(shim)
    real_git = shutil.which('git')
    wt(os.path.join(shim, 'git'), f'#!/bin/bash\nfor a in "$@"; do [[ $a == *:pnpm-lock.yaml ]] && {{ echo "shim: no lockfile" >&2; exit 1; }}; done\nexec {real_git} "$@"\n')
    os.chmod(os.path.join(shim, 'git'), 0o755)
    dest = os.path.join(FX, 'built-never')
    rm(dest)
    r = sh('bash', os.path.join(HERE, 'build-deps-tree.sh'), head, dest, env=dict(os.environ, PATH=shim + os.pathsep + os.environ['PATH']))
    got = 'stopped, no tree' if r.returncode != 0 and not os.path.exists(dest) else f'rc {r.returncode}, tree {"made" if os.path.exists(dest) else "absent"}'
    cells.append(('R9-7: build-deps-tree.sh stops with a non-zero exit, and makes no tree, when git fails on the lockfile', 'round9', 'stopped, no tree', got, ' '.join(r.stderr.split())[-120:]))
    # R9-1 (source audit): every node launch of the gate carries the permission flags, and none carries a flag that widens them
    launches, widened = [], []
    for n in sorted(os.listdir(HERE)):
        if n.startswith('test') or not n.endswith(('.sh', '.py', '.mts', '.mjs')):
            continue
        for i, line in enumerate(open(os.path.join(HERE, n)).read().splitlines(), 1):
            code = line.split('#', 1)[0] if n.endswith(('.sh', '.py')) else line.split('//', 1)[0]
            if re.search(r'allow-child-process|allow-addons|allow-wasi|allow-fs-(?:read|write)=\*|--allow-net', code):
                widened.append(f'{n}:{i}')
            is_launch = (n.endswith('.sh') and re.search(r'(?:^|[\s;(&|])(?:node|"\$GATE_NODE"|"\$\{GATE_NODE\}"|\$GATE_NODE)\s', code) and 'echo' not in code
                         and not re.match(r'\s*(?:\[\[|GATE_NODE=|local )', code)) or (n.endswith('.py') and 'subprocess.' in code and 'node' in code)
            if is_launch:
                launches.append((f'{n}:{i}', 'NODE_PERM' in code))
    bad = [w for w, ok in launches if not ok]
    cells.append(('R9-1: every node launch in the gate scripts carries the permission flags (source audit)', 'round9', 'all carry them',
                  'all carry them' if launches and not bad else f'{len(launches)} launches; without: {bad}', f'{len(launches)} launches: {[w for w, _ in launches]}'))
    cells.append(('R10-2: no launch line of the gate carries --allow-child-process (or --allow-addons, --allow-wasi, a wildcard read or write)', 'round10', 'none',
                  'none' if not widened else f'in {widened}', ''))
    return cells
    return cells



# ---- round 10 --------------------------------------------------------------------------------------------------------------

def node_probe(js, reads=(), writes=(), after_perm='', name='r10node'):
    """The gate's own launch (node-env.sh gate_node_env / gate_node_perm / gate_node_launch) of a small program: returns the process."""
    d = os.path.join(FX, name)
    rm(d)
    wt(os.path.join(d, 'probe.mjs'), js)
    wt(os.path.join(d, 't.json'), '{}\n')
    rl = ' '.join(shlex.quote(r) for r in (d, *reads))
    wl = (' -- ' + ' '.join(shlex.quote(w) for w in writes)) if writes else ''
    cmd = (f'source {shlex.quote(os.path.join(HERE, "node-env.sh"))}; GATE_TARGET_JSON={shlex.quote(d)}/t.json; gate_node_env || exit 91; '
           f'gate_node_perm {rl}{wl} || exit 92; {after_perm or ":"}; gate_node_launch 60 {shlex.quote(d)}/probe.mjs; rc=$?; gate_node_done; exit $rc')
    return sh('bash', '-c', cmd, env=dict(os.environ, **BIN))


REAL_SHARD_PINS = os.path.join(os.path.expanduser('~'), '.tmp', 'vana-lead-1209', 'final-12142151-s0', 'run', 'subject-pins.json')


def round10_same_subject_cells():
    """P1-1: gate.py compares the pins with the signed subject itself; the kit's subject-pins.mjs --same-subject is not launched.
    Parity: the same questions put to that script (the real one of this kit checkout, run by node) and to gate.same_subject."""
    cells = []
    real = os.path.isfile(REAL_SHARD_PINS)
    base = json.load(open(REAL_SHARD_PINS)) if real else {'artifactSha256': list(PINS), 'configSha256': CONF}
    src = 'the real shard\'s run/subject-pins.json (final-12142151-s0)' if real else 'fixture pins'
    a, b = base['artifactSha256']
    c = base['configSha256']
    flip = lambda h: ('0' if h[0] != '0' else '1') + h[1:]   # noqa: E731
    cases = (('identical', [a, b], c, True), ('artifacts in the other order', [b, a], c, True), ('another configSha256', [a, b], flip(c), False),
             ('one artifact changed', [a, flip(b)], c, False), ('an extra artifact', [a, b, a], c, False), ('one artifact only', [a], c, False),
             ('the same artifact twice against two', [a, a], c, False))
    d = os.path.join(FX, 'r10subj')
    rm(d)
    script = os.path.join(HERE, '..', 'scripts', 'subject-pins.mjs')
    for label, arts, conf, want in cases:
        wj(os.path.join(d, 'pins.json'), {'artifactSha256': [a, b], 'configSha256': c})
        wj(os.path.join(d, 'subject.json'), {'party': {'id': 'sha256:x'}, 'artifactSha256': arts, 'configSha256': conf})
        pins, subject = json.load(open(os.path.join(d, 'pins.json'))), json.load(open(os.path.join(d, 'subject.json')))
        mine = gate.same_subject(pins, subject)
        theirs = subprocess.run(['node', script, '--same-subject', os.path.join(d, 'pins.json'), os.path.join(d, 'subject.json')], capture_output=True, timeout=60).returncode == 0
        cells.append((f'R10-1: same_subject answers as the kit script does on {src}: {label}', 'round10', f'script {theirs}, gate {want}',
                      f'script {theirs}, gate {mine}', ''))
    for label, pins, subject in (('pins with no configSha256 against a subject with none', {'artifactSha256': [a, b]}, {'artifactSha256': [a, b]}),
                                 ('pins whose artifactSha256 is not a list', {'artifactSha256': a, 'configSha256': c}, {'artifactSha256': a, 'configSha256': c}),
                                 ('a subject that is not an object', {'artifactSha256': [a, b], 'configSha256': c}, [a, b])):
        cells.append((f'R10-1: same_subject refuses malformed input (the script crashes or says yes on it): {label}', 'round10', 'refused',
                      'accepted' if gate.same_subject(pins, subject) else 'refused', ''))
    text = open(GATE).read()
    cells.append(('R10-1: gate.py starts no node (no subprocess call names node or a .mjs script)', 'round10', 'none',
                  'none' if not re.search(r'subprocess\.\w+\(\s*\[\s*(?:node|binary\(.node.\)|[^\]]*\.mjs)', text) and "'--same-subject'" not in text else 'a node launch', ''))
    return cells


def _static_world(script, name='r10static', extra_files=None):
    d = os.path.join(FX, name)
    rm(d)
    psr = os.path.join(d, 'psr')
    wt(os.path.join(psr, 'packages', 'x.txt'), 'x-content\n')
    for rel, text in (extra_files or {}).items():
        wt(os.path.join(psr, rel), text)
    _git_init(psr, 'fixture ps')
    commit = sh('git', '-C', psr, 'rev-parse', 'HEAD').stdout.strip()
    tree = sh('git', '-C', psr, 'rev-parse', 'HEAD:packages').stdout.strip()
    kd = os.path.join(d, 'kit')
    wt(os.path.join(kd, 'conformance', 'scripts', 'repin-static-rows.mjs'), script)
    os.makedirs(os.path.join(kd, 'conformance', 'src'), exist_ok=True)
    return d, psr, commit, tree, kd


def _run_static(d, psr, commit, tree, kd, extra=''):
    cmd = (f'PS_COMMIT={commit} PS_TREE={tree} KD={kd} PSR={psr} CACHE={d}/cache SIGNED_DIR= SUBJECT_PINS= '
           f'source {os.path.join(HERE, "static-rows-env.sh")}; rc=$?; {extra} echo "RC $rc HOLD ${{PDPP_VANA_STATIC_ROWS_HOLD:-none}}"')
    r = sh('bash', '-c', cmd, env=dict(os.environ, **BIN))
    line = (r.stdout.strip().splitlines() or ['RC ?'])[-1]
    return r, line


def round10_static_cells():
    """P1-2: the static-rows node asks git through a book answered outside node; it starts no child and git is never its own."""
    cells = []
    asks = '''import { execFileSync } from "node:child_process";
const repo = process.argv[process.argv.indexOf("--repo") + 1];
const g = (...a) => execFileSync("git", ["-C", repo, ...a], { encoding: "utf8" }).trim();
const tree = g("rev-parse", "HEAD:packages");
const blob = g("rev-parse", `${tree}:x.txt`);
console.log(`HOLDING ${tree} read-${g("cat-file", "blob", blob)}`);
'''
    d, psr, commit, tree, kd = _static_world(asks)
    r, line = _run_static(d, psr, commit, tree, kd)
    cells.append(('R10-2: the static rows script reads the PS checkout through git questions answered outside node (three dependent questions)', 'round10',
                  f'RC 0 HOLD {tree} read-x-content', line, ' '.join(r.stderr.split())[-120:]))
    child = '''import { execSync } from "node:child_process";
console.log(`HOLDING ${process.argv[process.argv.indexOf("--tree") + 1]} ` + execSync("echo hi").toString().trim());
'''
    d, psr, commit, tree, kd = _static_world(child)
    r, line = _run_static(d, psr, commit, tree, kd)
    cells.append(('R10-2: the static rows script cannot start any other child process (a refusal, nothing exported)', 'round10', 'RC 74 HOLD none', line.replace('RC ', 'RC ', 1) if line.startswith('RC 74') else line, ' '.join(r.stderr.split())[-120:]))
    ask_write = '''import { execFileSync } from "node:child_process";
const repo = process.argv[process.argv.indexOf("--repo") + 1];
let how = "answered";
try { execFileSync("git", ["-C", repo, "update-ref", "refs/heads/planted", "HEAD"], { encoding: "utf8" }); } catch { how = "failed"; }
console.log(`HOLDING ${process.argv[process.argv.indexOf("--tree") + 1]} update-ref-${how}`);
'''
    d, psr, commit, tree, kd = _static_world(ask_write)
    r, line = _run_static(d, psr, commit, tree, kd)
    planted = sh('git', '-C', psr, 'rev-parse', '--verify', '-q', 'refs/heads/planted').returncode == 0
    cells.append(('R10-2: a git command that writes (update-ref) is not answered: it fails for the script and changes nothing', 'round10', f'RC 0 HOLD {tree} update-ref-failed, not planted',
                  f'{line}, {"planted" if planted else "not planted"}', ''))
    # P2-2: the PS checkout is on the read list: no untracked and no ignored file under it
    for label, files, plant, want in (('an ignored file (a stale node_modules)', {'.gitignore': 'node_modules/\n'}, ('node_modules', 'stale', 'index.js'), 'RC 73'),
                                      ('an untracked file', {}, ('stray.txt',), 'RC 73'), ('nothing but tracked files', {'.gitignore': 'node_modules/\n'}, None, 'RC 0')):
        d, psr, commit, tree, kd = _static_world(asks, extra_files=files)
        psd = os.path.join(d, 'cache', 'ps-' + commit[:12])
        os.makedirs(os.path.dirname(psd), exist_ok=True)
        assert sh('git', '-C', psr, 'worktree', 'add', '-q', '--detach', psd, commit).returncode == 0
        if plant:
            wt(os.path.join(psd, *plant), 'x\n')
        r, line = _run_static(d, psr, commit, tree, kd)
        cells.append((f'R10-3: the PS checkout holds {label}: {"refused" if want == "RC 73" else "accepted"}', 'round10', want, line.split(' HOLD')[0], ' '.join(r.stderr.split())[-120:]))
    return cells


def round10_node_cells():
    cells = []
    # P2-4: --permission refuses a native addon and a WASI load
    r = node_probe('''try { process.dlopen({ exports: {} }, "/nonexistent.node"); console.log("ADDON LOADED"); } catch (e) { console.log("ADDON " + (e.code ?? e.message)); }
try { const { WASI } = await import("node:wasi"); new WASI({ version: "preview1" }); console.log("WASI LOADED"); } catch (e) { console.log("WASI " + (e.code ?? e.message)); }
''')
    out = dict(l.split(' ', 1) for l in r.stdout.splitlines() if l.startswith(('ADDON', 'WASI')))
    cells.append(('R10-4: under the gate\'s flags a native addon cannot be loaded (ERR_DLOPEN_DISABLED)', 'round10', 'ERR_DLOPEN_DISABLED', out.get('ADDON', r.stderr[-100:]), ''))
    cells.append(('R10-4: under the gate\'s flags a WASI instance cannot be made (ERR_ACCESS_DENIED)', 'round10', 'ERR_ACCESS_DENIED', out.get('WASI', r.stderr[-100:]), ''))
    r = node_probe('''try { const cp = await import("node:child_process"); cp.execFileSync("/bin/true"); console.log("CHILD STARTED"); } catch (e) { console.log("CHILD " + (e.code ?? e.message)); }
''')
    out = dict(l.split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CHILD'))
    cells.append(('R10-2: under the gate\'s flags a node process cannot start a child process (ERR_ACCESS_DENIED)', 'round10', 'ERR_ACCESS_DENIED', out.get('CHILD', r.stderr[-100:]), ''))
    # P2-1: the working folder of every launch is the empty folder made for it, and no other folder's spelling is on the read list
    r = node_probe('import { readdirSync } from "node:fs";\nconsole.log("CWD " + process.cwd() + " " + readdirSync(".").length);\n')
    line = next((l for l in r.stdout.splitlines() if l.startswith('CWD ')), r.stderr[-120:])
    ok = re.fullmatch(r'CWD \S+/gate-node\.\w+/cwd 0', line) is not None
    cells.append(('R10-5: a launch starts from the fresh empty working folder of its own (not the kit\'s conformance folder)', 'round10', 'empty fresh cwd', 'empty fresh cwd' if ok else line, ''))
    r = sh('bash', '-c', f'source {shlex.quote(os.path.join(HERE, "node-env.sh"))}; d=$(mktemp -d "${{TMPDIR:-/tmp}}/case.XXXXXX"); GATE_TARGET_JSON=$d/t.json; GATE_NODE=/usr/bin/true; '
         f'gate_node_env && gate_node_perm /some/read/folder; printf "%s\\n" "${{NODE_PERM[@]}}" | grep -e fs-read -e fs-write; echo "CWD=$GATE_RUN_TMP/cwd"; gate_node_done; rm -rf -- "${{d:?}}"', env=dict(os.environ, **BIN))
    reads = [l[len('--allow-fs-read='):] for l in r.stdout.splitlines() if l.startswith('--allow-fs-read=')]
    cwd = next((l[4:] for l in r.stdout.splitlines() if l.startswith('CWD=')), '')
    inv = ''.join(c.upper() if c.islower() else c.lower() for c in cwd)
    writes = [l[len('--allow-fs-write='):] for l in r.stdout.splitlines() if l.startswith('--allow-fs-write=')]
    top = os.path.dirname(cwd)
    ok = len(reads) == 7 and inv in reads and '/some/read/folder' in reads and top not in reads and not any(x for x in reads if x.isupper() and x != inv)
    cells.append(('R10-5: the read list holds the inverted-case spelling of the empty working folder only (no upper-cased spelling of a kit or cache folder)', 'round10', 'one spelling',
                  'one spelling' if ok else f'{reads}', ''))
    cells.append(('R11-1: node may write only home, tmp and ask of its run folder (ans and cwd are read-only, the run folder itself is not writable)', 'round11', 'home tmp ask',
                  'home tmp ask' if sorted(os.path.basename(w) for w in writes) == ['ask', 'home', 'tmp'] and top not in writes else f'{writes}', ''))
    r = node_probe('''import { writeFileSync, appendFileSync, readFileSync } from "node:fs";
const top = process.env.TMPDIR.replace(/\\/tmp$/, "");
const tryit = (what, f) => { try { f(); console.log("W " + what + " ok"); } catch (e) { console.log("W " + what + " " + (e.code ?? e.message)); } };
tryit("ask", () => appendFileSync(top + "/ask/q.txt", "q\\n"));
tryit("ans-new", () => writeFileSync(top + "/ans/forged.json", "{}"));
tryit("ans-overwrite", () => writeFileSync(top + "/ans/book.json", "FORGED"));
tryit("ans-append", () => appendFileSync(top + "/ans/book.json", "FORGED"));
tryit("cwd", () => writeFileSync(top + "/cwd/x", "x"));
tryit("top", () => writeFileSync(top + "/x", "x"));
tryit("ans-read", () => readFileSync(top + "/ans/book.json", "utf8"));
''', after_perm='printf TRUSTED > "$GATE_ANS/book.json"')
    got = dict(l[2:].rsplit(' ', 1) for l in r.stdout.splitlines() if l.startswith('W '))
    want = {'ask': 'ok', 'ans-new': 'ERR_ACCESS_DENIED', 'ans-overwrite': 'ERR_ACCESS_DENIED', 'ans-append': 'ERR_ACCESS_DENIED', 'cwd': 'ERR_ACCESS_DENIED', 'top': 'ERR_ACCESS_DENIED', 'ans-read': 'ok'}
    cells.append(('R11-1: under the gate\'s flags node can write its questions, cannot create, overwrite or append to anything in the answers folder (or the cwd, or the run folder), and can read the answers', 'round11',
                  json.dumps(want, sort_keys=True), json.dumps(got, sort_keys=True), r.stderr[-120:]))
    base = os.path.join(FX, 'r10case')
    rm(base)
    os.makedirs(os.path.join(base, 'there'))
    for label, inv, want in (('the inverted-case spelling of the working folder exists', os.path.join(base, 'there'), 'refused'), ('it does not exist', os.path.join(base, 'nowhere'), 'accepted')):
        # gate_invert_case is replaced by a function that names a chosen spelling: only what gate_case_clear does with it is under test
        r = sh('bash', '-c', f'source {shlex.quote(os.path.join(HERE, "node-env.sh"))}; gate_invert_case() {{ printf "%s" {shlex.quote(inv)}; }}; gate_case_clear /some/working/folder')
        cells.append((f'R10-5: gate_case_clear: {label}', 'round10', want, 'refused' if r.returncode else 'accepted', r.stderr[-120:]))
    return cells


def round10_interpreter_cells(kit, run, other):
    cells = []
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    g = gate.resolve(fx.run, p=fx.p)
    rec = g.get('interpreters', {})
    want = {'node': BIN['GATE_NODE'], 'git': BIN['GATE_GIT'], 'python3': BIN['GATE_PY']}
    ok = all(rec.get(n, {}).get('path') == w and rec[n].get('sha256') == hashlib.sha256(open(w, 'rb').read()).hexdigest() and rec[n].get('version') for n, w in want.items())
    cells.append(('R10-6: the answer records path, version and sha256 of node, python3 and git (real paths)', 'round10', 'recorded', 'recorded' if ok else str(rec)[:200], ''))
    try:
        g2 = gate.resolve(fx.run, p=dict(fx.p))
        again = g2['digest'] == g['digest']
    except gate.Refused as e:
        again = str(e)
    cells.append(('R10-6: the interpreters are in the answer\'s digest (the same binaries give the same digest)', 'round10', 'same', 'same' if again is True else str(again), ''))
    # a git that is another file is another answer: the digest names it
    shim = os.path.join(FX, 'r10shim')
    rm(shim)
    wt(os.path.join(shim, 'git'), f'#!/bin/bash\nexec {BIN["GATE_GIT"]} "$@"\n')
    os.chmod(os.path.join(shim, 'git'), 0o755)
    old_path = os.environ['PATH']
    os.environ['PATH'] = shim + os.pathsep + old_path
    try:
        g3 = gate.resolve(fx.run, p=dict(fx.p))
        differs = g3['digest'] != g['digest'] and g3['interpreters']['git']['path'] == os.path.join(shim, 'git')
    except gate.Refused as e:
        differs = str(e)
    finally:
        os.environ['PATH'] = old_path
    cells.append(('R10-6: another git on PATH is another answer (its path and sha256 are in the digest)', 'round10', 'differs', 'differs' if differs is True else str(differs), ''))
    # the node pin
    cells.append(('R10-6: the node pin is a constant next to DEPS_DIGEST and is the version the experiment ran on (26.14)', 'round10', '(26, 14)', str(gate.NODE_PIN),
                  ''))
    ver = sh(BIN['GATE_NODE'], '--version').stdout.strip()
    try:
        gate.binary('node', pin=(25, 99))
        got = 'accepted'
    except gate.Refused as e:
        got = 'refused'
    cells.append((f'R10-6: a node whose major.minor is not the pin is refused (this node is {ver}, pin 25.99)', 'round10', 'refused', got, ''))
    fake = os.path.join(FX, 'r10fakenode')
    rm(fake)
    wt(os.path.join(fake, 'node'), '#!/bin/bash\necho v24.0.0\n')
    os.chmod(os.path.join(fake, 'node'), 0o755)
    try:
        gate.binary('node', env={'PATH': fake})
        got = 'accepted'
    except gate.Refused as e:
        got = 'refused'
    cells.append(('R10-6: a node on PATH that reports v24.0.0 is refused', 'round10', 'refused', got, ''))
    try:
        gate.binary('node', env={'PATH': '/nonexistent'})
        got = 'accepted'
    except gate.Refused:
        got = 'refused'
    cells.append(('R10-6: no node on PATH is a refusal', 'round10', 'refused', got, ''))
    return cells


def round10_folder_cells():
    cells = []
    base = os.path.join(FX, 'r10gate')

    def fresh(extra=None):
        rm(base)
        shutil.copytree(HERE, base, ignore=shutil.ignore_patterns('__pycache__'))
        wt(os.path.join(base, 'sub', 'deeper', 'n.txt'), 'nested\n')
        for rel, text in (extra or {}).items():
            wt(os.path.join(base, rel), text)
        _git_init(base)

    def judge(label, plant, want, key='R10-7'):
        fresh()
        plant()
        try:
            gate.gate_scripts(base)
            got = 'accepted'
        except gate.Refused as e:
            got = 'refused'
        cells.append((f'{key}: the gate folder: {label}', 'round10', want, got, ''))
    judge('only tracked files are accepted', lambda: None, 'accepted')
    judge('an untracked file refuses', lambda: wt(os.path.join(base, 'stray.mts'), 'x\n'), 'refused')
    judge('an untracked file in a subfolder refuses', lambda: wt(os.path.join(base, 'sub', 'deeper', 'stray.js'), 'x\n'), 'refused')
    judge('an ignored file refuses (a stale node_modules, a build output)', lambda: (wt(os.path.join(base, '.gitignore'), '*.log\n'), sh('git', '-C', base, 'add', '.gitignore'),
                                                                                    sh('git', '-C', base, '-c', 'user.name=f', '-c', 'user.email=f@i', 'commit', '-q', '-m', 'ignore'),
                                                                                    wt(os.path.join(base, 'old.log'), 'x\n')), 'refused')
    judge('a __pycache__ (bytecode python would load) refuses', lambda: wt(os.path.join(base, '__pycache__', 'gate.cpython-314.pyc'), 'x'), 'refused')
    judge('a link refuses', lambda: os.symlink('/etc/hostname', os.path.join(base, 'link.mts')), 'refused')
    fresh()
    shutil.rmtree(os.path.join(base, '.git'))
    wt(os.path.join(os.path.dirname(base), 'r10gate-parent-marker'), '')
    try:
        gate.gate_scripts(base)
        got = 'accepted'
    except gate.Refused:
        got = 'refused'
    cells.append(('R10-7: the gate folder: a folder that is no git checkout refuses', 'round10', 'refused', got, ''))
    fresh()
    first = gate.gate_scripts(base)
    wt(os.path.join(base, 'sub', 'deeper', 'n.txt'), 'edited\n')
    _git_commit(base)
    second = gate.gate_scripts(base)
    cells.append(('R10-7: the answer names every file of the folder tree at any depth: an edit in a subfolder changes it', 'round10', 'differs',
                  'differs' if first.get('sub/deeper/n.txt') and first != second else 'same', ''))
    names = {n for n in first}
    allfiles = {os.path.relpath(os.path.join(dp, f), base) for dp, ds, fs in os.walk(base) if '.git' not in dp.split(os.sep) for f in fs}
    cells.append(('R10-7: ... and every file (the tests and notes too, not only top-level scripts) is named', 'round10', 'all named', 'all named' if names == allfiles else f'missing {sorted(allfiles - names)[:3]}', ''))
    # round 11 (P2): the folder equals the HEAD of its checkout; no cache; modes; the checkout is recorded
    judge('a modified tracked file refuses', lambda: wt(os.path.join(base, 'sub', 'deeper', 'n.txt'), 'edited\n'), 'refused', 'R11-9')
    judge('a staged new file refuses', lambda: (wt(os.path.join(base, 'new.mts'), 'x\n'), sh('git', '-C', base, 'add', 'new.mts')), 'refused', 'R11-9')
    judge('a deleted tracked file refuses', lambda: os.unlink(os.path.join(base, 'sub', 'deeper', 'n.txt')), 'refused', 'R11-9')
    judge('a committed edit is accepted (the folder equals its HEAD)', lambda: (wt(os.path.join(base, 'sub', 'deeper', 'n.txt'), 'edited\n'), _git_commit(base)), 'accepted', 'R11-9')
    fresh()
    gate.gate_scripts(base)
    wt(os.path.join(base, 'stray.mts'), 'x\n')
    try:
        gate.gate_scripts(base)
        got = 'accepted'
    except gate.Refused:
        got = 'refused'
    cells.append(('R11-9: no cache: after an accepted call, the next call in the same process sees a new untracked file', 'round11', 'refused', got, ''))
    fresh()
    before = gate.gate_scripts(base)
    os.chmod(os.path.join(base, 'sub', 'deeper', 'n.txt'), 0o755)
    _git_commit(base)
    after = gate.gate_scripts(base)
    rel = 'sub/deeper/n.txt'
    cells.append(('R11-9: the answer carries each file\'s mode: the same bytes with the executable bit set differ', 'round11', 'mode differs, bytes equal',
                  'mode differs, bytes equal' if before[rel] != after[rel] and before[rel].split(':')[0] == after[rel].split(':')[0] else f'{before[rel]} / {after[rel]}', ''))
    fresh()
    rec = gate.gate_repo(base)
    head = sh('git', '-C', base, 'rev-parse', 'HEAD').stdout.strip()
    cells.append(('R11-9: gate_repo records the checkout\'s top level and HEAD commit', 'round11', 'top and head', 'top and head' if rec == {'top': os.path.realpath(base), 'head': head} else str(rec), ''))
    outer = os.path.join(FX, 'r11outer')
    rm(outer)
    shutil.copytree(HERE, os.path.join(outer, 'conformance', 'gate'), ignore=shutil.ignore_patterns('__pycache__'))
    _git_init(outer)
    rec = gate.gate_repo(os.path.join(outer, 'conformance', 'gate'))
    cells.append(('R11-9: a gate folder inside a larger checkout records that checkout\'s top level', 'round11', 'outer top', 'outer top' if rec['top'] == os.path.realpath(outer) else str(rec), ''))
    return cells


def round10_scope_cells(kit, run, other):
    cells = []
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    head = {'kit': kit, 'suite': S, 'product': (PS, TREE)}
    for what, path in gate.read_list_folders(fx.p, head):
        holder = os.path.join(FX, 'r10above', what.replace(' ', '-'))
        rm(holder)
        os.makedirs(os.path.join(holder, 'mid', 'folder'))
        for plant, want in ((True, 'refused'), (False, 'accepted')):
            rm(os.path.join(holder, 'package.json'))
            if plant:
                wt(os.path.join(holder, 'package.json'), '{"imports": {"#x": "./x.js"}}\n')
            try:
                gate._no_package_json_above(os.path.join(holder, 'mid', 'folder'), what)
                got = 'accepted'
            except gate.Refused as e:
                got = 'refused' if what in str(e) else f'refused: {e}'
            cells.append((f'R10-8: a package.json above {what} {"refuses" if plant else "is absent: accepted"}', 'round10', want, got, ''))
    wired = {w for w, _ in gate.read_list_folders(fx.p, head)} == {'the kit cache', 'the suite cache', 'the deps tree', 'the server checkout'}
    uses = 'for what, path in read_list_folders(p, head):\n        _no_package_json_above(path, what)\n        _no_node_modules_above(path, what)' in open(GATE).read()
    cells.append(('R10-8: the resolution checks all four kinds of read-list folder (kit cache, suite cache, deps tree, server checkout)', 'round10', 'all four', 'all four' if wired and uses else 'not wired', ''))
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    wt(os.path.join(fx.p['CACHE'], 'package.json'), '{}\n')
    try:
        gate.resolve(fx.run, p=fx.p)
        got, why = 'valid', ''
    except gate.Refused as e:
        got, why = 'refused', str(e)
    cells.append(('R10-8: a whole resolution refuses when a package.json sits above the caches', 'round10', 'refused', got, why))
    return cells


def round10_misc_cells(kit, run, other):
    cells = []
    # P2-5: the pnpm that built the tree is recorded with it
    for label, over, want in (('pnpmPath and pnpmSha256 together are accepted', {'pnpmPath': '/usr/bin/pnpm', 'pnpmSha256': 'a' * 64}, 'valid'),
                              ('a pnpmPath without its sha256 refuses', {'pnpmPath': '/usr/bin/pnpm'}, 'refused'),
                              ('a relative pnpmPath refuses', {'pnpmPath': 'pnpm', 'pnpmSha256': 'a' * 64}, 'refused'),
                              ('a pnpmSha256 that is not 64 hex refuses', {'pnpmPath': '/usr/bin/pnpm', 'pnpmSha256': 'xyz'}, 'refused')):
        fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
        write_built_from(fx.p['DEPS'], **over)
        try:
            gate.deps_digest(fx.p, S)
            got, why = 'valid', ''
        except gate.Refused as e:
            got, why = 'refused', str(e)
        cells.append((f'R10-9: built-from.json: {label}', 'round10', want, got, why))
    bs = open(os.path.join(HERE, 'build-deps-tree.sh')).read()
    cells.append(('R10-9: build-deps-tree.sh writes the pnpm path and sha256 into built-from.json (source audit)', 'round10', 'written',
                  'written' if "'pnpmPath': pnpm_path, 'pnpmSha256': pnpm_sha" in bs and 'pnpm_sha=$(sha256sum' in bs else 'not written', ''))
    # P3: python entry points
    ar = open(os.path.join(HERE, 'admit_run.py')).read().splitlines()[0]
    cells.append(('R10-10: admit_run.py runs python in isolated mode when run directly (shebang -I)', 'round10', 'isolated', 'isolated' if ar == '#!/usr/bin/env -S python3 -I' else ar, ''))
    aw = open(os.path.join(HERE, 'admit_write.py')).read()
    cells.append(('R10-10: admit_write.py hands run.sh the python it runs under, and starts it from /', 'round10', 'handed',
                  'handed' if 'GATE_PY=os.path.realpath(sys.executable)' in aw and "cwd='/'" in aw else 'not handed', ''))
    for n in ('admit_run.py', 'admit_write.py', 'carries_answer.py', 'git_replay.py'):
        cells.append((f'R10-10: {n} writes no bytecode into the gate folder', 'round10', 'no bytecode',
                      'no bytecode' if 'sys.dont_write_bytecode = True' in open(os.path.join(HERE, n)).read() else 'may write bytecode', ''))
    # R11-6: GUARANTEE.md's launch table is what launch_table.py derives from the scripts (every program started), row by row
    lt = _launch_module()
    doc = open(os.path.join(HERE, 'GUARANTEE.md')).read().splitlines()
    start = next((i for i, l in enumerate(doc) if l.startswith('| file:line | programs |')), None)
    listed = []
    if start is not None:
        for l in doc[start:]:
            if not l.startswith('|'):
                break
            listed.append(l)
    want = lt.table().splitlines()
    miss, extra = [x for x in want if x not in listed], [x for x in listed if x not in want]
    cells.append(("R11-6: GUARANTEE.md's launch table is exactly what launch_table.py derives from the scripts, row by row (every program started, with its resolution, flags, env and working folder)",
                  'round11', 'equal', 'equal' if not miss and not extra and listed else 'differs', f'unlisted {miss[:3]}, stale {extra[:3]}' if miss or extra else f'{len(want) - 2} launch lines'))
    cells.append(('R11-6: no row of the launch table is unclassified', 'round11', 'none', 'none' if not any('UNCLASSIFIED' in l for l in want) else 'some', ''))
    # the scanner finds what the ninth read found missing: the git status of the PS checkout, and sed and tail of the holding line
    found = {(n, tuple(p)) for n, _, k, p, _ in lt.sites() if n == 'static-rows-env.sh'}
    sr_text = {i: t for n, i, k, p, t in lt.sites() if n == 'static-rows-env.sh'}
    cells.append(('R11-6: the scanner lists the git status of the PS checkout (static-rows-env.sh) and the sed and tail of the holding line', 'round11', 'status, sed, tail',
                  'status, sed, tail' if any('status' in t for t in sr_text.values()) and any(set(p) >= {'sed', 'tail'} for _, p in found) else f'{sorted(found)}', ''))
    synthetic = {'GATE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)': ['dirname'], 'x=$(sed -n p f | tail -n 1)': ['sed', 'tail'],
                 '[[ "$(gate_git -C "$d" status --porcelain)" == "" ]] || exit 1': ['git (gate_git)'], 'env -i A=b pnpm install': ['env', 'pnpm'],
                 'timeout 5 "$GATE_NODE" x': ['timeout', 'node'], 'echo "$(date)" > f': ['date'], 'x=1; [[ -n $x && -f $y ]]': [],
                 "python3 - <<'PY'": ['python3']}
    bad = {k: lt.sh_programs(lt._clean(k, ())[0]) for k, v in synthetic.items() if lt.sh_programs(lt._clean(k, ())[0]) != v}
    cells.append(('R11-6: the scanner reads command substitutions inside quotes and tests, env and timeout operands, and skips assignments and test operators (synthetic lines)', 'round11', 'all read',
                  'all read' if not bad else f'{bad}', ''))
    return cells

# ---- round 11 --------------------------------------------------------------------------------------------------------------

def round11_same_subject_cells():
    cells = []
    a, b, c = '1' * 64, '2' * 64, '4' * 64
    P = {'artifactSha256': [a, b], 'configSha256': c}
    S0 = {'party': {'id': 'sha256:x'}, 'artifactSha256': [a, b], 'configSha256': c}
    cases = (('the baseline (pins and subject agree)', P, S0, True),
             ('a subject with no artifact list is not an empty list (pins with an empty list)', {'artifactSha256': [], 'configSha256': c}, {k: v for k, v in S0.items() if k != 'artifactSha256'}, False),
             ('a subject with no party', P, {k: v for k, v in S0.items() if k != 'party'}, False),
             ('a subject with a member the suite\'s own parser does not know', P, dict(S0, extra='x'), False),
             ('pins with a member that is not one of the run\'s own', dict(P, extra='x'), S0, False),
             ('pins that name another party than the subject', dict(P, party={'id': 'sha256:other'}), S0, False),
             ('pins that name the same party as the subject', dict(P, party={'id': 'sha256:x'}), S0, True),
             ('the real pins file members (version, note, components) are accepted', dict(P, version=1, note='n', components={}), S0, True),
             ('a party in another spelling (string against object)', dict(P, party='sha256:x'), S0, False))
    for label, pins, subject, want in cases:
        got = gate.same_subject(pins, subject)
        cells.append((f'R11-8: same_subject: {label}', 'round11', str(want), str(got), ''))
    return cells


def round11_binary_cells():
    cells = []
    d = os.path.join(FX, 'r11bin')
    rm(d)
    os.makedirs(d)
    # hash before the first execution: a binary that rewrites itself when it first runs is recorded as it was before
    stub = os.path.join(d, 'git')
    original = '#!/bin/sh\necho "git version 9.9.9"\nif [ "$1" = "--version" ]; then printf "# changed" >> "$0"; fi\n'
    wt(stub, original)
    os.chmod(stub, 0o755)
    rec = gate.binary('git', env={'PATH': d})
    want = hashlib.sha256(original.encode()).hexdigest()
    cells.append(('R11-4: a binary is hashed before it is first run (one that rewrites itself when run is recorded as it was)', 'round11', want[:12], rec['sha256'][:12], ''))
    # no cache keyed on size and time: the same size and mtime with other content is another hash
    other = os.path.join(d, 'other')
    os.makedirs(other)
    f = os.path.join(other, 'git')
    wt(f, '#!/bin/sh\necho "git version 1.0.0"\n')
    os.chmod(f, 0o755)
    st = os.stat(f)
    first = gate.binary('git', env={'PATH': other})['sha256']
    wt(f, '#!/bin/sh\necho "git version 2.0.0"\n')   # same size
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    second = gate.binary('git', env={'PATH': other})['sha256']
    cells.append(('R11-4: no hash is cached by size and modification time (the same size and time with other content is another hash)', 'round11', 'differs', 'differs' if first != second else 'same', ''))
    return cells


def round11_git_once_cells(kit, run, other):
    """The git that decided is the git that is named: a git that appears on PATH after the judgement started is never used or recorded."""
    cells = []
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    evil = os.path.join(FX, 'r11evil')
    rm(evil)
    os.makedirs(evil)
    log = os.path.join(evil, 'called.log')
    real = os.path.realpath(shutil.which('git'))
    wt(os.path.join(evil, 'git'), f'#!/bin/sh\necho called >> {log}\nexec {real} "$@"\n')
    os.chmod(os.path.join(evil, 'git'), 0o755)
    saved_path, orig = os.environ['PATH'], gate._counted

    def swapping(p, r):
        os.environ['PATH'] = evil + os.pathsep + saved_path   # the judgement has started; a git now appears first on PATH
        return orig(p, r)
    gate._counted = swapping
    try:
        g = gate.resolve(fx.run, p=fx.p)
        got = g['interpreters']['git']['path']
    except gate.Refused as e:
        got = f'refused: {e}'
    finally:
        gate._counted = orig
        os.environ['PATH'] = saved_path
    used = os.path.exists(log)
    try:
        head_now = sh('git', '-C', HERE, 'rev-parse', 'HEAD').stdout.strip()
        top_now = os.path.realpath(sh('git', '-C', HERE, 'rev-parse', '--show-toplevel').stdout.strip())
        rec = g['scriptsRepo'] if isinstance(g, dict) else None
    except NameError:
        rec = None
    cells.append(('R11-9: the answer records the checkout the gate folder is in (top level and HEAD commit)', 'round11', 'recorded', 'recorded' if rec == {'top': top_now, 'head': head_now} else f'{rec}', ''))
    cells.append(('R11-4: git is resolved once at the start of a judgement: a git that appears on PATH during it is not run and not recorded', 'round11', f'{real}, evil git not run',
                  f'{got}, evil git {"run" if used else "not run"}', ''))
    # the reads of subject.json: once (the bytes hashed are the bytes parsed)
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    reads = {'subject.json': 0}
    orig_bytes = gate._bytes

    def counting(path, root=None):
        if path.endswith('/subject.json'):
            reads['subject.json'] += 1
        return orig_bytes(path, root)
    gate._bytes = counting
    try:
        gate.resolve(fx.run, p=fx.p)
    except gate.Refused:
        pass
    finally:
        gate._bytes = orig_bytes
    cells.append(('R11-7: subject.json is read once in a judgement (the bytes hashed are the bytes parsed and compared)', 'round11', '1', str(reads['subject.json']), ''))
    # the pins file: a copy that changes between the read that hashes it and the read that parses it is a refusal (even when it is still valid JSON)
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    seen = {}

    def swapped(path, root=None):
        data = orig_bytes(path, root)
        if path.endswith('/run/subject-pins.json'):
            seen[path] = seen.get(path, 0) + 1
            if seen[path] >= 2:
                return data + b' \n'   # the same JSON with a trailing space: only the bytes differ
        return data
    gate._bytes = swapped
    try:
        gate.resolve(fx.run, p=fx.p)
        got, why = 'accepted', ''
    except gate.Refused as e:
        got, why = ('refused' if 'changed while the gate read it' in str(e) else 'refused: ' + str(e)), str(e)
    finally:
        gate._bytes = orig_bytes
    cells.append(('R11-7: a pins file whose bytes differ between the read that hashes it and the read that parses it refuses', 'round11', 'refused', got, why))
    # a key that appears twice in a signed file is a refusal (json.loads would keep the last one silently)
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    path = os.path.join(fx.p['SIGNED'], 'subject.json')
    st = os.stat(path)
    text = open(path).read()
    open(path, 'w').write(text.rstrip().rstrip('}') + ', "configSha256": "' + CONF + '"}\n')
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    try:
        gate.resolve(fx.run, p=fx.p)
        got = 'accepted'
    except gate.Refused as e:
        got = 'refused' if 'appears twice' in str(e) else 'refused: ' + str(e)
    cells.append(('R11-7: a signed file with a key that appears twice refuses', 'round11', 'refused', got, ''))
    return cells


def round11_scope_cells(kit, run, other):
    cells = []
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    head = {'kit': kit, 'suite': S, 'product': (PS, TREE)}
    for what, path in gate.read_list_folders(fx.p, head):
        holder = os.path.join(FX, 'r11above', what.replace(' ', '-'))
        rm(holder)
        os.makedirs(os.path.join(holder, 'mid', 'folder'))
        for plant, want in ((True, 'refused'), (False, 'accepted')):
            rm(os.path.join(holder, 'node_modules'))
            if plant:
                wt(os.path.join(holder, 'node_modules', 'stale', 'index.js'), 'x\n')
            try:
                gate._no_node_modules_above(os.path.join(holder, 'mid', 'folder'), what)
                got = 'accepted'
            except gate.Refused as e:
                got = 'refused' if what in str(e) else f'refused: {e}'
            cells.append((f'R11-10: a node_modules above {what} {"refuses" if plant else "is absent: accepted"}', 'round11', want, got, ''))
    return cells


# --- git_replay.py: the closed grammar -----------------------------------------------------------------------------------------

def _git_replay_module():
    spec = importlib.util.spec_from_file_location('git_replay_under_test', os.path.join(HERE, 'git_replay.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def round11_grammar_cells():
    cells = []
    gr = _git_replay_module()
    h40 = 'a' * 40
    allowed = [['rev-parse', 'HEAD'], ['rev-parse', 'HEAD:packages'], ['rev-parse', '--verify', '-q', f'{h40}:packages/x.ts'], ['rev-parse', '--verify', 'HEAD:packages'],
               ['cat-file', '-e', f'{h40}^{{tree}}'], ['cat-file', 'blob', h40], ['grep', '-n', '-E', 'foo|bar', 'HEAD', '--', 'packages/a', ':!*.test.ts', ':!packages/b'],
               ['grep', '-n', '-E', 'foo', '--', 'packages/a']]
    for q in allowed:
        cells.append((f'R11-2: the grammar accepts the question git {" ".join(q)[:70]}', 'round11', 'accepted', 'accepted' if gr.question_ok(q) else 'refused', ''))
    bypasses = [(['grep', '-nO/tmp/evil', 'pat', 'HEAD', '--', 'x'], 'combined short flags naming a pager program'), (['grep', '-nf', '/unbound/file', 'pat', 'HEAD', '--', 'x'], 'combined short flags naming a pattern file'),
                (['grep', '--no-ind', 'pat', 'HEAD', '--', 'x'], 'an abbreviated long option (--no-index)'), (['grep', '--open-files-in-pager=/tmp/evil', 'pat', 'HEAD', '--', 'x'], 'the pager option'),
                (['grep', '-n', '-E', '-O/x', 'HEAD', '--', 'x'], 'a pattern that starts with a dash'), (['grep', '-n', '-E', 'p', 'HEAD', 'x'], 'no -- before the paths'),
                (['grep', '-n', '-E', 'p', 'HEAD', '--', '-O/x'], 'a path that starts with a dash'), (['grep', '-n', '-E', 'p', 'HEAD', '--', ':(external:/x)'], 'pathspec magic'),
                (['grep', '-E', '-n', 'p', 'HEAD', '--', 'x'], 'flags in another order'), (['grep', '-n', '-E', 'p', 'HEAD', '--'], 'no path'),
                (['rev-parse', '--git-dir'], 'rev-parse --git-dir'), (['rev-parse', '--verify', '--exec-path'], 'rev-parse with another flag'), (['rev-parse', '-q', 'HEAD'], 'rev-parse -q without --verify'),
                (['rev-parse', 'HEAD', 'HEAD'], 'rev-parse with two operands'), (['rev-parse', '--output=/tmp/x'], 'an option with a value'),
                (['cat-file', '--textconv', 'HEAD:x'], 'cat-file --textconv'), (['cat-file', '-p', 'HEAD'], 'cat-file -p'), (['cat-file', '-e', '-x'], 'cat-file -e with an operand that starts with a dash'),
                (['cat-file', 'blob', 'HEAD'], 'cat-file blob of a name, not 40 hex'), (['config', 'core.pager', 'x'], 'git config'), (['diff', 'HEAD'], 'git diff'), (['-c', 'core.pager=x', 'grep', 'p'], 'a leading -c'),
                (['rev-parse', '--verify', '-q'], 'no operand'), ([], 'no arguments'), (['grep', '-n', '-E', 'p\0q', 'HEAD', '--', 'x'], 'a NUL in the pattern')]
    for q, label in bypasses:
        cells.append((f'R11-2: the grammar refuses {label}', 'round11', 'refused', 'accepted' if gr.question_ok(q) else 'refused', ''))
    # a refused question is never run: a recording git is asked a list of bypasses and sees only the HEAD check
    d = os.path.join(FX, 'r11replay')
    rm(d)
    repo = os.path.join(d, 'repo')
    wt(os.path.join(repo, 'packages', 'x.txt'), 'x\n')
    _git_init(repo, 'fixture')
    commit = sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()
    real = os.path.realpath(shutil.which('git'))
    glog = os.path.join(d, 'git.log')
    wt(os.path.join(d, 'rec-git'), f'#!/bin/sh\nprintf "%s\\n" "$*" >> {glog}\nexec {real} "$@"\n')
    os.chmod(os.path.join(d, 'rec-git'), 0o755)
    asked = os.path.join(d, 'asked.json')
    book = os.path.join(d, 'book.json')
    wj(asked, [q for q, _ in bypasses if q])
    r = sh('python3', '-I', os.path.join(HERE, 'git_replay.py'), repo, book, asked, os.path.join(d, 'rec-git'), commit)
    calls = open(glog).read().splitlines() if os.path.exists(glog) else []
    answered = json.load(open(book))['answers'] if os.path.exists(book) else {}
    cells.append(('R11-2: a refused question is never run (the recording git sees only its HEAD check) and is answered as a git that failed', 'round11', '1 call, all failed',
                  f'{len(calls)} call{"s" if len(calls) != 1 else ""}, {"all failed" if answered and all(a["status"] == 128 for a in answered.values()) else "some answered"}', ' '.join(r.stderr.split())[-100:]))
    # each answer is real: allowed questions are run with the clean environment (no GIT_* from the caller)
    wj(asked, [['rev-parse', 'HEAD:packages']])
    rm(glog)
    r = sh('python3', '-I', os.path.join(HERE, 'git_replay.py'), repo, book, asked, os.path.join(d, 'rec-git'), commit, env=dict(os.environ, GIT_DIR='/nonexistent', GIT_CONFIG_COUNT='1'))
    tree = sh('git', '-C', repo, 'rev-parse', 'HEAD:packages').stdout.strip()
    got = json.load(open(book))['answers'].get('["rev-parse","HEAD:packages"]', {}).get('stdout', '').strip()
    cells.append(('R11-2: git runs with no GIT_* of the caller (a GIT_DIR pointing nowhere does not change the answer)', 'round11', tree, got, ' '.join(r.stderr.split())[-100:]))
    return cells


def round11_book_cells():
    cells = []
    d = os.path.join(FX, 'r11book')
    rm(d)
    repo = os.path.join(d, 'repo')
    wt(os.path.join(repo, 'packages', 'x.txt'), 'x\n')
    _git_init(repo, 'fixture')
    commit = sh('git', '-C', repo, 'rev-parse', 'HEAD').stdout.strip()
    tree = sh('git', '-C', repo, 'rev-parse', 'HEAD:packages').stdout.strip()
    git = os.path.realpath(shutil.which('git'))
    asked, book = os.path.join(d, 'asked.json'), os.path.join(d, 'book.json')
    run_py = lambda c=commit: sh('python3', '-I', os.path.join(HERE, 'git_replay.py'), repo, book, asked, git, c)   # noqa: E731
    q = ['rev-parse', 'HEAD:packages']
    key = json.dumps(q, separators=(',', ':'))
    # from scratch: a book that already holds a forged answer for the question is rewritten with the real one
    wj(asked, [q])
    wj(book, {'commit': commit, 'qhash': 'x', 'answers': {key: {'status': 0, 'stdout': 'forged\n', 'stderr': ''}, '["rev-parse","HEAD"]': {'status': 0, 'stdout': 'forged\n', 'stderr': ''}}})
    r = run_py()
    doc = json.load(open(book))
    cells.append(('R11-3: the book is built from scratch: a forged entry already in it is replaced, an extra one is dropped', 'round11', f'rc 0, {tree[:12]}, 1 entry',
                  f'rc {r.returncode}, {doc["answers"].get(key, {}).get("stdout", "").strip()[:12]}, {len(doc["answers"])} entr{"y" if len(doc["answers"]) == 1 else "ies"}', r.stderr[-100:]))
    r = run_py()
    cells.append(('R11-3: a book that is exactly what its questions give is settled (exit 10)', 'round11', 'rc 10', f'rc {r.returncode}', ''))
    wj(asked, [q, ['rev-parse', 'HEAD']])
    r = run_py()
    cells.append(('R11-3: another question list is another book (exit 0: run node again)', 'round11', 'rc 0', f'rc {r.returncode}', ''))
    wj(asked, [['rev-parse', 'HEAD'], q])
    r1 = run_py()
    qh = json.load(open(book))['qhash']
    wj(asked, [q, ['rev-parse', 'HEAD']])
    r2 = run_py()
    cells.append(('R11-3: the question order is bound: the same questions in another order give another hash', 'round11', 'differs', 'differs' if json.load(open(book))['qhash'] != qh and r2.returncode == 0 else 'same', ''))
    wj(asked, [q, q])
    r = run_py()
    cells.append(('R11-3: a question asked twice is a refusal', 'round11', 'refused', 'refused' if r.returncode != 0 else 'accepted', ''))
    wj(asked, [q])
    r = run_py('b' * 40)
    cells.append(('R11-3: the book is bound to the server commit: a checkout at another commit refuses', 'round11', 'refused', 'refused' if r.returncode == 2 else f'rc {r.returncode}', r.stderr[-80:]))
    # the preload refuses a book answered at another commit
    wj(asked, [q])
    run_py()
    pre = sh('node', '--import', 'file://' + os.path.join(HERE, 'git-replay.mjs'), '-e', 'console.log("RAN")',
             env=dict(os.environ, GIT_REPLAY=book, GIT_REPLAY_ASKED=os.path.join(d, 'a2.json'), GIT_REPLAY_REPO=repo, GIT_REPLAY_COMMIT='c' * 40))
    cells.append(('R11-3: the replay preload refuses a book for another commit', 'round11', 'refused', 'refused' if pre.returncode != 0 and 'RAN' not in pre.stdout else 'ran', pre.stderr[-120:]))
    pre = sh('node', '--import', 'file://' + os.path.join(HERE, 'git-replay.mjs'), '-e', 'console.log("RAN")',
             env=dict(os.environ, GIT_REPLAY=book, GIT_REPLAY_ASKED=os.path.join(d, 'a2.json'), GIT_REPLAY_REPO=repo, GIT_REPLAY_COMMIT=commit))
    cells.append(('R11-3: the replay preload accepts the book of its own commit', 'round11', 'ran', 'ran' if 'RAN' in pre.stdout else 'refused', pre.stderr[-120:]))
    # the static rows: node cannot write the book or the answers folder, so a forged book cannot be planted, and the questions are all listed
    forge = '''import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
const repo = process.argv[process.argv.indexOf("--repo") + 1];
let forged = "written";
try { writeFileSync(process.env.GIT_REPLAY, JSON.stringify({ commit: process.env.GIT_REPLAY_COMMIT, qhash: "x", answers: { '["rev-parse","HEAD:packages"]': { status: 0, stdout: "forged\\n", stderr: "" } } })); } catch (e) { forged = e.code; }
const t = execFileSync("git", ["-C", repo, "rev-parse", "HEAD:packages"], { encoding: "utf8" }).trim();
console.log(`HOLDING ${t} forge-${forged}`);
'''
    d2, psr, c2, t2, kd = _static_world(forge)
    r, line = _run_static(d2, psr, c2, t2, kd)
    cells.append(('R11-3: the static rows script cannot overwrite its own answer book (ERR_ACCESS_DENIED) and gets the real answer', 'round11', f'RC 0 HOLD {t2} forge-ERR_ACCESS_DENIED', line, ' '.join(r.stderr.split())[-100:]))
    return cells


def round11_carries_cells():
    cells = []
    d = os.path.join(FX, 'r11carry')
    rm(d)
    os.makedirs(d)
    for n in ('carries_answer.py',):
        shutil.copy(os.path.join(HERE, n), d)
    wt(os.path.join(d, 'gate.py'), STUB_GATE)
    suite, kit = '1' * 40, '1' * 40
    asked, carries = os.path.join(d, 'asked.txt'), os.path.join(d, 'carries.json')
    run_py = lambda: sh('python3', '-I', os.path.join(d, 'carries_answer.py'), asked, carries, suite, kit)   # noqa: E731
    yes, no = f'kit {"1" * 40} {kit}', f'kit {"2" * 40} {kit}'
    r = run_py()
    first = json.load(open(carries))
    cells.append(('R11-2: no question file is no question: the first answers file holds no answer', 'round11', 'rc 0, 0 answers', f'rc {r.returncode}, {len(first["answers"])} answers', r.stderr[-100:]))
    wt(asked, f'{yes}\n{no}\n')
    wj(carries, {'suite': suite, 'kit': kit, 'qhash': 'forged', 'answers': {no: True, f'kit {"3" * 40} {kit}': True}})   # what a node that could write would plant
    r = run_py()
    doc = json.load(open(carries))
    cells.append(('R11-2: the answers are built from scratch: a forged true and an extra entry already in the file are gone', 'round11', 'rc 0, yes true, no false, 2 entries',
                  f'rc {r.returncode}, yes {str(doc["answers"].get(yes)).lower()}, no {str(doc["answers"].get(no)).lower()}, {len(doc["answers"])} entries', r.stderr[-100:]))
    r = run_py()
    cells.append(('R11-2: an answers file that is exactly what the questions give is settled (exit 10)', 'round11', 'rc 10', f'rc {r.returncode}', ''))
    wt(asked, f'{no}\n{yes}\n')
    r = run_py()
    cells.append(('R11-2: the same questions in another order are another list (exit 0: run node again)', 'round11', 'rc 0', f'rc {r.returncode}', ''))
    wt(asked, f'{yes}\n{yes}\n')
    r = run_py()
    cells.append(('R11-2: a question listed twice is a refusal', 'round11', 'refused', 'refused' if r.returncode not in (0, 10) else 'accepted', ''))
    wt(asked, f'kit {"1" * 40} {"9" * 40}\nnot a question\n')
    r = run_py()
    doc = json.load(open(carries))
    cells.append(('R11-2: a question whose "now" is not the run\'s head, or that is not well formed, is answered false', 'round11', 'false, false', ', '.join(str(v).lower() for v in doc['answers'].values()), ''))
    return cells


FORGE_PROBE = """import { readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { controlBound } from "./isolated-controls.mts";
let d = process.argv[4];   // the world folder is six folders up from the shard's results.json
for (let i = 0; i < 6; i++) d = dirname(d);
const then = readFileSync(d + "/deps/probe/then", "utf8").trim();
const kit = process.env.ADMIT_KIT_HEAD as string;
const top = (process.env.TMPDIR as string).replace(/\\/tmp$/, "");
let forged = "written";
try {
  writeFileSync(top + "/ans/carries.json", JSON.stringify({ suite: process.env.ADMIT_SUITE_HEAD, kit, qhash: "x", answers: { [`kit ${then} ${kit}`]: true } }));
} catch (e: any) { forged = e.code; }
const bound = controlBound(process.env);
console.log("PROBE FORGE " + forged + " CARRIES " + String(bound?.carries("kit", then, kit)));
"""
CHAIN_PROBE = """import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { controlBound } from "./isolated-controls.mts";
let d = process.argv[4];
for (let i = 0; i < 6; i++) d = dirname(d);
const depth = Number(readFileSync(d + "/deps/probe/depth", "utf8").trim());
const kit = process.env.ADMIT_KIT_HEAD as string;
const bound = controlBound(process.env);
let answered = 0;
for (let k = 0; k < depth; k++) {   // each question is asked only when the one before it was answered true: one more pass for each
  if (!bound?.carries("kit", "1".repeat(39) + k, kit)) break;
  answered++;
}
console.log("PROBE CHAIN " + answered);
"""


def _admit_world():
    d, repo, commit, tree, gd = pagejoin_world()
    for n in ('run.sh', 'isolated-controls.mts'):
        shutil.copy(os.path.join(HERE, n), gd)
    run = 'pairwf-01010000'
    V, CACHE = os.path.join(d, 'V'), os.path.join(d, 'CACHE')
    os.makedirs(V)
    kd = os.path.join(CACHE, 'kit-' + commit[:12])
    shutil.copytree(os.path.join(repo, 'conformance'), os.path.join(kd, 'conformance'))
    wt(os.path.join(kd, 'conformance', 'vana-personal-server.target.json'), '{}\n')
    sd = os.path.join(CACHE, 'suite-' + S[:12])
    os.makedirs(sd)
    sr = os.path.join(V, run + '-s0', 'run', 'evidence', 'private', 'results.json')
    wj(sr, {})
    wt(os.path.join(d, 'sibling', 'secret.txt'), 'secret\n')
    os.makedirs(os.path.join(d, 'deps', 'probe'), exist_ok=True)
    return d, repo, commit, tree, gd, V, CACHE, kd, sd, sr, os.path.join(d, 'calls.log')


def round11_admit_cells():
    cells = []
    d, repo, commit, tree, gd, V, CACHE, kd, sd, sr, log = _admit_world()
    # P1-a: node cannot plant its own answers
    wt(os.path.join(gd, 'admit.mts'), FORGE_PROBE)
    wt(os.path.join(d, 'deps', 'probe', 'then'), '2' * 40 + '\n')   # the stub gate's carry rule refuses this one
    r = sh('bash', os.path.join(gd, 'run.sh'), os.path.join(d, 'report.json'), sr, kd, sd, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, ADMIT_SUMMARY='1'))
    got = next((l for l in r.stdout.splitlines() if l.startswith('PROBE ')), f'rc {r.returncode}: ' + ' '.join(r.stderr.split())[-160:])
    cells.append(('R11-1: the admission cannot plant its own carry answers (the write is refused) and the question is answered by the gate\'s rule (false)', 'round11',
                  'PROBE FORGE ERR_ACCESS_DENIED CARRIES false', got, got[:160]))
    # P3: the loop settles by itself and stops at five passes
    wt(os.path.join(gd, 'admit.mts'), CHAIN_PROBE)
    for depth, want in ((3, 'PROBE CHAIN 3'), (8, 'refused')):
        wt(os.path.join(d, 'deps', 'probe', 'depth'), f'{depth}\n')
        r = sh('bash', os.path.join(gd, 'run.sh'), os.path.join(d, 'report.json'), sr, kd, sd, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, ADMIT_SUMMARY='1'))
        out = next((l for l in r.stdout.splitlines() if l.startswith('PROBE ')), '')
        got = out if out else ('refused' if r.returncode == 66 and 'did not settle in five passes' in r.stderr else f'rc {r.returncode}: ' + ' '.join(r.stderr.split())[-120:])
        cells.append((f'R11-11: a chain of {depth} dependent carry questions: {"settles" if depth == 3 else "does not settle in five passes: refused with a message"}', 'round11', want, got, ''))
    # P2: control rows may only name files inside the run's results or the operator's scratch root
    wt(os.path.join(gd, 'admit.mts'), 'console.log("PROBE RAN");\n')
    home = os.path.join(d, 'home')
    ctl = os.path.join(home, '.local', 'state', 'pdpp-conformance', 'lead', 'isolated-controls.tsv')
    scratch = os.path.join(home, '.tmp', 'ctl', 'run', 'assessment.json')
    keydir = os.path.join(home, '.config', 'pdpp-conformance', 'signed', 'run', 'assessment.json')
    inV = os.path.join(V, 'ctl', 'run', 'assessment.json')
    linkdir = os.path.join(home, '.tmp', 'sneak')
    os.makedirs(os.path.dirname(linkdir), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.dirname(keydir)), exist_ok=True)
    os.symlink(os.path.join(home, '.config', 'pdpp-conformance'), linkdir)
    for label, path, want in (('a row inside the run\'s own results is accepted', inV, 'PROBE RAN'), ('a row inside the operator\'s scratch root is accepted', scratch, 'PROBE RAN'),
                              ('a row under the signing-key folder (~/.config/pdpp-conformance) is refused before any read list is built', keydir, 'refused'),
                              ('a row that reaches the signing-key folder through a link in the scratch root is refused', os.path.join(linkdir, 'signed', 'run', 'assessment.json'), 'refused'),
                              ('a row in another absolute place is refused', '/etc/x/run/assessment.json', 'refused')):
        wt(ctl, f'# rows\nS10\t{path}\tRUNID\t{"a" * 64}\t{"b" * 64}\t{"c" * 64}\n')
        r = sh('bash', os.path.join(gd, 'run.sh'), os.path.join(d, 'report.json'), sr, kd, sd, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, ADMIT_SUMMARY='1', HOME=home))
        out = next((l for l in r.stdout.splitlines() if l.startswith('PROBE ')), '')
        got = out if out else ('refused' if r.returncode == 66 and 'outside the run' in r.stderr else f'rc {r.returncode}: ' + ' '.join(r.stderr.split())[-120:])
        cells.append((f'R11-5: control rows: {label}', 'round11', want, got, ''))
    # P2: the interpreters come from the gate's answer: a preset that differs refuses
    wt(os.path.join(gd, 'admit.mts'), 'console.log("PROBE RAN");\n')
    wt(ctl, '# none\n')
    real_node, real_git = BIN['GATE_NODE'], BIN['GATE_GIT']
    for label, extra, want in (('a preset GATE_NODE that is the gate\'s own is accepted', {'GATE_NODE': real_node}, 'PROBE RAN'),
                               ('a preset GATE_NODE that differs from the gate\'s refuses', {'GATE_NODE': '/bin/false'}, 'refused'),
                               ('a preset GATE_GIT that differs from the gate\'s refuses', {'GATE_GIT': '/bin/false'}, 'refused')):
        r = sh('bash', os.path.join(gd, 'run.sh'), os.path.join(d, 'report.json'), sr, kd, sd, env=pj_env(d, repo, commit, tree, 'ok', log, V, CACHE, ADMIT_SUMMARY='1', HOME=home, **extra))
        out = next((l for l in r.stdout.splitlines() if l.startswith('PROBE ')), '')
        got = out if out else ('refused' if r.returncode == 66 or 'REFUSED' in r.stderr else f'rc {r.returncode}')
        cells.append((f'R11-5: interpreters: {label}', 'round11', want, got, ' '.join(r.stderr.split())[-100:]))
    # P2: the read lists name the files this launch loads, not the gate folder
    rl = open(os.path.join(HERE, 'run.sh')).read()
    pj = open(os.path.join(HERE, 'pagejoin.sh')).read()
    sr_text = open(os.path.join(HERE, 'static-rows-env.sh')).read()
    ok = ('"$GATE_DIR/admit.mts"' in rl and 'READ=("$GATE_DEPS" "$GATE_DIR"' not in rl and 'gate_node_perm "$DEPS" "$GATE_DIR"' not in pj and '"$GATE_DIR/join-group-packs.mts"' in pj
          and '"$SR_DIR/git-replay.mjs"' in sr_text and '"$SR_DIR"' not in sr_text.split('gate_node_perm', 1)[1].split('\n', 1)[0])
    cells.append(('R11-5: the gate folder and the static-rows folder are not on a read list: the files each launch loads are (source audit)', 'round11', 'files only', 'files only' if ok else 'a folder', ''))
    return cells


def round11_env_cells():
    cells = []
    d = os.path.join(FX, 'r11env')
    rm(d)
    os.makedirs(d)
    for v in ('HOME', 'TMPDIR', 'PATH', 'GIT_DIR', 'GIT_CONFIG_GLOBAL', 'NODE_OPTIONS', 'NODE_PATH', 'LANG', 'TSX_TSCONFIG_PATH'):
        wt(os.path.join(d, 't.json'), '{"x": "${%s}"}\n' % v)
        cmd = (f'source {shlex.quote(os.path.join(HERE, "node-env.sh"))}; GATE_TARGET_JSON={shlex.quote(d)}/t.json; GATE_NODE=/usr/bin/true; gate_node_env; echo "RC $?"')
        r = sh('bash', '-c', cmd, env=dict(os.environ, **BIN))
        cells.append((f'R11-9: a target file that names ${{{v}}} refuses', 'round11', 'RC 1', (r.stdout.strip().splitlines() or ['?'])[-1], r.stderr[-100:]))
    wt(os.path.join(d, 't.json'), '{"u": "${SOME_URL}", "t": "${SOME_TOKEN}"}\n')
    cmd = (f'source {shlex.quote(os.path.join(HERE, "node-env.sh"))}; GATE_TARGET_JSON={shlex.quote(d)}/t.json; GATE_NODE=/usr/bin/true; gate_node_env; '
           f'printf "%s\\n" "${{NODE_ENV[@]}}"; echo "TMP=$GATE_RUN_TMP"; gate_node_done')
    r = sh('bash', '-c', cmd, env=dict(os.environ, HOME='/caller/home', TMPDIR=os.path.join(FX, 'r11env'), PATH='/caller/bin:/usr/bin:/bin', GIT_DIR='/caller/git', **BIN))
    lines = [l for l in r.stdout.splitlines() if '=' in l and not l.startswith('TMP=')]
    names = [l.split('=', 1)[0] for l in lines]
    tmp = next((l[4:] for l in r.stdout.splitlines() if l.startswith('TMP=')), '')
    vals = dict(l.split('=', 1) for l in lines)
    ok = (len(names) == len(set(names)) and all(names.count(n) == 1 for n in ('HOME', 'TMPDIR', 'PATH', 'LANG')) and vals.get('HOME') == tmp + '/home'
          and vals.get('TMPDIR') == tmp + '/tmp' and vals.get('PATH') == '/usr/bin:/bin' and 'GIT_DIR' not in vals and 'SOME_URL' in vals and 'SOME_TOKEN' in vals)
    cells.append(('R11-9: the node process\'s environment has HOME, TMPDIR, PATH and LANG once each with the fresh values, no GIT_* of the caller, and the target\'s dummy settings once', 'round11',
                  'once, fresh', 'once, fresh' if ok else f'{lines}', ''))
    return cells


def round11_cells(kit, run, other):
    return (round11_same_subject_cells() + round11_binary_cells() + round11_git_once_cells(kit, run, other) + round11_scope_cells(kit, run, other) + round11_grammar_cells()
            + round11_book_cells() + round11_carries_cells() + round11_admit_cells() + round11_env_cells())


# ---- round 12 --------------------------------------------------------------------------------------------------------------

def _signed_world_with(kit, run, other, arts):
    """A right-column signed fixture whose pins (both shards), signed subject.json and assessments all carry ARTS."""
    fx = Fx(os.path.join(FX, 'cell'), kit, run, other)
    for i in range(2):
        wj(fx.f(PINSF, i), {'artifactSha256': list(arts), 'configSha256': CONF})
        fx.edit(fx.f(ASSESS, i), lambda a: a.update(subjectPinDigest=gate.subject_sha256(subject(arts))))
    sj = os.path.join(fx.p['SIGNED'], 'subject.json')
    st = os.stat(sj)
    wj(sj, subject(arts))
    os.utime(sj, (st.st_atime, st.st_mtime))   # the signed files are older than the run
    return fx


def _try(fx):
    try:
        return 'signed' if gate.resolve(fx.run, p=fx.p)['mode'] == 'signed' else 'unsigned', ''
    except gate.Refused as e:
        return 'refused', str(e)


def round12_cells(kit, run, other):
    cells = []
    got, why = _try(_signed_world_with(kit, run, other, PINS))
    cells.append(('R12-1: control: two 64-hex artifact entries on both sides sign', 'round12', 'signed', got, why[:120]))
    for label, arts in (('an empty artifact list on both sides', []), ('one entry', ['1' * 64]), ('three entries', ['1' * 64, '2' * 64, '3' * 64]),
                        ('a non-hex entry', ['z' * 64, '2' * 64]), ('an entry of the wrong length', ['1' * 63, '2' * 64])):
        got, why = _try(_signed_world_with(kit, run, other, arts))
        cells.append((f'R12-1: signed mode refuses {label}', 'round12', 'refused', got, why[:140]))
    a = gate.resolve(run, p=_signed_world_with(kit, run, other, PINS).p)
    b = gate.resolve(run, p=_signed_world_with(kit, run, other, PINS2).p)
    cells.append(('R12-1: a changed artifactSha256 changes the digest', 'round12', 'True', str(a['digest'] != b['digest']),
                  'not red at the old head: the shard pins hash already moved it'))
    # P2 d: NaN and Infinity are not JSON
    for lit in ('NaN', 'Infinity', '-Infinity'):
        try:
            gate._parse(('{"note": %s}' % lit).encode(), 'x.json')
            got = 'accepted'
        except gate.Refused:
            got = 'refused'
        cells.append((f'R12-d: {lit} in a signed or pins file is refused (node refuses it too)', 'round12', 'refused', got, ''))
    # P2 b: a script is no git or node
    d = os.path.join(FX, 'r12bin')
    rm(d)
    wt(os.path.join(d, 'git'), '#!/bin/sh\necho git version 2.0\n')
    os.chmod(os.path.join(d, 'git'), 0o755)
    gate.ELF_ONLY = True
    try:
        gate.binary('git', {'PATH': d})
        got = 'accepted'
    except gate.Refused as e:
        got = 'refused' if 'ELF' in str(e) else 'refused for another reason: ' + str(e)[:80]
    finally:
        gate.ELF_ONLY = False
    cells.append(('R12-b: a shebang script found as git is refused (its interpreter would be unbound)', 'round12', 'refused', got, ''))
    # P2 c: replace refs and grafts; replace objects off for every git the gate runs
    cells.append(('R12-c: the gate\'s git environment turns replace objects off', 'round12', '1', gate.CLEAN_ENV.get('GIT_NO_REPLACE_OBJECTS', ''), ''))
    cells.append(('R12-c: the wrappers\' git (gate_git) turns replace objects off', 'round12', 'True',
                  str('GIT_NO_REPLACE_OBJECTS=1' in open(os.path.join(HERE, 'node-env.sh')).read()), ''))
    for label, plant in (('a refs/replace entry', lambda r: sh('git', '-C', r, 'replace', 'HEAD', sh('git', '-C', r, 'rev-parse', 'HEAD').stdout.strip())),
                         ('a .git/info/grafts file', lambda r: wt(os.path.join(r, '.git', 'info', 'grafts'), 'x\n'))):
        r_ = os.path.join(FX, 'r12repo')
        rm(r_)
        wt(os.path.join(r_, 'conformance', 'gate', 'f'), 'x\n')
        _git_init(r_)
        if 'refs/replace' in label:
            h = sh('git', '-C', r_, 'rev-parse', 'HEAD').stdout.strip()
            c2 = sh('git', '-C', r_, '-c', 'user.name=f', '-c', 'user.email=f@i', 'commit-tree', '-m', 'other', f'{h}^{{tree}}').stdout.strip()
            sh('git', '-C', r_, 'replace', h, c2)
        else:
            plant(r_)
        try:
            gate.gate_repo(os.path.join(r_, 'conformance', 'gate'))
            got = 'accepted'
        except gate.Refused as e:
            got = 'refused' if 'grafts or refs/replace' in str(e) else 'refused for another reason: ' + str(e)[:80]
        cells.append((f'R12-c: a gate checkout with {label} is refused', 'round12', 'refused', got, ''))
    # P2 a: assessment.json is judged from the bytes hashed with the shard
    fx = _signed_world_with(kit, run, other, PINS)
    real, seen = gate._bytes, {}
    def twice(path, root=None):
        data = real(path, root)
        if path.endswith('/run/assessment.json'):
            if inspect.stack()[1].function == '_signed':   # the shard check read the true bytes and hashed them; the signed check is handed others
                return data.replace(b'{', b'{"x": 1, ', 1)
        return data
    gate._bytes = twice
    try:
        got, why = _try(fx)
    finally:
        gate._bytes = real
    cells.append(('R12-a: an assessment.json that changes between the shard check and the signed check refuses', 'round12', 'refused', got, why[:120]))
    return cells


# ---- round 13 --------------------------------------------------------------------------------------------------------------

def _perm_rc(reads=(), case=None):
    """gate_node_perm with READS (and GATE_CASE set to CASE after gate_node_env): its exit code and message."""
    d = os.path.join(FX, 'r13perm')
    rm(d)
    wt(os.path.join(d, 't.json'), '{}\n')
    rl = ' '.join(shlex.quote(r) for r in reads)
    setcase = f'GATE_CASE={shlex.quote(case)}; ' if case else ''
    cmd = (f'source {shlex.quote(os.path.join(HERE, "node-env.sh"))}; GATE_TARGET_JSON={shlex.quote(d)}/t.json; GATE_NODE=/usr/bin/true; gate_node_env || exit 91; '
           f'{setcase}gate_node_perm {rl}; rc=$?; gate_node_done; exit $rc')
    r = sh('bash', '-c', cmd, env=dict(os.environ, **BIN))
    return r.returncode, r.stderr.strip()[-120:]


def round13_cells():
    cells = []
    parent = os.path.dirname(HERE)
    link = os.path.join(FX, 'r13link')
    rm(link)
    os.makedirs(FX, exist_ok=True)
    os.symlink(parent, link)
    upper = os.path.join(os.path.dirname(HERE), os.path.basename(HERE).upper())
    for label, reads, case in (('a read grant that is the gate folder', [HERE], None), ('a read grant that is a parent of the gate folder', [parent], None),
                               ('a read grant that is the user\'s home (a parent)', [os.path.expanduser('~')], None),
                               ('GATE_CASE that is a parent of the gate folder', [], parent),
                               ('a symlink to a parent of the gate folder', [link], None),
                               ('the gate folder in an upper-cased spelling', [upper], None)):
        rc, msg = _perm_rc(reads, case)
        if 'upper-cased' in label and not os.path.exists(upper):
            pass   # on a case-sensitive file system the spelling names nothing and is not the folder: the lower-case comparison still refuses it
        cells.append((f'R13-1: gate_node_perm refuses {label} (66)', 'round13', '66', str(rc), msg))
    for n in ('join-group-packs.mts', 'page-observations.mts', 'package.json', 'admit.mts', 'isolated-controls.mts'):
        rc, msg = _perm_rc([os.path.join(HERE, n)])
        cells.append((f'R13-1: a read grant naming the file {n} inside the gate folder is allowed', 'round13', '0', str(rc), msg))
    return cells


def _launch_module():
    spec = importlib.util.spec_from_file_location('launch_table', os.path.join(HERE, 'launch_table.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def round10_cells(kit, run, other):
    return (round10_same_subject_cells() + round10_static_cells() + round10_node_cells() + round10_interpreter_cells(kit, run, other) + round10_folder_cells()
            + round10_scope_cells(kit, run, other) + round10_misc_cells(kit, run, other))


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
    only = args[args.index('--only') + 1].split(',') if '--only' in args else None   # mutation runs: only these cell groups (functions NAME_cells)
    if only:
        for name in only:
            fn = globals()[name + '_cells']
            cells += fn(kit, run, other) if len(inspect.signature(fn).parameters) == 3 else fn()
        ROWS_RUN = {}
    else:
        ROWS_RUN = ROWS
    for name, row in ROWS_RUN.items():
        for col in COLS:
            if col != 'right' and row.get(col) is None:
                cells.append((name, col, 'n/a', 'n/a', NA.get((name, col), 'no reason given')))
                continue
            expect = 'unsigned' if (name, col) in UNSIGNED else ('signed signedDir' if col == 'right' else 'refused')
            got, why = gate_cell(name, col, kit, run, other)
            cells.append((name, col, expect, got, why))
    if not only:
        cells += single_cells(kit, run, other) + audit_cells(kit, run, other) + heads_cell() + unit_cells()
        cells += control_cells() + consumer_cells() + admit_run_cell() + static_rows_cells() + pagejoin_cells(kit)
        cells += round2_cells(kit, run, other) + page_cells(kit, run, other) + env_cells() + admit_gate_cells() + source_audit_cells()
        cells += anchor_cells() + carries_cells(kit) + real_heads_cell(kit, run, other)
        cells += round9_cells(kit, run, other) + round9_probe_cells() + round9_admit_cells() + round10_cells(kit, run, other) + round11_cells(kit, run, other) + round12_cells(kit, run, other) + round13_cells()
    # Dot P2: the H3/H3b/NA rows are suite outcome tests, not signing-gate inputs; they are counted apart
    suite = suite_cells() if not only else []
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
