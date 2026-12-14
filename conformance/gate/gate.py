"""gate.py (n-controls2 12-12, driver gate method 06:01Z): THE one entry point every official consumer calls before it reads
a run: the page join (pagejoin.sh), the admit and the tally through it (admit/run.sh via admit-gate.sh; admit_write.py,
admit_run.py), and n-keeper's final-check.py. A consumer reads only what this returns, and stops when it refuses.

Threat model: the gate protects against accident, staleness, mixing and partial state (a wrong, missing, stale, voided, foreign
or half-written input, with an honest operator). It does not defend against an operator who forges files; see GUARANTEE.md.

resolve(RUN) checks, in order, and refuses (raises Refused; CLI exit 3) on the first that fails:
  run    RUN is a plain run name ending in an 8-digit MMDDHHMM start; V/RUN.nshards holds one integer N >= 1.
  shards the counted set is exactly V/RUN-s0 .. V/RUN-s(N-1), each a real dir (not a link), plus V/RUN-s99 when it
         exists and V/RUN.oneHourSlot exists (the one-hour slot pack quota-join.sh links in; N must then be at most 99).
         Any other V/RUN-sK dir is refused. A missing or voided shard voids the run; it is never skipped. The carried pack
         must carry this run's product and subject, and its source run and heads are recorded in the answer.
  files  every counted shard has measure.json (JSON, "void": false), product.txt, run/evidence/private/results.json (JSON)
         and run/assessment.json (JSON).
  run-of every counted shard is this run's: measure.group equals pipeline/cshard-RUN-I.txt (s99: equals RUN.oneHourSlot);
         measure.product equals product.txt; measure.startedAt lies in [run start, run start + 2 h] and measure.finishedAt in [startedAt, run start + 6 h]
         (s99 excepted: carried; the run start is the run name's MMDDHHMM in the year that puts it in that window);
         s0..s(N-1) agree on suite ref, kit head and the built packages tree.
  bound  every counted shard's results.json is its measure's: results.group equals measure.group; identity.targetVersion
         names the kit head; every case run's startedAt/finishedAt lies inside [measure.startedAt, measure.finishedAt];
         results.json and assessment.json were written no earlier than measure.startedAt. The assessment's cases that ran
         (outcome not "not-run") are a subset of results' cases. All counted shards share one assessment subject.id.
Inputs: every file the gate reads is a regular file, not a link, and inside the folder it belongs to. Paths hold no
whitespace. A malformed date, type or file is a clean refusal, never a crash.
Mode: lead/signed-at.txt non-blank -> "signed", and every check below must hold or the run is refused (no fall back to
unsigned once signing is confirmed). signed-at.txt absent or blank -> "unsigned" (no signed statements are read by anyone)
only when no signed folder exists at all; a signed folder beside a missing or blank signed-at.txt is a doubt about which
mode the operator means, so the run is refused (lead ruling 12-12 07:2xZ, Dot P2: no silent downgrade). To run unsigned,
move the signed folder away first.
  signed SIGNED is a real dir with statements.json, trust-root.json, subject.json (JSON); none changed after RUN started.
         signed-at.txt is one UTC stamp (YYYY-MM-DDTHH:MM:SSZ) before RUN's start; no signed file is newer than it (10 s slack).
  key    trust-root.json signers is a non-empty object whose every key equals the PUBLIC key file signing-key.pem.pub. The
         private key signing-key.pem is never opened, read, hashed or copied.
  void   no counted shard wrote run/statements-void.txt.
  digest every counted shard's run/assessment.json has the same 64-lowercase-hex subjectPinDigest, and it is the suite's
         subjectSha256 of SIGNED/subject.json (the digest the run computed from the subject it was given).
  stable (driver 06:29Z) lead/unstable-1212.tsv exists, its first line ("# noise floor ...") names this run's heads (the
         first 8 hex of the kit head, the suite ref and the PS commit, each as "kit X", "suite X", "PS X"), and it lists no
         rule (a data line other than the "rule" header). A missing file, or one written for other heads, refuses.
  pins   every counted shard has the same run/subject-pins.json, and the kit's `subject-pins.mjs --same-subject` (kit cache
         CACHE/kit-<head12>/.ok) exits 0 for it and SIGNED/subject.json. That cached script is not a link and its git
         blob equals `git -C PSR rev-parse <kit head>:conformance/scripts/subject-pins.mjs`.
Caches: the kit cache (CACHE/kit-<head12>/conformance) and the suite cache (CACHE/suite-<ref12>) are checked by git tree
hash against their commits (node_modules and .ok aside), not by a marker file. (resolve only; --heads runs before they exist.)
Test mode: PDPP_GATE_TEST_MODE=1 is the only way to override SIGNED, PUB, SIGNED_AT, UNSTABLE, PSR or PDPP; an override
without it refuses. A test run is answered with "testRun": true, and no consumer counts a test run.
Answer: resolve() returns "digest", the sha256 of one canonical statement of what was checked (run, mode, heads, every shard
dir with the hashes of its measure, product, results and assessment files, the carried pack's origin, the signed files and
key text, the noise-floor list, the cache tree hashes). verify(RUN, digest) recomputes it; a page the join writes carries
it (page_ok), and every consumer that counts a page or reads statements compares it at the moment it reads.
The counted product pins (artifactSha256 of run/subject-pins.json, isolated controls) are returned in both modes, or None
unless every counted shard records the same valid pair.

CLI: gate.py RUN            -> one JSON line on stdout, exit 0; refusal: reason on stderr, exit 3.
     gate.py RUN --env      -> the same as shell assignments GATE_* (shlex-quoted; the shard list as JSON), exit 0; refusal exit 3.
     gate.py RUN --verify DIGEST        -> exit 0 only when the answer's digest is DIGEST now.
     gate.py --verify-cache KIND SHA    -> exit 0 only when the kit or suite cache of SHA matches its commit.
     gate.py RUN --heads    -> the shard checks only (no statements read): "SUITE KIT" on stdout, for building caches.
"""
import calendar, hashlib, json, os, re, shlex, stat, subprocess, sys, time

GATE_DIR = os.path.dirname(os.path.abspath(__file__))
# Paths. PDPP_GATE_V, PDPP_GATE_PLAN and PDPP_GATE_CACHE are required (an unset one refuses). The other five come from fixed
# defaults; overriding any of them needs PDPP_GATE_TEST_MODE=1 and makes the answer a test run that no consumer counts.
_HOME = os.path.expanduser('~')
_REQUIRED = {'V': 'PDPP_GATE_V', 'PLAN': 'PDPP_GATE_PLAN', 'CACHE': 'PDPP_GATE_CACHE'}
_FIXED = {
    'SIGNED': ('PDPP_GATE_SIGNED', os.path.join(_HOME, '.config', 'pdpp-conformance', 'signed')),
    'PUB': ('PDPP_GATE_PUB', os.path.join(_HOME, '.config', 'pdpp-conformance', 'signing-key.pem.pub')),
    'SIGNED_AT': ('PDPP_GATE_SIGNED_AT', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'lead', 'signed-at.txt')),
    'UNSTABLE': ('PDPP_GATE_UNSTABLE', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'lead', 'unstable-1212.tsv')),
    'PSR': ('PDPP_GATE_PSR', os.path.dirname(os.path.dirname(GATE_DIR))),
    'PDPP': ('PDPP_GATE_PDPP', os.path.join(_HOME, 'code', 'pdpp')),
}
START_WINDOW = 2 * 3600    # a shard starts within 2 h of its run's start minute (real runs: at most 25 min)
FINISH_WINDOW = 6 * 3600   # and finishes within 6 h of it (real runs: at most 40 min)
SIGNED_AT_SLACK = 10       # seconds: a signed file may be written this long after the marker's second
RUN_NAME = re.compile(r'[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-(\d{8})')
HEX = re.compile(r'[0-9a-f]+')
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
TS = re.compile(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z')
PRODUCT = re.compile(r' ([0-9a-f]{40}) \(packages tree ([0-9a-f]{40})\)')
SIGNED_FILES = ('statements.json', 'trust-root.json', 'subject.json')
SUITE_PATHS = ('packages/conformance-suite', 'packages/reference-contract', 'packages/list-envelope', 'package.json', 'pnpm-lock.yaml')
SLOT = 99
CLEAN_ENV = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': _HOME, 'LANG': 'C'}


class Refused(Exception):
    pass


def _clean_path(name, v):
    if not os.path.isabs(v) or re.search(r'[\s\x00-\x1f]', v):
        raise Refused(f'gate path {name} is not absolute or holds whitespace: {v!r}')


def official(env=None):
    """The official path set. Refuses when a required one is unset, a path is relative or holds whitespace, or a fixed one
    is overridden outside PDPP_GATE_TEST_MODE=1 (then p['TEST'] is True)."""
    env = os.environ if env is None else env
    p = {}
    for key, name in _REQUIRED.items():
        if not env.get(name):
            raise Refused(f'{name} is not set (the {key} folder has no default)')
        p[key] = env[name]
    overridden = [name for name, _ in _FIXED.values() if env.get(name)]
    test = env.get('PDPP_GATE_TEST_MODE') == '1'
    if overridden and not test:
        raise Refused(f'{", ".join(overridden)} override the gate without PDPP_GATE_TEST_MODE=1: not counted, refused')
    for key, (name, default) in _FIXED.items():
        p[key] = env.get(name) or default
    p['TEST'] = test
    for key, v in p.items():
        if key != 'TEST':
            _clean_path(key, v)
    return p


def _ts(s, what='timestamp'):
    """Epoch seconds of a UTC stamp YYYY-MM-DDTHH:MM:SS[.fff]Z; anything else (or an impossible date) is a refusal."""
    m = TS.fullmatch(s) if isinstance(s, str) else None
    if not m:
        raise Refused(f'{what} is not a UTC stamp: {str(s)[:40]!r}')
    try:
        return calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')) + (float(m.group(2)) if m.group(2) else 0.0)
    except (ValueError, OverflowError):
        raise Refused(f'{what} is not a real date: {s!r}')


def _inside(path, root):
    r = os.path.realpath(root)
    return os.path.realpath(path).startswith(r + os.sep)


def _real_file(path, root=None):
    """A gate input is a regular file, not a link, and (with root) really inside root."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise Refused(f'{path}: unreadable ({e.__class__.__name__})')
    if not stat.S_ISREG(st.st_mode):
        raise Refused(f'{path}: not a regular file (a link or a folder)')
    if root is not None and not _inside(path, root):
        raise Refused(f'{path}: resolves outside {root}')


def _bytes(path, root=None):
    _real_file(path, root)
    try:
        with open(path, 'rb') as f:
            return f.read()
    except OSError as e:
        raise Refused(f'{path}: unreadable ({e.__class__.__name__})')


def _text(path, root=None):
    try:
        return _bytes(path, root).decode()
    except UnicodeDecodeError:
        raise Refused(f'{path}: not text')


def _json(path, root=None):
    try:
        return json.loads(_text(path, root))
    except (ValueError, RecursionError):
        raise Refused(f'{path}: not JSON')


def _sha(path, root=None):
    return hashlib.sha256(_bytes(path, root)).hexdigest()


def _lines(path):
    return sorted(l.strip() for l in _text(path).splitlines() if l.strip())


def _real_dir(path):
    if os.path.islink(path) or not os.path.isdir(path):
        raise Refused(f'{path}: missing, or a link, not a real dir')


def _shard_ids(p, run):
    raw = _text(os.path.join(p['V'], run + '.nshards')).strip()
    if not raw.isdigit() or int(raw) < 1:
        raise Refused(f'{run}.nshards does not hold one integer >= 1: {raw[:20]!r}')
    n = int(raw)
    # The one-hour slot pack is counted once quota-join.sh has linked it in (V/RUN-s99); until then the one-hour case is
    # simply not in this run. A V/RUN-s99 without V/RUN.oneHourSlot is refused below.
    slot = os.path.exists(os.path.join(p['V'], run + '.oneHourSlot')) and os.path.lexists(os.path.join(p['V'], f'{run}-s{SLOT}'))
    if slot and n > SLOT:
        raise Refused(f'{run}.nshards is {n}: with a carried one-hour pack at s{SLOT} the run may have at most {SLOT} shards')
    ids = list(range(n)) + ([SLOT] if slot else [])
    prefix = run + '-s'
    for name in os.listdir(p['V']):
        if name.startswith(prefix) and name[len(prefix):].isdigit() and int(name[len(prefix):]) not in ids:
            raise Refused(f'{name} is not in the counted set s0..s{n - 1}{" + s99" if slot else ""}')
    return ids, slot


def _run_start(start, ref):
    """Epoch of the run's start minute. The run name carries MMDDHHMM only; the year is the one (the shard's, or the one
    before it) that puts the start inside [ref - START_WINDOW, ref], ref being the shard's startedAt. Else refused."""
    ry = time.gmtime(ref).tm_year
    for year in (ry, ry - 1):
        try:
            t = calendar.timegm(time.strptime(f'{year}{start}', '%Y%m%d%H%M'))
        except ValueError:
            continue
        if 0 <= ref - t <= START_WINDOW:
            return t
    raise Refused(f'run start {start} is not within {START_WINDOW // 3600} h before the shard started (a stale, early or foreign pack)')


def _check_shard(p, run, i, start, carried):
    d = os.path.join(p['V'], f'{run}-s{i}')
    if carried:
        # the one-hour slot pack is a link quota-join.sh made to a pack measured in another slot; it must resolve to a real
        # pack dir inside V and carry exactly the one-hour slot's cases
        if not os.path.isdir(d):
            raise Refused(f'{d}: the one-hour slot link resolves to no pack dir')
        real = os.path.realpath(d)
        if os.path.dirname(real) != os.path.realpath(p['V']) or os.path.islink(real):
            raise Refused(f'{d}: the one-hour slot pack is not a pack dir in {p["V"]}')
    else:
        _real_dir(d)
    m = _json(os.path.join(d, 'measure.json'), d)
    if not isinstance(m, dict) or m.get('void') is not False:
        raise Refused(f'{d}/measure.json: not a measure record with "void": false')
    rpath, apath = os.path.join(d, 'run', 'evidence', 'private', 'results.json'), os.path.join(d, 'run', 'assessment.json')
    results, assessment = _json(rpath, d), _json(apath, d)
    product = _text(os.path.join(d, 'product.txt'), d).strip()
    if m.get('product') != product:
        raise Refused(f'{d}: measure.json product is not product.txt (another run\'s pack)')
    plan = (os.path.join(p['V'], run + '.oneHourSlot') if carried else os.path.join(p['PLAN'], f'cshard-{run}-{i}.txt'))
    group = m.get('group')
    if not isinstance(group, list) or sorted(str(g).strip() for g in group) != _lines(plan):
        raise Refused(f'{d}: measure.json group is not {os.path.basename(plan)} (another run\'s pack, or a case twice or missing)')
    started, finished = _ts(m.get('startedAt'), f'{d} startedAt'), _ts(m.get('finishedAt'), f'{d} finishedAt')
    if finished < started:
        raise Refused(f'{d}: measure.json finishes before it starts')
    if not carried:
        began = _run_start(start, started)
        if finished > began + FINISH_WINDOW:
            raise Refused(f'{d}: finished more than {FINISH_WINDOW // 3600} h after the run started (a rerun of an old run)')
    suite, kit = (m.get('suite') or {}).get('ref'), (m.get('kit') or {}).get('head')
    tree = PRODUCT.search(product)
    if not (isinstance(suite, str) and HEX40.fullmatch(suite) and isinstance(kit, str) and HEX40.fullmatch(kit) and tree):
        raise Refused(f'{d}: no 40-hex suite ref, kit head or built packages tree')
    _bound(d, m, results, assessment, kit, started, finished, rpath, apath)
    subject = assessment.get('subject') if isinstance(assessment, dict) else None
    # subject.version differs by the shard's role set; subject.id names the tested product and must be the same
    subject = subject.get('id') if isinstance(subject, dict) else None
    if not (isinstance(subject, str) and subject):
        raise Refused(f'{d}/run/assessment.json names no subject id')
    return {'dir': d, 'suite': suite, 'kit': kit, 'product': tree.groups(), 'started': started, 'subject': subject,
            'carried': carried, 'startedAt': m['startedAt'],
            'files': {'measure': _sha(os.path.join(d, 'measure.json'), d), 'product': _sha(os.path.join(d, 'product.txt'), d),
                      'results': _sha(rpath, d), 'assessment': _sha(apath, d)}}


def _bound(d, m, results, assessment, kit, started, finished, rpath, apath):
    """The shard's report and assessment are the ones this measure recorded (a copy from another run, another subject or
    an earlier try in the same dir refuses): results.group equals measure.group; results.identity.targetVersion names the
    kit head; every case run in results started and finished inside the measured window; every case the assessment
    reports as run is a case of results."""
    if not isinstance(results, dict) or not isinstance(results.get('group'), list) or \
            sorted(str(g).strip() for g in results['group']) != sorted(str(g).strip() for g in m['group']):
        raise Refused(f'{d}: results.json group is not measure.json group (another run\'s report)')
    ident = results.get('identity')
    if not (isinstance(ident, dict) and isinstance(ident.get('targetVersion'), str) and kit in ident['targetVersion']):
        raise Refused(f'{d}: results.json identity does not name kit head {kit[:12]} (another subject\'s report)')
    runs = results.get('runs')
    if not (isinstance(runs, list) and runs):
        raise Refused(f'{d}: results.json records no case run')
    for r in runs:
        a = _ts(r.get('startedAt') if isinstance(r, dict) else None, f'{d} case run startedAt')
        b = _ts(r.get('finishedAt'), f'{d} case run finishedAt')
        if not (a >= started and int(b) <= int(finished)):
            raise Refused(f'{d}: results.json has a case run outside the measured window (an earlier try\'s report)')
    for f in (rpath, apath):
        if os.path.getmtime(f) < started:
            raise Refused(f'{f} was written before this measure started (an earlier try\'s file)')
    cases = set()
    for f in results.get('family') or []:
        if not isinstance(f, dict):
            raise Refused(f'{d}: results.json has a family entry that is not an object')
        cases.add(f.get('caseId'))
        cases.update(x.get('caseId') for x in f.get('results') or [] if isinstance(x, dict))
    cases.update(l.get('caseId') for l in results.get('legacy') or [] if isinstance(l, dict))
    if not isinstance(assessment, dict):
        raise Refused(f'{d}/run/assessment.json is not an assessment')
    ran = {str(x.get('caseId', '')).split('@')[0] for b in ('required', 'should', 'may') for x in assessment.get(b) or []
           if isinstance(x, dict) and x.get('outcome') != 'not-run'}
    if ran - cases:
        raise Refused(f'{d}/run/assessment.json reports cases its results.json did not run (e.g. {sorted(ran - cases)[0]})')


def _counted(p, run):
    m = RUN_NAME.fullmatch(run or '')
    if not m:
        raise Refused(f'{run!r} is not a run name ending in -MMDDHHMM')
    start = m.group(1)
    ids, slot = _shard_ids(p, run)
    shards = [_check_shard(p, run, i, start, slot and i == SLOT) for i in ids]
    main = [s for s in shards if not s['carried']]
    for key in ('suite', 'kit', 'product', 'subject'):
        if len({repr(s[key]) for s in main}) != 1:
            raise Refused(f'the shards of {run} differ in {key}: {sorted({repr(s[key]) for s in main})}')
    for s in shards:
        if s['carried']:
            # the carried pack is another slot's measure: it must be of this product and subject, and says where it came from
            for key in ('product', 'subject'):
                if s[key] != main[0][key]:
                    raise Refused(f'the carried one-hour pack {s["dir"]} is of another {key} than the run')
            pack = os.path.basename(os.path.realpath(s['dir']))
            source = re.sub(r'-s\d+$', '', pack)
            if not RUN_NAME.fullmatch(source) or source == pack:
                raise Refused(f'the carried one-hour pack {pack} is not a pack of a named run (RUN-sK)')
            s['origin'] = {'pack': pack, 'sourceRun': source, 'suite': s['suite'], 'kit': s['kit'], 'startedAt': s['startedAt']}
    return shards, main[0], start


def _pins_text(d):
    path = os.path.join(d, 'run', 'subject-pins.json')
    pins = _json(path, d)
    return path, json.dumps(pins, sort_keys=True), pins


def _artifacts(shards):
    try:
        seen = {_pins_text(s['dir'])[1] for s in shards}
    except Refused:
        return None
    pins = json.loads(seen.pop()) if len(seen) == 1 else None
    pair = pins.get('artifactSha256') if isinstance(pins, dict) else None
    ok = isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) and HEX64.fullmatch(x) for x in pair)
    return pair if ok else None


def _signed_at(p):
    path = p['SIGNED_AT']
    if not os.path.lexists(path):
        return ''
    return _text(path).strip()


def _stable(p, head):
    path = p['UNSTABLE']
    if not os.path.lexists(path):
        raise Refused(f'{path} is missing: no noise floor for these heads')
    text = _text(path)
    lines = text.splitlines()
    words = (lines[0] if lines else '').split()
    for name, value in (('kit', head['kit']), ('suite', head['suite']), ('PS', head['product'][0])):
        if not any(a == name and 8 <= len(b) <= 40 and HEX.fullmatch(b) and value.startswith(b) for a, b in zip(words, words[1:])):
            raise Refused(f'{path} is not the noise floor of these heads ({name} {value[:8]} not a whole token on its first line)')
    rules = [l.split('\t')[0].strip() for l in lines[1:] if l.strip() and not l.startswith('#')]
    rules = [r for r in rules if r != 'rule']
    if rules:
        raise Refused(f'{path} lists {len(rules)} unstable rules for these heads (e.g. {rules[0]})')
    return hashlib.sha256(text.encode()).hexdigest()


def subject_sha256(subject):
    """The suite's subjectSha256 (report/attestation.ts): sha256 of canonical JSON of party, sorted artifactSha256 and
    configSha256. None when subject.json lacks a field."""
    # 12-14: the real signed subject.json carries party as {"id": "sha256:..."} (the suite's SubjectPins.party.id); the
    # fixtures carry a string. Both hash the way the suite's canonical() does (keys sorted at every level).
    party = subject.get('party') if isinstance(subject, dict) else None
    party_ok = isinstance(party, str) or (isinstance(party, dict) and isinstance(party.get('id'), str))
    if not (isinstance(subject, dict) and party_ok and isinstance(subject.get('configSha256'), str)
            and isinstance(subject.get('artifactSha256'), list) and all(isinstance(x, str) for x in subject['artifactSha256'])):
        return None
    o = {'party': subject['party'], 'artifactSha256': sorted(subject['artifactSha256']), 'configSha256': subject['configSha256']}
    return hashlib.sha256(json.dumps(o, separators=(',', ':'), sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _git(repo, *args):
    try:
        r = subprocess.run(['git', '-C', repo, *args], capture_output=True, text=True, timeout=60, env=CLEAN_ENV)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _blob_oid(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def _oid(path):
    """The git object id of a file or folder on disk (node_modules and .ok left out), as `git rev-parse COMMIT:path` gives it."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return _blob_oid(os.readlink(path).encode())
    if stat.S_ISREG(st.st_mode):
        with open(path, 'rb') as f:
            return _blob_oid(f.read())
    if not stat.S_ISDIR(st.st_mode):
        raise Refused(f'{path}: not a file, link or folder')
    entries = []
    for name in os.listdir(path):
        if name in ('node_modules', '.ok'):
            continue
        full = os.path.join(path, name)
        s = os.lstat(full)
        if stat.S_ISDIR(s.st_mode):
            sub = _oid(full)
            if sub != hashlib.sha1(b'tree 0\0').hexdigest():  # git keeps no empty folders
                entries.append((name.encode() + b'/', b'40000', name.encode(), sub))
        else:
            mode = b'120000' if stat.S_ISLNK(s.st_mode) else (b'100755' if s.st_mode & 0o111 else b'100644')
            entries.append((name.encode(), mode, name.encode(), _oid(full)))
    entries.sort(key=lambda e: e[0])
    body = b''.join(mode + b' ' + name + b'\0' + bytes.fromhex(oid) for _, mode, name, oid in entries)
    return hashlib.sha1(b'tree %d\0' % len(body) + body).hexdigest()


def verify_cache(p, kind, sha):
    """The kit cache (kind 'kit': conformance/ of the kit commit) or suite cache (kind 'suite': the five suite paths of
    the suite commit) on disk equals its commit by git object id. Returns its tree id."""
    if not HEX40.fullmatch(sha or ''):
        raise Refused(f'{kind} cache of {sha!r}: not a 40-hex commit')
    root = os.path.join(p['CACHE'], f'{kind}-{sha[:12]}')
    if not os.path.isfile(os.path.join(root, '.ok')):
        raise Refused(f'{root}: no cache (no .ok)')
    repo, paths = (p['PSR'], ('conformance',)) if kind == 'kit' else (p['PDPP'], SUITE_PATHS)
    want_top = {x.split('/')[0] for x in paths}
    have_top = set(os.listdir(root)) - {'.ok', 'node_modules'}
    if have_top != want_top or (kind == 'suite' and set(os.listdir(os.path.join(root, 'packages'))) - {'node_modules'}
                                != {x.split('/')[1] for x in paths if x.startswith('packages/')}):
        raise Refused(f'{root}: holds files the commit does not (or lacks some it has)')
    out = []
    for rel in paths:
        want = _git(repo, 'rev-parse', f'{sha}:{rel}')
        got = _oid(os.path.join(root, rel))
        if not want or want != got:
            raise Refused(f'{root}/{rel} is not {rel} of commit {sha[:12]} (stale or changed cache)')
        out.append(got)
    return hashlib.sha256(' '.join(out).encode()).hexdigest()


def _signed(p, run, shards, head, node, start, signed_at):
    stable = _stable(p, head)
    s = p['SIGNED']
    _real_dir(s)
    main = [sh for sh in shards if not sh['carried']]
    began = _run_start(start, min(sh['started'] for sh in main))
    at = _ts(signed_at, f'{p["SIGNED_AT"]}')
    if at >= began:
        raise Refused(f'{p["SIGNED_AT"]} ({signed_at}) is not before the run started: the statements were not signed first')
    raw = {}
    for f in SIGNED_FILES:
        path = os.path.join(s, f)
        raw[f] = _bytes(path, s)
        _json(path, s)
        if os.path.getmtime(path) >= began:
            raise Refused(f'{path} changed at or after the run started ({start}): not the statements the run carried')
        if os.path.getmtime(path) > at + SIGNED_AT_SLACK:
            raise Refused(f'{path} is newer than {p["SIGNED_AT"]} ({signed_at}): changed after signing was confirmed')
    pub = _text(p['PUB'])
    want = ''.join(pub.split())
    signers = _json(os.path.join(s, 'trust-root.json'), s)
    signers = signers.get('signers') if isinstance(signers, dict) else None
    if not want or not isinstance(signers, dict) or not signers or \
            any(not isinstance(k, str) or ''.join(k.split()) != want for k in signers.values()):
        raise Refused(f'{s}/trust-root.json does not name only the official public key (empty, throwaway or foreign key)')
    for sh in shards:
        if os.path.lexists(os.path.join(sh['dir'], 'run', 'statements-void.txt')):
            raise Refused(f'{sh["dir"]} wrote run/statements-void.txt: the run voided the signed statements')
    digests = set()
    for sh in shards:
        a = _json(os.path.join(sh['dir'], 'run', 'assessment.json'), sh['dir'])
        v = a.get('subjectPinDigest') if isinstance(a, dict) else None
        if not (isinstance(v, str) and HEX64.fullmatch(v)):
            raise Refused(f'{sh["dir"]}/run/assessment.json has no 64-hex subjectPinDigest')
        digests.add(v)
    if len(digests) != 1:
        raise Refused(f'the shards record {len(digests)} different subjectPinDigest values')
    want = subject_sha256(_json(os.path.join(s, 'subject.json'), s))
    if want != next(iter(digests)):
        raise Refused(f'subjectPinDigest {next(iter(digests))[:12]} is not the digest of {s}/subject.json ({(want or "none")[:12]})')
    pins = {_pins_text(sh['dir'])[1]: _pins_text(sh['dir'])[0] for sh in shards}
    if len(pins) != 1:
        raise Refused(f'the shards record {len(pins)} different subject pins')
    pins_path = next(iter(pins.values()))
    script = os.path.join(p['CACHE'], 'kit-' + head['kit'][:12], 'conformance', 'scripts', 'subject-pins.mjs')
    _real_file(script)
    try:
        r = subprocess.run([node, script, '--same-subject', pins_path, os.path.join(s, 'subject.json')],
                           capture_output=True, text=True, cwd='/', timeout=120, env=CLEAN_ENV)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f'subject-pins.mjs did not run: {e.__class__.__name__}')
    if r.returncode != 0:
        raise Refused(f'subject-pins.mjs --same-subject exit {r.returncode}: the signed subject is not this run\'s pins')
    material = hashlib.sha256(b'\0'.join([raw[f] for f in SIGNED_FILES] + [pub.encode(), signed_at.encode(), stable.encode()])).hexdigest()
    return {'signedDir': s, 'subjectPins': pins_path, 'subjectPinDigest': digests.pop(), 'signedMaterial': material}


def _canon(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':'))


def _resolve(run, p, node):
    shards, head, start = _counted(p, run)
    out = {'run': run, 'mode': 'unsigned', 'testRun': bool(p.get('TEST')), 'shards': [s['dir'] for s in shards],
           'suite': head['suite'], 'kit': head['kit'], 'psCommit': head['product'][0], 'psTree': head['product'][1],
           'kitConformance': os.path.join(p['CACHE'], 'kit-' + head['kit'][:12], 'conformance'),
           'signedDir': None, 'subjectPins': None, 'subjectPinDigest': None, 'signedMaterial': None,
           'artifactSha256': _artifacts(shards), 'carried': [s['origin'] for s in shards if s.get('origin')]}
    caches = [verify_cache(p, 'kit', head['kit']), verify_cache(p, 'suite', head['suite'])]
    signed_at = _signed_at(p)
    if signed_at:
        out.update(_signed(p, run, shards, head, node, start, signed_at), mode='signed')
    elif os.path.lexists(p['SIGNED']):
        # no switch, but signed material exists: not "unsigned" and not "signed". Nothing under it is opened.
        raise Refused(f'{p["SIGNED_AT"]} is absent or blank while {p["SIGNED"]} exists: the mode is in doubt (move the signed folder away to run unsigned)')
    # the one statement of what was checked; a page carries its digest and every consumer recomputes it
    out['shardsHash'] = hashlib.sha256(_canon(out['shards']).encode()).hexdigest()
    out['digest'] = hashlib.sha256(_canon({
        'run': run, 'mode': out['mode'], 'testRun': out['testRun'],
        'heads': [out['suite'], out['kit'], out['psCommit'], out['psTree']],
        'shards': [{'dir': s['dir'], 'carried': s['carried'], 'origin': s.get('origin'), **s['files']} for s in shards],
        'signedDir': out['signedDir'], 'signedMaterial': out['signedMaterial'], 'subjectPinDigest': out['subjectPinDigest'],
        'caches': caches}).encode()).hexdigest()
    return out


def _guard(fn, *a, **k):
    """Any failure to judge is a refusal: a malformed file or date must not escape as a crash a consumer reads as 'no answer'."""
    try:
        return fn(*a, **k)
    except Refused:
        raise
    except Exception as e:  # noqa: BLE001
        raise Refused(f'could not judge the run: {e.__class__.__name__}: {e}')


def heads(run, p=None):
    """The shard checks only (no cache, no statements): the heads a consumer builds its caches for."""
    def go():
        shards, head, _ = _counted(p or official(), run)
        return head['suite'], head['kit']
    return _guard(go)


def resolve(run, p=None, node='node'):
    return _guard(lambda: _resolve(run, p or official(), node))


def verify(run, digest, p=None, node='node'):
    """Re-judge the run now; Refused unless its answer still has this digest (nothing the answer covered has changed)."""
    g = resolve(run, p, node)
    if g['digest'] != digest:
        raise Refused(f'the gate answer for {run} changed since it was given ({digest[:12]} -> {g["digest"][:12]})')
    return g


def page_ok(path, g):
    """A page (public or private JSON) counts only when the join wrote it under this very gate answer: unmarked, scratch,
    test-run or another answer's pages are refused."""
    def go():
        mark = _json(path).get('gateAnswer')
        if not isinstance(mark, dict) or mark.get('scratch') is not False:
            raise Refused(f'{path}: not marked as an official join of this run (unmarked or scratch page)')
        if mark.get('run') != g['run'] or mark.get('digest') != g['digest']:
            raise Refused(f'{path}: was joined under another gate answer than the current one ({str(mark.get("digest"))[:12]} vs {g["digest"][:12]})')
    _guard(go)


def main(argv):
    usage = 'usage: gate.py RUN [--env|--heads|--verify DIGEST] | gate.py --verify-cache kit|suite SHA'
    try:
        if len(argv) == 3 and argv[0] == '--verify-cache' and argv[1] in ('kit', 'suite'):
            verify_cache(official(), argv[1], argv[2])
            return 0
        if not argv or argv[0].startswith('--') or len(argv) > 3 or (len(argv) == 2 and argv[1] not in ('--env', '--heads')) \
                or (len(argv) == 3 and argv[1] != '--verify'):
            print(usage, file=sys.stderr)
            return 2
        if argv[1:] == ['--heads']:
            print(*heads(argv[0]))
            return 0
        if len(argv) == 3:
            g = verify(argv[0], argv[2])
        else:
            g = resolve(argv[0])
    except Refused as e:
        print(f'gate: REFUSED {argv[0]}: {e}', file=sys.stderr)
        return 3
    except Exception as e:  # noqa: BLE001 - whatever else goes wrong is a refusal too, never a crash a consumer reads as no answer
        print(f'gate: REFUSED {argv[0]}: could not judge the run: {e.__class__.__name__}: {e}', file=sys.stderr)
        return 3
    print(f'gate: {argv[0]} {g["mode"]}, {len(g["shards"])} shards'
          + (f', signed dir {g["signedDir"]}' if g['signedDir'] else '') + (', TEST RUN: not countable' if g['testRun'] else ''), file=sys.stderr)
    if argv[1:] == ['--env']:
        for k, v in (('MODE', g['mode']), ('SHARDS_JSON', json.dumps(g['shards'])), ('SUITE', g['suite']), ('KIT', g['kit']),
                     ('PS_COMMIT', g['psCommit']), ('PS_TREE', g['psTree']), ('KIT_CONFORMANCE', g['kitConformance']),
                     ('SIGNED_DIR', g['signedDir'] or ''), ('SUBJECT_PINS', g['subjectPins'] or ''), ('DIGEST', g['digest']),
                     ('TEST', '1' if g['testRun'] else '')):
            print(f'GATE_{k}={shlex.quote(v)}')
    elif len(argv) == 1:
        print(json.dumps(g))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
