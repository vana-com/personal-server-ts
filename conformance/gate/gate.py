"""gate.py (n-controls2 12-12, driver gate method 06:01Z): THE one entry point every official consumer calls before it reads
a run: the page join (pagejoin.sh), the admit and the tally through it (admit/run.sh via admit-gate.sh; admit_write.py,
admit_run.py), and n-keeper's final-check.py. A consumer reads only what this returns, and stops when it refuses.

resolve(RUN) checks, in order, and refuses (raises Refused; CLI exit 3) on the first that fails:
  run    RUN is a plain run name ending in an 8-digit MMDDHHMM start; V/RUN.nshards holds one integer N >= 1.
  shards the counted set is exactly V/RUN-s0 .. V/RUN-s(N-1), each a real dir (not a link), plus V/RUN-s99 when it
         exists and V/RUN.oneHourSlot exists (the one-hour slot pack quota-join.sh links in). Any other V/RUN-sK dir is refused. A
         missing or voided shard voids the run; it is never skipped.
  files  every counted shard has measure.json (JSON, "void": false), product.txt, run/evidence/private/results.json (JSON)
         and run/assessment.json (JSON).
  run-of every counted shard is this run's: measure.group equals pipeline/cshard-RUN-I.txt (s99: equals RUN.oneHourSlot);
         measure.product equals product.txt; measure.startedAt is not before RUN's start minute (s99 excepted: carried);
         s0..s(N-1) agree on suite ref, kit head and the built packages tree.
  bound  every counted shard's results.json is its measure's: results.group equals measure.group; identity.targetVersion
         names the kit head; every case run's startedAt/finishedAt lies inside [measure.startedAt, measure.finishedAt];
         results.json and assessment.json were written no earlier than measure.startedAt. The assessment's cases that ran
         (outcome not "not-run") are a subset of results' cases. All counted shards share one assessment subject.id.
Mode: lead/signed-at.txt non-blank -> "signed", and every check below must hold or the run is refused (no fall back to
unsigned once signing is confirmed). signed-at.txt absent or blank -> "unsigned" (no signed statements are read by anyone)
only when no signed folder exists at all; a signed folder beside a missing or blank signed-at.txt is a doubt about which
mode the operator means, so the run is refused (lead ruling 12-12 07:2xZ, Dot P2: no silent downgrade). To run unsigned,
move the signed folder away first.
  signed SIGNED is a real dir with statements.json, trust-root.json, subject.json (JSON); none changed after RUN started.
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
The counted product pins (artifactSha256 of run/subject-pins.json, isolated controls) are returned in both modes, or None
unless every counted shard records the same valid pair.

CLI: gate.py RUN            -> one JSON line on stdout, exit 0; refusal: reason on stderr, exit 3.
     gate.py RUN --env      -> the same as shell assignments GATE_* (shlex-quoted), exit 0; refusal exit 3.
     gate.py RUN --heads    -> the shard checks only (no statements read): "SUITE KIT" on stdout, for building caches.
"""
import calendar, hashlib, json, os, re, shlex, subprocess, sys, time

GATE_DIR = os.path.dirname(os.path.abspath(__file__))
# The paths are parameters, not constants. PDPP_GATE_V, PDPP_GATE_PLAN and PDPP_GATE_CACHE have no default: an unset one
# refuses (a gate that guessed where the runs live could read the wrong folder). The rest default to the operator's
# standard places, and PSR to the kit checkout this file is in.
_HOME = os.path.expanduser('~')
_REQUIRED = {'V': 'PDPP_GATE_V', 'PLAN': 'PDPP_GATE_PLAN', 'CACHE': 'PDPP_GATE_CACHE'}
_DEFAULTED = {
    'SIGNED': ('PDPP_GATE_SIGNED', os.path.join(_HOME, '.config', 'pdpp-conformance', 'signed')),
    'PUB': ('PDPP_GATE_PUB', os.path.join(_HOME, '.config', 'pdpp-conformance', 'signing-key.pem.pub')),
    'SIGNED_AT': ('PDPP_GATE_SIGNED_AT', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'lead', 'signed-at.txt')),
    'UNSTABLE': ('PDPP_GATE_UNSTABLE', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'lead', 'unstable-1212.tsv')),
    'PSR': ('PDPP_GATE_PSR', os.path.dirname(os.path.dirname(GATE_DIR))),
}
RUN_NAME = re.compile(r'[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-(\d{8})')
HEX = re.compile(r'[0-9a-f]+')
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
PRODUCT = re.compile(r' ([0-9a-f]{40}) \(packages tree ([0-9a-f]{40})\)')
SIGNED_FILES = ('statements.json', 'trust-root.json', 'subject.json')
SLOT = 99


class Refused(Exception):
    pass


def official(env=None):
    """The official path set, from the environment. Refuses when a required one is unset or not absolute."""
    env = os.environ if env is None else env
    p = {}
    for key, name in _REQUIRED.items():
        v = env.get(name, '')
        if not v:
            raise Refused(f'{name} is not set (the {key} folder has no default)')
        p[key] = v
    for key, (name, default) in _DEFAULTED.items():
        p[key] = env.get(name) or default
    for key, v in p.items():
        if not os.path.isabs(v):
            raise Refused(f'gate path {key} is not absolute: {v!r}')
    return p


def _text(path):
    try:
        with open(path) as f:
            return f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f'{path}: unreadable ({e.__class__.__name__})')


def _json(path):
    try:
        return json.loads(_text(path))
    except (ValueError, RecursionError):
        raise Refused(f'{path}: not JSON')


def _lines(path):
    return {l.strip() for l in _text(path).splitlines() if l.strip()}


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
    ids = list(range(n)) + ([SLOT] if slot else [])
    prefix = run + '-s'
    for name in os.listdir(p['V']):
        if name.startswith(prefix) and name[len(prefix):].isdigit() and int(name[len(prefix):]) not in ids:
            raise Refused(f'{name} is not in the counted set s0..s{n - 1}{" + s99" if slot else ""}')
    return ids


def _stamp(ts):
    return calendar.timegm(time.strptime(ts, '%Y-%m-%dT%H:%M:%SZ'))


def _run_start(start, ref):
    """Epoch of the run's start minute. The run name carries MMDDHHMM only: the year is that of ref (a shard's startedAt, a
    UTC stamp), one year earlier when the run started in December and ref is in January (a run that crossed New Year)."""
    year = int(ref[:4]) - (1 if start[:2] == '12' and ref[5:7] == '01' else 0)
    return calendar.timegm(time.strptime(f'{year}{start}', '%Y%m%d%H%M'))


def _check_shard(p, run, i, start):
    d = os.path.join(p['V'], f'{run}-s{i}')
    if i == SLOT:
        # the one-hour slot pack is a link quota-join.sh made to a pack measured in another slot; it must resolve to a real
        # pack dir inside V and carry exactly the one-hour slot's cases
        if not os.path.isdir(d):
            raise Refused(f'{d}: the one-hour slot link resolves to no pack dir')
        real = os.path.realpath(d)
        if os.path.dirname(real) != os.path.realpath(p['V']) or os.path.islink(real):
            raise Refused(f'{d}: the one-hour slot pack is not a pack dir in {p["V"]}')
    else:
        _real_dir(d)
    m = _json(os.path.join(d, 'measure.json'))
    if not isinstance(m, dict) or m.get('void') is not False:
        raise Refused(f'{d}/measure.json: not a measure record with "void": false')
    results = _json(os.path.join(d, 'run', 'evidence', 'private', 'results.json'))
    assessment = _json(os.path.join(d, 'run', 'assessment.json'))
    product = _text(os.path.join(d, 'product.txt')).strip()
    if m.get('product') != product:
        raise Refused(f'{d}: measure.json product is not product.txt (another run\'s pack)')
    plan = (os.path.join(p['V'], run + '.oneHourSlot') if i == SLOT
            else os.path.join(p['PLAN'], f'cshard-{run}-{i}.txt'))
    group = m.get('group')
    if not isinstance(group, list) or {str(g).strip() for g in group} != _lines(plan):
        raise Refused(f'{d}: measure.json group is not {os.path.basename(plan)} (another run\'s pack)')
    started = m.get('startedAt')
    if not isinstance(started, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', started):
        raise Refused(f'{d}: measure.json has no startedAt')
    if i != SLOT and _stamp(started) < _run_start(start, started):
        raise Refused(f'{d}: started {started}, before the run started (a stale pack)')
    suite, kit = (m.get('suite') or {}).get('ref'), (m.get('kit') or {}).get('head')
    tree = PRODUCT.search(product)
    if not (isinstance(suite, str) and HEX40.fullmatch(suite) and isinstance(kit, str) and HEX40.fullmatch(kit) and tree):
        raise Refused(f'{d}: no 40-hex suite ref, kit head or built packages tree')
    _bound(d, m, results, assessment, kit)
    subject = assessment.get('subject') if isinstance(assessment, dict) else None
    # subject.version differs by the shard's role set; subject.id names the tested product and must be the same
    subject = subject.get('id') if isinstance(subject, dict) else None
    if not (isinstance(subject, str) and subject):
        raise Refused(f'{d}/run/assessment.json names no subject id')
    return {'dir': d, 'suite': suite, 'kit': kit, 'product': tree.groups(), 'started': started, 'subject': subject}


def _bound(d, m, results, assessment, kit):
    """The shard's report and assessment are the ones this measure recorded (a copy from another run, another subject or
    an earlier try in the same dir refuses): results.group equals measure.group; results.identity.targetVersion names the
    kit head; every case run in results started and finished inside the measured window; every case the assessment
    reports as run is a case of results."""
    if not isinstance(results, dict) or not isinstance(results.get('group'), list) or \
            {str(g).strip() for g in results['group']} != {str(g).strip() for g in m['group']}:
        raise Refused(f'{d}: results.json group is not measure.json group (another run\'s report)')
    ident = results.get('identity')
    if not (isinstance(ident, dict) and isinstance(ident.get('targetVersion'), str) and kit in ident['targetVersion']):
        raise Refused(f'{d}: results.json identity does not name kit head {kit[:12]} (another subject\'s report)')
    runs, finished = results.get('runs'), m.get('finishedAt')
    if not (isinstance(runs, list) and runs and isinstance(finished, str)):
        raise Refused(f'{d}: results.json records no case run, or measure.json no finishedAt')
    for r in runs:
        a, b = (r.get('startedAt'), r.get('finishedAt')) if isinstance(r, dict) else (None, None)
        if not (isinstance(a, str) and isinstance(b, str) and a >= m['startedAt'] and b[:19] <= finished[:19]):
            raise Refused(f'{d}: results.json has a case run outside the measured window (an earlier try\'s report)')
    t0 = calendar.timegm(time.strptime(m['startedAt'], '%Y-%m-%dT%H:%M:%SZ'))
    for f in (os.path.join(d, 'run', 'evidence', 'private', 'results.json'), os.path.join(d, 'run', 'assessment.json')):
        if os.path.getmtime(f) < t0:
            raise Refused(f'{f} was written before this measure started (an earlier try\'s file)')
    cases = set()
    for f in results.get('family') or []:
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
    shards = [_check_shard(p, run, i, start) for i in _shard_ids(p, run)]
    main = [s for s in shards if not s['dir'].endswith(f'-s{SLOT}')]
    for key in ('suite', 'kit', 'product', 'subject'):
        if len({repr(s[key]) for s in main}) != 1:
            raise Refused(f'the shards of {run} differ in {key}: {sorted({repr(s[key]) for s in main})}')
    return shards, main[0]


def _pins_text(d):
    path = os.path.join(d, 'run', 'subject-pins.json')
    pins = _json(path)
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
    try:
        with open(p['SIGNED_AT']) as f:
            return f.read().strip()
    except FileNotFoundError:
        return ''
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f'{p["SIGNED_AT"]}: unreadable ({e.__class__.__name__})')


def _stable(p, head):
    try:
        with open(p['UNSTABLE'], errors='replace') as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        raise Refused(f'{p["UNSTABLE"]} is missing: no noise floor for these heads')
    except OSError as e:
        raise Refused(f'{p["UNSTABLE"]}: unreadable ({e.__class__.__name__})')
    first = lines[0] if lines else ''
    words = first.split()
    for name, value in (('kit', head['kit']), ('suite', head['suite']), ('PS', head['product'][0])):
        if not any(a == name and b[:8] == value[:8] and HEX.fullmatch(b[:8] or 'x') for a, b in zip(words, words[1:])):
            raise Refused(f'{p["UNSTABLE"]} is not the noise floor of these heads ({name} {value[:8]} not on its first line)')
    rules = [l.split('\t')[0].strip() for l in lines[1:] if l.strip() and not l.startswith('#')]
    rules = [r for r in rules if r != 'rule']
    if rules:
        raise Refused(f'{p["UNSTABLE"]} lists {len(rules)} unstable rules for these heads (e.g. {rules[0]})')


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


def _signed(p, run, shards, head, node):
    _stable(p, head)
    s = p['SIGNED']
    _real_dir(s)
    start = RUN_NAME.fullmatch(run).group(1)
    began = _run_start(start, min(sh['started'] for sh in shards if not sh['dir'].endswith(f'-s{SLOT}')))
    for f in SIGNED_FILES:
        path = os.path.join(s, f)
        _json(path)
        if os.path.getmtime(path) >= began:
            raise Refused(f'{path} changed at or after the run started ({start}): not the statements the run carried')
    want = ''.join(_text(p['PUB']).split())
    signers = _json(os.path.join(s, 'trust-root.json'))
    signers = signers.get('signers') if isinstance(signers, dict) else None
    if not want or not isinstance(signers, dict) or not signers or \
            any(not isinstance(k, str) or ''.join(k.split()) != want for k in signers.values()):
        raise Refused(f'{s}/trust-root.json does not name only the official public key (empty, throwaway or foreign key)')
    for sh in shards:
        if os.path.lexists(os.path.join(sh['dir'], 'run', 'statements-void.txt')):
            raise Refused(f'{sh["dir"]} wrote run/statements-void.txt: the run voided the signed statements')
    digests = set()
    for sh in shards:
        a = _json(os.path.join(sh['dir'], 'run', 'assessment.json'))
        v = a.get('subjectPinDigest') if isinstance(a, dict) else None
        if not (isinstance(v, str) and HEX64.fullmatch(v)):
            raise Refused(f'{sh["dir"]}/run/assessment.json has no 64-hex subjectPinDigest')
        digests.add(v)
    if len(digests) != 1:
        raise Refused(f'the shards record {len(digests)} different subjectPinDigest values')
    want = subject_sha256(_json(os.path.join(s, 'subject.json')))
    if want != next(iter(digests)):
        raise Refused(f'subjectPinDigest {next(iter(digests))[:12]} is not the digest of {s}/subject.json ({(want or "none")[:12]})')
    pins = {_pins_text(sh['dir'])[1]: _pins_text(sh['dir'])[0] for sh in shards}
    if len(pins) != 1:
        raise Refused(f'the shards record {len(pins)} different subject pins')
    pins_path = next(iter(pins.values()))
    kd = os.path.join(p['CACHE'], 'kit-' + head['kit'][:12])
    script = os.path.join(kd, 'conformance', 'scripts', 'subject-pins.mjs')
    if not (os.path.exists(os.path.join(kd, '.ok')) and os.path.isfile(script) and not os.path.islink(script)):
        raise Refused(f'no kit cache {kd} with subject-pins.mjs')
    want_blob = _git(p['PSR'], 'rev-parse', head['kit'] + ':conformance/scripts/subject-pins.mjs')
    if not want_blob or _git(p['PSR'], 'hash-object', script) != want_blob:
        raise Refused(f'{script} is not the kit head\'s conformance/scripts/subject-pins.mjs')
    try:
        r = subprocess.run([node, script, '--same-subject', pins_path, os.path.join(s, 'subject.json')],
                           capture_output=True, text=True, cwd='/', timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f'subject-pins.mjs did not run: {e.__class__.__name__}')
    if r.returncode != 0:
        raise Refused(f'subject-pins.mjs --same-subject exit {r.returncode}: the signed subject is not this run\'s pins')
    return {'signedDir': s, 'subjectPins': pins_path, 'subjectPinDigest': digests.pop()}


def _git(repo, *args):
    try:
        r = subprocess.run(['git', '-C', repo, *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def heads(run, p=None):
    p = p or official()
    shards, head = _counted(p, run)
    return head['suite'], head['kit']


def resolve(run, p=None, node='node'):
    p = p or official()
    shards, head = _counted(p, run)
    out = {'run': run, 'mode': 'unsigned', 'shards': [s['dir'] for s in shards], 'suite': head['suite'], 'kit': head['kit'],
           'psCommit': head['product'][0], 'psTree': head['product'][1],
           'kitConformance': os.path.join(p['CACHE'], 'kit-' + head['kit'][:12], 'conformance'),
           'signedDir': None, 'subjectPins': None, 'subjectPinDigest': None, 'artifactSha256': _artifacts(shards)}
    if _signed_at(p):
        out.update(_signed(p, run, shards, head, node), mode='signed')
    elif os.path.lexists(p['SIGNED']):
        # no switch, but signed material exists: not "unsigned" and not "signed". Nothing under it is opened.
        raise Refused(f'{p["SIGNED_AT"]} is absent or blank while {p["SIGNED"]} exists: the mode is in doubt (move the signed folder away to run unsigned)')
    return out


def main(argv):
    if not argv or len(argv) > 2 or (len(argv) == 2 and argv[1] not in ('--env', '--heads')):
        print('usage: gate.py RUN [--env|--heads]', file=sys.stderr)
        return 2
    try:
        if argv[1:] == ['--heads']:
            print(*heads(argv[0]))
            return 0
        g = resolve(argv[0])
    except Refused as e:
        print(f'gate: REFUSED {argv[0]}: {e}', file=sys.stderr)
        return 3
    except Exception as e:  # any unforeseen error refuses too; the run is not read
        print(f'gate: REFUSED {argv[0]}: {e.__class__.__name__}: {e}', file=sys.stderr)
        return 3
    print(f'gate: {argv[0]} {g["mode"]}, {len(g["shards"])} shards'
          + (f', signed dir {g["signedDir"]}' if g['signedDir'] else ''), file=sys.stderr)
    if argv[1:] == ['--env']:
        for k, v in (('MODE', g['mode']), ('SHARDS', ' '.join(g['shards'])), ('SUITE', g['suite']), ('KIT', g['kit']),
                     ('PS_COMMIT', g['psCommit']), ('PS_TREE', g['psTree']), ('KIT_CONFORMANCE', g['kitConformance']),
                     ('SIGNED_DIR', g['signedDir'] or ''), ('SUBJECT_PINS', g['subjectPins'] or '')):
            print(f'GATE_{k}={shlex.quote(v)}')
    else:
        print(json.dumps(g))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
