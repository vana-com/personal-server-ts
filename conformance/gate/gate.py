"""gate.py (n-controls2 12-12, driver gate method 06:01Z): THE one entry point every official consumer calls before it reads
a run: the page join (pagejoin.sh), the admit and the tally through it (admit/run.sh via admit-gate.sh; admit_write.py,
admit_run.py). A consumer reads only what this returns, and stops when it refuses.

Threat model: the gate protects against accident, staleness, mixing and partial state (a wrong, missing, stale, voided, foreign
or half-written input, with an honest operator). It does not defend against an operator who forges files; see GUARANTEE.md.

resolve(RUN) checks, in order, and refuses (raises Refused; CLI exit 3) on the first that fails:
  run    RUN is a plain run name ending in an 8-digit MMDDHHMM start; V/RUN.nshards holds one integer N >= 1.
  shards the counted set is exactly V/RUN-s0 .. V/RUN-s(N-1), each a real dir (not a link), plus V/RUN-s99 when it
         exists and V/RUN.oneHourSlot exists (the one-hour slot pack quota-join.sh links in; N must then be at most 99).
         Any other V/RUN-sK dir is refused. A missing or voided shard voids the run; it is never skipped. The carried pack
         must carry this run's product and subject, not be one of the run's own shards, have been measured within CARRY_WINDOW
         (3 days) before the run, and be at the run's suite and kit commits, or at ones that differ by no file of CARRY_FROZEN (the
         suite's carry rule for the one-hour case); its origin (pack, heads, start) is recorded in the answer.
  files  every counted shard has measure.json (JSON, "void": false), product.txt, run/evidence/private/results.json (JSON)
         and run/assessment.json (JSON).
  run-of every counted shard is this run's: measure.group equals pipeline/cshard-RUN-I.txt (s99: equals RUN.oneHourSlot);
         measure.product equals product.txt; measure.startedAt lies in [run start, run start + 2 h] and measure.finishedAt in [startedAt, run start + 6 h]
         (s99 excepted: carried; the run start is the run name's MMDDHHMM in the year that puts it in that window);
         s0..s(N-1) agree on suite ref, kit head and the built packages tree.
  bound  every counted shard's results.json is its measure's: results.group equals measure.group; identity.targetVersion
         names the kit head; every case run's startedAt/finishedAt lies inside [measure.startedAt, measure.finishedAt];
         results.json and assessment.json were written no earlier than measure.startedAt. The assessment's cases that ran
         (outcome not "not-run") are a non-empty subset of results' cases. All counted shards share one assessment subject.id.
         product.txt is one line, a full match of the product format.
Inputs: every file the gate reads is a regular file, not a link, and inside the folder it belongs to. Paths hold no
whitespace. A malformed date, type or file is a clean refusal, never a crash.
Mode: lead/signed-at.txt non-blank -> "signed", and every check below must hold or the run is refused (no fall back to
unsigned once signing is confirmed). signed-at.txt absent or blank -> "unsigned" (no signed statements are read by anyone)
only when no signed folder exists at all; a signed folder beside a missing or blank signed-at.txt is a doubt about which
mode the operator means, so the run is refused (lead ruling 12-12 07:2xZ, Dot P2: no silent downgrade). To run unsigned,
move the signed folder away first.
  signed SIGNED is a real dir with statements.json, trust-root.json, subject.json and, when present, revocations.json (JSON, the
         same rules; the join and the admission both apply it); none changed after RUN started.
         signed-at.txt is one UTC stamp (YYYY-MM-DDTHH:MM:SSZ) before RUN's start; no signed file is newer than it (10 s slack).
  key    trust-root.json signers is a non-empty object whose every key equals the PUBLIC key file signing-key.pem.pub. The
         private key signing-key.pem is never opened, read, hashed or copied.
  void   no counted shard wrote run/statements-void.txt.
  digest every counted shard's run/assessment.json has the same 64-lowercase-hex subjectPinDigest, and it is the suite's
         subjectSha256 of SIGNED/subject.json (the digest the run computed from the subject it was given).
  stable (driver 06:29Z) lead/unstable-1212.tsv exists, its first line ("# noise floor ...") names this run's heads (the
         first 8 hex of the kit head, the suite ref and the PS commit, each as "kit X", "suite X", "PS X"), and it lists no
         rule (a data line other than the "rule" header). A missing file, or one written for other heads, refuses.
  pins   every counted shard has the same run/subject-pins.json, and it names the same artifacts and configuration as
         SIGNED/subject.json (same_subject, here in Python: round 10 removed the node launch of the kit's subject-pins.mjs).
Caches: the kit cache (CACHE/kit-<head12>/conformance) and the suite cache (CACHE/suite-<ref12>) are checked by git tree
hash against their commits (.ok aside), not by a marker file; their node_modules are exactly the links the page join makes,
into the gate's deps tree (DEPS) or this run's suite cache. The deps tree and the tsx loader in it are named by the gate and
bound by a digest of every path, link target and file of the tree, which must equal the digest committed with the path (DEPS_DIGEST).
(resolve only; --heads runs before the caches exist.)
Test mode: PDPP_GATE_TEST_MODE=1 is the only way to override SIGNED, PUB, SIGNED_AT, UNSTABLE, PSR, PDPP or DEPS, or to run
with a $HOME other than the passwd entry's (the fixed anchors are under the passwd home); an override without it refuses. A test run is answered with "testRun": true, and no consumer counts a test run.
Answer: resolve() returns "digest", the sha256 of one canonical statement of what was checked (run, mode, heads, every shard
dir with the hashes of its measure, product, plan, pins, report, results and assessment files, the carried pack's origin, the
signed files incl. revocations and key text, the noise-floor list, the cache tree hashes, the deps digest and the hash of every
script of this folder). Only a signed answer that is no test run is "countable"; an unsigned run is a rehearsal. verify(RUN, digest) recomputes it; a page the join writes carries
it (page_ok), and every consumer that counts a page or reads statements compares it at the moment it reads.
The counted product pins (artifactSha256 of run/subject-pins.json, isolated controls) are returned in both modes, or None
unless every counted shard records the same valid pair.

CLI: gate.py RUN            -> one JSON line on stdout, exit 0; refusal: reason on stderr, exit 3.
     gate.py RUN --env      -> the same as shell assignments GATE_* (shlex-quoted; the shard list as JSON), exit 0; refusal exit 3.
     gate.py RUN --verify DIGEST        -> exit 0 only when the answer's digest is DIGEST now.
     gate.py --verify-cache KIND SHA    -> exit 0 only when the kit or suite cache of SHA matches its commit.
     gate.py RUN --heads    -> the shard checks only (no statements read): "SUITE KIT PDPP PSR CACHE DEPS TEST GIT" on stdout, for building caches (GIT: the git the gate resolved).
     gate.py --carries kit|suite THEN NOW -> exit 0 only when a result measured at THEN still counts at NOW under the carry rule.
     gate.py --deps-digest SUITE -> the deps digest of the gate's deps tree at that suite commit (one line), or the refusal; reads nothing else.
"""
import calendar, hashlib, json, os, pwd, re, shlex, stat, subprocess, sys, time

GATE_DIR = os.path.dirname(os.path.realpath(__file__))   # the real folder: a link to the gate must not move PSR
# Paths. PDPP_GATE_V, PDPP_GATE_PLAN and PDPP_GATE_CACHE are required (an unset one refuses). The other five come from fixed
# defaults; overriding any of them needs PDPP_GATE_TEST_MODE=1 and makes the answer a test run that no consumer counts.
_HOME = pwd.getpwuid(os.getuid()).pw_dir   # the passwd entry, never $HOME: a moved $HOME must not move a trust anchor
_REQUIRED = {'V': 'PDPP_GATE_V', 'PLAN': 'PDPP_GATE_PLAN', 'CACHE': 'PDPP_GATE_CACHE'}
_FIXED = {
    'SIGNED': ('PDPP_GATE_SIGNED', os.path.join(_HOME, '.config', 'pdpp-conformance', 'signed')),
    'PUB': ('PDPP_GATE_PUB', os.path.join(_HOME, '.config', 'pdpp-conformance', 'signing-key.pem.pub')),
    'SIGNED_AT': ('PDPP_GATE_SIGNED_AT', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'lead', 'signed-at.txt')),
    'UNSTABLE': ('PDPP_GATE_UNSTABLE', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'lead', 'unstable-1212.tsv')),
    'PSR': ('PDPP_GATE_PSR', os.path.dirname(os.path.dirname(GATE_DIR))),
    'PDPP': ('PDPP_GATE_PDPP', os.path.join(_HOME, 'code', 'pdpp')),
    # the suite's node_modules (a pnpm hardlink clone) and the tsx loader inside it: code that runs in the join and the admission
    'DEPS': ('PDPP_GATE_DEPS', os.path.join(_HOME, '.local', 'state', 'pdpp-conformance', 'pagejoin-deps-r7')),
}
# round 9 (P2-1): the digest of the deps tree above, as `gate.py --deps-digest SUITE` prints it, committed together with the path.
# A tree that differs from it (a rebuild, a half-finished update, one changed file) refuses, so "named by its digest" is a
# comparison. The tree is rebuilt only by build-deps-tree.sh, and the new digest goes into the commit that points at it. A test
# run may name another expected digest (PDPP_GATE_DEPS_DIGEST) or none; such an answer is no countable result.
DEPS_DIGEST = 'b981042845a9890d1ecf754422886b264fc8f51d401ef20362ba890cc6d1ec7d'
# round 10 (P2-4): the node the deny-by-default experiment ran on (v26.14.0, GUARANTEE.md "Deny by default"). A node of another
# major.minor is refused: its permission model and resolution rules are not what was tested. gate.py records path, version and
# sha256 of node, python3 and git in the answer.
NODE_PIN = (26, 14)
START_WINDOW = 2 * 3600    # a shard starts within 2 h of its run's start minute (real runs: at most 25 min)
FINISH_WINDOW = 6 * 3600   # and finishes within 6 h of it (real runs: at most 40 min)
SIGNED_AT_SLACK = 10       # seconds: a signed file may be written this long after the marker's second
CARRY_WINDOW = 3 * 24 * 3600   # a carried one-hour pack was measured at most this long before the run's start minute
# The suite's own carry rule for the one-hour case (7.21-21b): a pack measured at other heads still carries when the change
# between its heads and the run's touches none of these files (the frozen list the lead keeps in LONGTEST-FROZEN.txt, which
# longtest-carries.sh reads). suite = paths in the pdpp repo, kit = paths in the personal-server-ts repo.
CARRY_FROZEN = {
    'suite': ('packages/conformance-suite/src/tests/owner-lifecycle-authority.ts', 'packages/conformance-suite/src/harness/',
              'packages/conformance-suite/src/cli/', 'packages/conformance-suite/src/tests/authorization-family-grants.ts'),
    'kit': ('conformance/src/vana-ps-lifecycle.ts', 'conformance/src/vana-ps-disposable.ts', 'conformance/src/vana-ps-clock-process.ts',
            'conformance/src/vana-ps-local-lifetime.ts', 'conformance/run.sh', 'conformance/measure.sh', 'conformance/scripts/vana-target.sh',
            'conformance/src/vana-personal-server.ts', 'conformance/src/vana-ps-inapplicable.ts'),
}
RUN_NAME = re.compile(r'[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-(\d{8})')
HEX = re.compile(r'[0-9a-f]+')
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
TS = re.compile(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z')
PRODUCT = re.compile(r'product: PS (?:\S+ )?([0-9a-f]{40}) \(packages tree ([0-9a-f]{40})\)(?:; kit ([0-9a-f]{40}))?(?:; suite ([0-9a-f]{40}))?')
SIGNED_FILES = ('statements.json', 'trust-root.json', 'subject.json')
OPTIONAL_SIGNED = ('revocations.json',)   # read by the join and the admission when present: same rules, bound in the digest
SUITE_PATHS = ('packages/conformance-suite', 'packages/reference-contract', 'packages/list-envelope', 'package.json', 'pnpm-lock.yaml')
SLOT = 99
# round 11: what a git the gate runs gets: no GIT_* from the caller (GIT_DIR, GIT_EXEC_PATH, GIT_CONFIG_*), a fixed PATH, and no global
# or system configuration
CLEAN_ENV = {'PATH': '/usr/bin:/bin', 'HOME': _HOME, 'LANG': 'C', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
             'GIT_NO_REPLACE_OBJECTS': '1'}   # round 12: refs/replace cannot change what a rev-parse or show answers


class Refused(Exception):
    pass


def _clean_path(name, v):
    if not os.path.isabs(v) or re.search(r'[\s\x00-\x1f]', v):
        raise Refused(f'gate path {name} is not absolute or holds whitespace: {v!r}')


def carries(p, kind, then, now):
    """True when a result measured at head THEN still counts at head NOW under the suite's carry rule: the same head, or no frozen
    file changed between them. Anything else (an unknown head, git cannot compare them) is False."""
    if kind not in CARRY_FROZEN or not (HEX40.fullmatch(then or '') and HEX40.fullmatch(now or '')):
        return False
    if then == now:
        return True
    return carry_touched(p['PDPP'] if kind == 'suite' else p['PSR'], kind, then, now) == []


def official(env=None, required=True):
    """The official path set. Refuses when a required one is unset, a path is relative or holds whitespace, or a fixed one
    is overridden outside PDPP_GATE_TEST_MODE=1 (then p['TEST'] is True)."""
    env = os.environ if env is None else env
    p = {}
    for key, name in _REQUIRED.items():
        if not env.get(name):
            if required:
                raise Refused(f'{name} is not set (the {key} folder has no default)')
            continue
        p[key] = env[name]
    overridden = [name for name, _ in _FIXED.values() if env.get(name)]
    if env.get('PDPP_GATE_DEPS_DIGEST') is not None:
        overridden.append('PDPP_GATE_DEPS_DIGEST')
    if env.get('HOME') and os.path.realpath(env['HOME']) != os.path.realpath(_HOME):
        overridden.append(f'HOME={env["HOME"]} (the passwd entry says {_HOME})')
    test = env.get('PDPP_GATE_TEST_MODE') == '1'
    if overridden and not test:
        raise Refused(f'{", ".join(overridden)} override the gate without PDPP_GATE_TEST_MODE=1: not counted, refused')
    for key, (name, default) in _FIXED.items():
        p[key] = env.get(name) or default
    p['TEST'] = test
    p['DEPS_DIGEST'] = (env.get('PDPP_GATE_DEPS_DIGEST') or None) if test else DEPS_DIGEST
    for key in _FIXED:   # a link in the path of a trust anchor, repo or deps tree would move it unseen: refused, test mode or not
        if os.path.realpath(p[key]) != os.path.normpath(p[key]):
            raise Refused(f'{key} {p[key]} has a link in its path (it resolves to {os.path.realpath(p[key])})')
    for key, v in p.items():
        if key not in ('TEST', 'DEPS_DIGEST'):
            _clean_path(key, v)
    for key in _REQUIRED:   # the run, plan and cache folders are compared by their physical paths everywhere
        if key in p:
            p[key] = os.path.realpath(p[key])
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


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError('a key appears twice')
    return dict(pairs)


def _no_constant(name):
    raise ValueError(f'{name} is not JSON')


def _parse(data, path):
    """JSON from bytes already read (round 11: a file is read once, and the bytes that are hashed are the bytes that are parsed). A
    key that appears twice refuses: json.loads would keep the last and drop the first without a word."""
    try:
        return json.loads(data.decode(), object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant)
    except (ValueError, RecursionError, UnicodeDecodeError):
        raise Refused(f'{path}: not JSON (or a key appears twice)')


def _json(path, root=None):
    return _parse(_bytes(path, root), path)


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
        if name.startswith(prefix) and name[len(prefix):].isdigit() and (name != f'{prefix}{int(name[len(prefix):])}' or int(name[len(prefix):]) not in ids):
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
    tree = PRODUCT.fullmatch(product)
    if not (isinstance(suite, str) and HEX40.fullmatch(suite) and isinstance(kit, str) and HEX40.fullmatch(kit) and tree):
        raise Refused(f'{d}: no 40-hex suite ref, kit head or built packages tree')
    if (tree.group(3) not in (None, kit)) or (tree.group(4) not in (None, suite)):
        raise Refused(f'{d}: product.txt names another kit or suite than measure.json ({kit[:12]}, {suite[:12]})')
    _bound(d, m, results, assessment, kit, started, finished, rpath, apath)
    subject = assessment.get('subject') if isinstance(assessment, dict) else None
    # subject.version differs by the shard's role set; subject.id names the tested product and must be the same
    subject = subject.get('id') if isinstance(subject, dict) else None
    if not (isinstance(subject, str) and subject):
        raise Refused(f'{d}/run/assessment.json names no subject id')
    # every file a consumer reads for this shard is in the answer: the plan file, the pins, the report the join merges from
    optional = {n: _sha(os.path.join(d, 'run', n), d) if os.path.lexists(os.path.join(d, 'run', n)) else None for n in ('subject-pins.json', 'report.json')}
    return {'dir': d, 'suite': suite, 'kit': kit, 'product': tree.groups()[:2], 'started': started, 'finished': finished, 'subject': subject,
            'carried': carried, 'startedAt': m['startedAt'],
            'files': {'measure': _sha(os.path.join(d, 'measure.json'), d), 'product': _sha(os.path.join(d, 'product.txt'), d),
                      'results': _sha(rpath, d), 'assessment': _sha(apath, d), 'plan': _sha(plan, os.path.dirname(plan)),
                      'pins': optional['subject-pins.json'], 'report': optional['report.json']}}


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
        if not (a >= started and b >= a and int(b) <= int(finished)):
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
    if not ran:
        raise Refused(f'{d}/run/assessment.json has no case that ran (empty, or every case not run): nothing to count')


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
    began = _run_start(start, min(s['started'] for s in main))
    for s in shards:
        if s['carried']:
            _check_carried(p, run, s, main, began)
    return shards, main[0], start


def _frozen(kind, name):
    return any(name == f or (f.endswith('/') and name.startswith(f)) for f in CARRY_FROZEN[kind])


def carry_touched(repo, kind, then, now):
    """The frozen files that changed between two heads (a rename counts under both names), or None when git cannot compare them."""
    names = _git(repo, 'diff', '--no-renames', '--name-only', then, now, *(['--', 'conformance/'] if kind == 'kit' else []))
    return None if names is None else [n for n in names.splitlines() if _frozen(kind, n)]


def _check_carried(p, run, s, main, began):
    """The one-hour pack carried into this run (V/RUN-s99, measured in another slot): of this product and subject, not one of the
    run's own shards, measured within CARRY_WINDOW before the run, and at the run's heads or at heads the suite's carry rule
    (CARRY_FROZEN: no frozen file changed between them) lets it carry. Its origin is recorded in the answer."""
    for key in ('product', 'subject'):
        if s[key] != main[0][key]:
            raise Refused(f'the carried one-hour pack {s["dir"]} is of another {key} than the run')
    real = os.path.realpath(s['dir'])
    pack = os.path.basename(real)
    if real in {os.path.realpath(m['dir']) for m in main} or re.fullmatch(re.escape(run) + r'-s\d+', pack):
        raise Refused(f'the carried one-hour pack {pack} is a shard of this run: it would be counted twice')
    if s['started'] < began - CARRY_WINDOW or s['started'] > began or s['finished'] > began + FINISH_WINDOW:
        raise Refused(f'the carried one-hour pack {pack} was not measured within {CARRY_WINDOW // 3600} h before the run started ({s["startedAt"]})')
    for kind, repo, then, now in (('suite', p['PDPP'], s['suite'], main[0]['suite']), ('kit', p['PSR'], s['kit'], main[0]['kit'])):
        if then == now:
            continue
        touched = carry_touched(repo, kind, then, now)
        if touched is None:
            raise Refused(f'the carried one-hour pack is at {kind} {then[:12]}, the run at {now[:12]}: the two cannot be compared in {repo}')
        if touched:
            raise Refused(f'the carried one-hour pack is at {kind} {then[:12]}, the run at {now[:12]}: a file the one-hour case loads changed ({touched[0]})')
    s['origin'] = {'pack': pack, 'suite': s['suite'], 'kit': s['kit'], 'startedAt': s['startedAt']}


def _pins_text(d):
    path = os.path.join(d, 'run', 'subject-pins.json')
    data = _bytes(path, d)
    pins = _parse(data, path)
    return path, json.dumps(pins, sort_keys=True), pins, hashlib.sha256(data).hexdigest()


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


def _which(name, path):
    """The real path of the first executable file called NAME in the PATH folders (links followed), or None."""
    for d in path.split(os.pathsep):
        f = os.path.join(d or '.', name)
        if os.path.isfile(f) and os.access(f, os.X_OK):
            return os.path.realpath(f)
    return None


def _binary_sha(path):
    """The sha256 of the file, read now (round 11: no cache keyed on size and time; and binary() hashes BEFORE it runs the file)."""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _version_of(path, *args):
    """What a binary says its version is, run once with an empty environment from / (nothing is loaded; --version only)."""
    try:
        r = subprocess.run([path, *args], capture_output=True, text=True, timeout=30, cwd='/', env={})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


ELF_ONLY = True   # round 12: only the table sets it False (in its own process), to run script stubs as git or node


def binary(name, env=None, pin=NODE_PIN):
    """node, git or python3 as the gate uses it: {path, version, sha256}, the real path found once on PATH (python3 is the
    interpreter running this file). Every launch of the gate uses this path, never the name; an answer carries all three. The file
    is hashed before it is run for its version. A node whose major.minor is not NODE_PIN (or that cannot say its version) is refused."""
    path_env = (os.environ if env is None else env).get('PATH', '/usr/bin:/bin')
    if name == 'python3':
        path, version = os.path.realpath(sys.executable), '%d.%d.%d' % sys.version_info[:3]
        return {'path': path, 'version': version, 'sha256': _binary_sha(path)}
    path = _which(name, path_env)
    if path is None:
        raise Refused(f'{name} is not on PATH: the gate needs it')
    with open(path, 'rb') as f:
        if ELF_ONLY and f.read(4) != b'\x7fELF':
            raise Refused(f'{path} (the {name} on PATH) is not an ELF executable: a script has an interpreter the answer does not name')
    sha = _binary_sha(path)
    version = _version_of(path, '--version')
    if not version:
        raise Refused(f'{path} (the {name} on PATH) did not report a version')
    if name == 'node':
        m = re.fullmatch(r'v(\d+)\.(\d+)\.\d+', version)
        if not m or (int(m.group(1)), int(m.group(2))) != tuple(pin):
            raise Refused(f'{path} is node {version}, the gate was tested on {pin[0]}.{pin[1]}.x: another node is not what the permission model was shown to hold on')
    return {'path': path, 'version': version, 'sha256': sha}


# round 11 (P2): git is resolved ONCE per judgement, at its very start (_pin_git, first thing in _resolve), and that one record is what
# every git call uses and what the answer records: the git that decided is the git that is named
_GIT_REC = None


def _pin_git():
    global _GIT_REC
    _GIT_REC = binary('git')
    return _GIT_REC


def _git_record():
    if _GIT_REC is None:
        _pin_git()
    return _GIT_REC


def interpreters(env=None, pin=NODE_PIN):
    """The three binaries every launch of the gate uses, resolved for an answer (git: the one record of this judgement)."""
    if env is None:
        return {'node': binary('node', None, pin), 'python3': binary('python3'), 'git': _git_record()}
    return {n: binary(n, env, pin) for n in ('node', 'python3', 'git')}


def _git(repo, *args):
    try:
        r = subprocess.run([_git_path(), '--no-optional-locks', '-C', repo, *args], capture_output=True, text=True, timeout=60, env=CLEAN_ENV, cwd='/')
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _git_path():
    return _git_record()['path']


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


def _node_modules_dirs(root):
    """Every node_modules under root, by relative path (not entered)."""
    found = []
    for dp, dn, fn in os.walk(root):
        for n in dn + fn:
            if n == 'node_modules':
                found.append(os.path.relpath(os.path.join(dp, n), root))
        dn[:] = [d for d in dn if d != 'node_modules']
    return sorted(found)


def _links_to(path, want):
    return os.path.islink(path) and os.path.realpath(path) == os.path.realpath(want)


def _no_outer_node_modules(p):
    """Node looks for a package in every node_modules above the importing file: none may sit in the cache folder or above it, or
    above the deps tree. This is the early, plain message; the guarantee is the deny-by-default launch (node-env.sh): the join and
    the admission cannot read a folder outside the trees the gate hashed, so a package there fails to load."""
    for what, d in (('the caches', os.path.realpath(p['CACHE'])), ('the deps tree', os.path.dirname(os.path.realpath(p['DEPS'])))):
        while True:
            if os.path.lexists(os.path.join(d, 'node_modules')):
                raise Refused(f'{os.path.join(d, "node_modules")} sits above {what}: node would resolve packages from it')
            if os.path.dirname(d) == d:
                break
            d = os.path.dirname(d)


def _check_node_modules(p, kind, root, suite):
    """The only code in a cache that is not in its commit is the dependency links the page join makes: they point at the
    gate's deps tree (the suite caches) or at this run's suite cache (the kit cache), and nowhere else."""
    deps = os.path.join(p['DEPS'], 'node_modules')
    _no_outer_node_modules(p)
    if kind == 'suite':
        want = {'node_modules': deps, os.path.join('packages', 'conformance-suite', 'node_modules'):
                os.path.join(p['DEPS'], 'packages', 'conformance-suite', 'node_modules')}
        if _node_modules_dirs(root) != sorted(want):
            raise Refused(f'{root}: its node_modules are not exactly the two links the join makes')
        for rel, target in want.items():
            if not _links_to(os.path.join(root, rel), target):
                raise Refused(f'{root}/{rel} is not a link to the deps tree {p["DEPS"]}')
        return
    if _node_modules_dirs(root) != ['conformance/node_modules']:
        raise Refused(f'{root}: its node_modules are not exactly conformance/node_modules')
    nm = os.path.join(root, 'conformance', 'node_modules')
    if os.path.islink(nm) or sorted(os.listdir(nm)) not in (['@pdpp'], ['@pdpp', '@types']):
        raise Refused(f'{nm} holds more than the suite link (and the types link)')
    if sorted(os.listdir(os.path.join(nm, '@pdpp'))) != ['conformance-suite'] or not _links_to(
            os.path.join(nm, '@pdpp', 'conformance-suite'), os.path.join(p['CACHE'], 'suite-' + suite[:12], 'packages', 'conformance-suite')):
        raise Refused(f'{nm}/@pdpp/conformance-suite is not a link to the suite cache of {suite[:12]}')
    if os.path.lexists(os.path.join(nm, '@types')) and not _links_to(os.path.join(nm, '@types'), os.path.join(deps, '.pnpm', 'node_modules', '@types')):
        raise Refused(f'{nm}/@types is not a link into the deps tree')


# Names a pnpm install leaves in a node_modules folder that are not packages (node never resolves a package from them): the
# bin folder, the virtual store, and pnpm's own state files. Every other entry of the three folders the join reads must be a link.
# These names are exempt from the "must be a link to a package" layout check only (node does not resolve a package from them and
# no consumer runs anything in .bin). What they hold is hashed like every other file of the tree by _tree, and the deny-by-default
# launch (node-env.sh) lets nothing outside the tree be read.
NOT_PACKAGES = frozenset({'.bin', '.pnpm', '.modules.yaml', '.pnpm-workspace-state-v1.json', '.pnpm-workspace-state.json'})
ISOLATED = 'the gate needs a pnpm isolated install (node-linker=isolated): every package entry a link into .pnpm or to a workspace folder of the deps tree'


def _links(d, deps):
    """Every package entry of a node_modules folder, one level into @scope folders, with its link string and the sha256 of the
    package.json of the folder it resolves to (the real path: a chain of links is followed to its end). An entry that is not a
    link refuses (a real folder is resolved by node and nothing hashes it); so does a link whose real path is not a folder of the
    deps tree (DEPS/node_modules/.pnpm or a workspace folder such as DEPS/packages/x) holding a package.json (a dangling link
    too: its folder could appear later), and a scope name that is a link (pnpm makes real scope folders). A name in NOT_PACKAGES
    that is not a link is listed by name only."""
    root = os.path.realpath(deps)

    def target(f):
        if not os.path.islink(f):
            raise Refused(f'{f}: an entry of a node_modules folder that is not a link into .pnpm (node resolves it from here, and its package.json is not bound); {ISOLATED}')
        rp = os.path.realpath(f)
        if not rp.startswith(root + os.sep):
            raise Refused(f'{f}: a link to {rp}, outside the deps tree {root} (node resolves it from there and nothing binds it); {ISOLATED}')
        pj = os.path.join(rp, 'package.json')
        if not os.path.isdir(rp) or not os.path.isfile(pj):
            raise Refused(f'{f}: a link to {rp}, which is not a folder with a package.json (a missing folder could appear later)')
        return [os.readlink(f), _sha(pj)]
    out = []
    for n in sorted(os.listdir(d)):
        f = os.path.join(d, n)
        if n in NOT_PACKAGES and not os.path.islink(f):
            out.append([n, None])
        elif n.startswith('@') and os.path.islink(f):
            raise Refused(f'{f}: a scope name that is a link (its members are not listed, so nothing binds them); {ISOLATED}')
        elif n.startswith('@') and os.path.isdir(f):
            out.append([n, [[m] + target(os.path.join(f, m)) for m in sorted(os.listdir(f))]])
        else:
            out.append([n] + target(f))
    return out


BUILT_FROM = 'built-from.json'   # written by build-deps-tree.sh: the suite commit and lockfile the tree was installed from


def _built_from(deps):
    """built-from.json of the deps tree (a regular file inside it): {suite, lockfileBlob, lockfileSha256, pnpm, npmrcBlob, pnpmPath,
    pnpmSha256}. The last three are absent in the first trees (none); a tree built since round 10 records the pnpm binary it used."""
    b = _json(os.path.join(deps, BUILT_FROM), deps)
    ok = isinstance(b, dict) and HEX40.fullmatch(str(b.get('suite'))) and HEX40.fullmatch(str(b.get('lockfileBlob'))) \
        and HEX64.fullmatch(str(b.get('lockfileSha256'))) and isinstance(b.get('pnpm'), str) \
        and (b.get('npmrcBlob') is None or HEX40.fullmatch(str(b.get('npmrcBlob')))) \
        and (b.get('pnpmPath') is None or (isinstance(b['pnpmPath'], str) and os.path.isabs(b['pnpmPath']))) \
        and (b.get('pnpmSha256') is None or HEX64.fullmatch(str(b.get('pnpmSha256')))) \
        and ((b.get('pnpmPath') is None) == (b.get('pnpmSha256') is None))
    if not ok:
        raise Refused(f'{os.path.join(deps, BUILT_FROM)}: not {{suite, lockfileBlob, lockfileSha256, pnpm, npmrcBlob[, pnpmPath, pnpmSha256]}} (build the deps tree with build-deps-tree.sh)')
    return {k: b.get(k) for k in ('suite', 'lockfileBlob', 'lockfileSha256', 'pnpm', 'npmrcBlob', 'pnpmPath', 'pnpmSha256')}


def _tree(deps):
    """The whole deps tree, no list of folders: every path (folder, file, link) in sorted order, each folder's entries with their type, every
    link's own target string, and the sha256 of every file's content and its executable bit. Every link, wherever it is and
    whatever its folder is called, must lead to an existing path inside the tree (its own target as written and where it ends,
    so a chain of links cannot leave and come back); anything that is not a folder, file or link refuses. Returns the digest
    of all that and the workspace folders (every DEPS/packages/x, and any folder a link leads to). A tree is not entered through a link."""
    top = os.path.realpath(deps)
    inside = lambda q: q == top or q.startswith(top + os.sep)   # noqa: E731
    h, workspaces, todo = hashlib.sha256(), set(), [top]
    while todo:
        d = todo.pop()
        with os.scandir(d) as it:
            entries = sorted(it, key=lambda e: e.name)
        subdirs = []
        for e in entries:
            rel = os.path.relpath(e.path, top)
            if e.is_symlink():
                target = os.readlink(e.path)
                rp = os.path.realpath(e.path)
                if not inside(os.path.normpath(os.path.join(d, target))) or not inside(rp):
                    raise Refused(f'{e.path}: a link to {target!r} that leads outside the deps tree {top} (node can resolve from there and nothing binds it); {ISOLATED}')
                if not os.path.exists(rp):
                    raise Refused(f'{e.path}: a link to {target!r} that does not resolve (its target could appear later)')
                parts = os.path.relpath(rp, top).split(os.sep)
                if parts[0] == 'packages' and len(parts) > 1:
                    workspaces.add(f'packages/{parts[1]}')
                rec = ['l', rel, target]
            elif e.is_dir(follow_symlinks=False):
                subdirs.append(e.path)
                if d == os.path.join(top, 'packages'):
                    workspaces.add(rel)   # a workspace folder, linked or not: it is compared with the suite's own
                rec = ['d', rel]
            elif e.is_file(follow_symlinks=False):
                fh = hashlib.sha256()
                try:
                    with open(e.path, 'rb') as f:
                        for chunk in iter(lambda: f.read(1 << 20), b''):
                            fh.update(chunk)
                    exe = bool(os.lstat(e.path).st_mode & 0o111)
                except OSError as err:
                    raise Refused(f'{e.path}: unreadable ({err.__class__.__name__})')
                rec = ['f', rel, exe, fh.hexdigest()]
            else:
                raise Refused(f'{e.path}: not a folder, file or link')
            h.update(json.dumps(rec, separators=(',', ':')).encode() + b'\n')
        todo.extend(reversed(subdirs))
    return h.hexdigest(), workspaces


def _suite_pnpm(p, suite):
    """The pnpm version the suite commit's package.json names (packageManager "pnpm@X[+hash]")."""
    text = _git(p['PDPP'], 'show', f'{suite}:package.json')
    try:
        pm = json.loads(text)['packageManager']
    except (TypeError, ValueError, KeyError):
        raise Refused(f'suite {suite[:12]}: package.json names no packageManager')
    m = re.fullmatch(r'pnpm@([0-9][^+]*)(?:\+.*)?', pm if isinstance(pm, str) else '')
    if not m:
        raise Refused(f'suite {suite[:12]}: packageManager {pm!r} is not pnpm@VERSION')
    return m.group(1)


def deps_digest(p, suite):
    """What the deps tree is: every path of it with its type, every link's target string and every file's content hash (_tree);
    the tsx loader's entry file; and the layout checks below, which refuse what a pnpm isolated install does not make (a real
    folder as a package, a package folder without package.json, a link to a folder without one). With the run's suite commit
    the tree must be what build-deps-tree.sh makes from that commit: built-from.json names the suite commit, its lockfile blob and
    sha256 and the pnpm version, each equal to the commit's own; the tree's package.json, pnpm-lock.yaml and pnpm-workspace.yaml are
    the commit's blobs; and every workspace folder a link leads to is the commit's own folder (the same git tree id)."""
    root = os.path.join(p['DEPS'], 'node_modules')
    pnpm = os.path.join(root, '.pnpm')
    if not os.path.isdir(pnpm) or os.path.islink(root):
        raise Refused(f'{root}: not a pnpm node_modules folder')
    entries = []
    for d in sorted(os.listdir(pnpm)):
        nm = os.path.join(pnpm, d, 'node_modules')
        if not os.path.isdir(nm):   # a .pnpm entry without a node_modules level (lock.yaml, a stray folder): node resolves no package from it
            continue
        for n in sorted(os.listdir(nm)):
            if n.startswith('@') and not os.path.isdir(os.path.join(nm, n)):
                raise Refused(f'{os.path.join(nm, n)}: a scope name that is not a folder')
            for x in ([n] if not n.startswith('@') else [f'{n}/{m}' for m in sorted(os.listdir(os.path.join(nm, n)))]):
                pj = os.path.join(nm, x, 'package.json')
                if os.path.isfile(pj):
                    entries.append([f'{d}/{x}', _sha(pj)])
                elif n not in NOT_PACKAGES:
                    raise Refused(f'{pj}: an installed package without package.json')
    for rel in ('node_modules', os.path.join('packages', 'conformance-suite', 'node_modules'), os.path.join('node_modules', '.pnpm', 'node_modules')):
        d = os.path.join(p['DEPS'], rel)
        if not os.path.isdir(d):
            raise Refused(f'{d}: missing')
        entries.append([rel, _links(d, p['DEPS'])])
    tree, workspaces = _tree(p['DEPS'])
    entries.append(['tree', tree])
    built = _built_from(p['DEPS'])
    top = os.path.realpath(p['DEPS'])
    again = f'rebuild it with build-deps-tree.sh {suite}'
    if built['suite'] != suite:
        raise Refused(f'{p["DEPS"]} was built for suite {built["suite"][:12]}, not the run\'s {suite[:12]}: {again}')
    want_pnpm = _suite_pnpm(p, suite)
    if built['pnpm'] != want_pnpm:
        raise Refused(f'{p["DEPS"]} says pnpm {built["pnpm"]}, suite {suite[:12]} names {want_pnpm}: {again}')
    for name in ('package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml'):
        data = _bytes(os.path.join(top, name), top)
        if _git(p['PDPP'], 'rev-parse', f'{suite}:{name}') != _blob_oid(data):
            raise Refused(f'{os.path.join(top, name)}: not {name} of suite {suite[:12]} (the tree was built from another one): {again}')
        if name == 'pnpm-lock.yaml' and (built['lockfileBlob'] != _blob_oid(data) or built['lockfileSha256'] != hashlib.sha256(data).hexdigest()):
            raise Refused(f'{p["DEPS"]}/{BUILT_FROM} names a lockfile that is not the tree\'s own pnpm-lock.yaml: {again}')
    suite_npmrc = _git(p['PDPP'], 'rev-parse', '--verify', '-q', f'{suite}:.npmrc') or None   # the commit's own npm settings, if any
    tree_npmrc = os.path.join(top, '.npmrc')
    if built['npmrcBlob'] != suite_npmrc or (suite_npmrc is None) != (not os.path.lexists(tree_npmrc)) or \
            (suite_npmrc is not None and _blob_oid(_bytes(tree_npmrc, top)) != suite_npmrc):
        raise Refused(f'{p["DEPS"]}: the npm settings it was built with (.npmrc {built["npmrcBlob"] or "none"}) are not suite {suite[:12]}\'s ({suite_npmrc or "none"}): {again}')
    for rel in sorted(workspaces):
        got = _oid(os.path.join(top, rel))
        if _git(p['PDPP'], 'rev-parse', f'{suite}:{rel}') != got:
            raise Refused(f'{os.path.join(top, rel)}: a workspace folder that is not {rel} of suite {suite[:12]} (git tree {got[:12]}): {again}')
    tsx = os.path.realpath(os.path.join(root, 'tsx'))
    entry = os.path.join(tsx, 'dist', 'esm', 'index.mjs')
    entries.append(['tsx', _sha(entry)])
    return hashlib.sha256(_canon(entries).encode()).hexdigest(), tsx, built


def _gate_folder_state(root):
    """What git says about the gate folder against HEAD (round 11): every line of `status --porcelain --ignored --untracked-files=all`
    for the folder: an untracked or ignored file, and also a modified, staged, deleted or renamed tracked file. None when git cannot
    say (not a checkout)."""
    out = _git(root, 'status', '--porcelain', '--ignored', '--untracked-files=all', '--', '.')
    return None if out is None else [l for l in out.splitlines() if l.strip()]


def gate_repo(root=None):
    """The git checkout the gate folder is in: {top, head} (its real top level and its HEAD commit). Refuses a folder that is no
    checkout, and a folder that is not inside the top level it names."""
    root = os.path.realpath(root or GATE_DIR)
    top, head = _git(root, 'rev-parse', '--show-toplevel'), _git(root, 'rev-parse', 'HEAD')
    if not (top and head and HEX40.fullmatch(head)):
        raise Refused(f'{root}: git cannot say which checkout and commit the gate folder is (it must be a git checkout of the kit)')
    top = os.path.realpath(top)
    if root != top and not _inside(root, top):
        raise Refused(f'{root} is not inside {top}')
    if os.path.lexists(os.path.join(top, '.git', 'info', 'grafts')) or _git(root, 'for-each-ref', 'refs/replace'):
        raise Refused(f'{top} has grafts or refs/replace entries: they can change what git says about the gate folder')
    return {'top': top, 'head': head}


def gate_scripts(root=None):
    """The sha256 and mode of every file of this folder, at any depth (the whole folder tree, the tests and notes too: the folder is read
    by the join and the admission, so every file in it is named). Round 11: judged afresh at every call (no cache), and the folder must
    equal the HEAD of its git checkout: no file git does not track or ignores (so no __pycache__, node_modules or stray helper), and no
    tracked file that is modified, staged, deleted or renamed. A link or anything that is not a file or folder refuses.
    {relative path: "sha256:mode"}; the mode is the permission bits in octal (an executable bit is in the answer)."""
    root = root or GATE_DIR
    gate_repo(root)
    state = _gate_folder_state(root)
    if state is None:
        raise Refused(f'{root}: git cannot say which of its files are tracked (the gate folder must be a git checkout of the kit)')
    if state:
        raise Refused(f'{root}: not equal to its git HEAD ({"; ".join(sorted(state)[:5])}{"; ..." if len(state) > 5 else ""}): the folder is readable by the join and the admission, '
                      f'so every file in it must be tracked and unmodified')
    names = []
    for dp, dn, fn in os.walk(root):
        if dp == root:   # git's own folder is not a file of the gate (a gate folder that is its checkout's top has one; one inside a larger checkout has none)
            dn[:] = [x for x in dn if x != '.git']
            fn[:] = [x for x in fn if x != '.git']
        for n in sorted(dn) + sorted(fn):
            names.append(os.path.join(dp, n))
    out = {}
    for n in sorted(names):
        st = os.lstat(n)
        rel = os.path.relpath(n, root)
        if stat.S_ISDIR(st.st_mode):
            continue
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f'{n}: a link or special file in the gate folder')
        out[rel] = f'{_sha(n)}:{st.st_mode & 0o7777:04o}'
    return out


def read_list_folders(p, head):
    """The folders (besides the gate folder, which holds its own package.json) the join, the admission and the static rows can read:
    [(what, path)]. The server checkout is named by its place in the cache; static-rows-env.sh makes it."""
    return [('the kit cache', os.path.join(p['CACHE'], 'kit-' + head['kit'][:12])), ('the suite cache', os.path.join(p['CACHE'], 'suite-' + head['suite'][:12])),
            ('the deps tree', p['DEPS']), ('the server checkout', os.path.join(p['CACHE'], 'ps-' + head['product'][0][:12]))]


def _nothing_above(path, what, name, why):
    d = os.path.dirname(os.path.realpath(path))
    while True:
        if os.path.lexists(os.path.join(d, name)):
            raise Refused(f'{os.path.join(d, name)} sits above {what} ({path}): {why}')
        if os.path.dirname(d) == d:
            return
        d = os.path.dirname(d)


def _no_package_json_above(path, what):
    """Node takes `type`, `imports` and `exports` from the nearest package.json above a file, and that lookup is not checked by the
    permission model: so none may sit in any folder above PATH (a folder on a read list) up to the root."""
    _nothing_above(path, what, 'package.json', 'node would take its package scope from it')


def _no_node_modules_above(path, what):
    """Node resolves a bare name from every node_modules above the importing file (round 11: the same upward walk, for every read-list
    folder, not only the caches and the deps tree's parent): none may sit in any folder above PATH up to the root."""
    _nothing_above(path, what, 'node_modules', 'node would resolve packages from it')


def verify_cache(p, kind, sha, suite=None):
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
    _check_node_modules(p, kind, root, suite or sha)
    out = []
    for rel in paths:
        want = _git(repo, 'rev-parse', f'{sha}:{rel}')
        got = _oid(os.path.join(root, rel))
        if not want or want != got:
            raise Refused(f'{root}/{rel} is not {rel} of commit {sha[:12]} (stale or changed cache)')
        out.append(got)
    return hashlib.sha256(' '.join(out).encode()).hexdigest()


# round 11: the members each side may carry. The suite's own parser of a subject file (report/subject.ts: onlyKnown) accepts exactly
# party, artifactSha256 and configSha256; the run's pins file carries more (what the run computed it from), and any member that is
# not on these lists makes the two "not the same".
SUBJECT_MEMBERS = ('party', 'artifactSha256', 'configSha256')
PINS_MEMBERS = ('version', 'note', 'party', 'artifactSha256', 'configSha256', 'components')


def same_subject(pins, subject):
    """Whether a run's pins file and a signed subject file name the same party, artifacts and configuration. scripts/subject-pins.mjs
    sameSubject compared only the sorted artifactSha256 lists (a missing subject list counted as empty) and configSha256; this one is
    stricter, and the table records where it differs from the script: both artifact lists must be present, lists of strings; both
    configSha256 strings; the subject carries exactly party, artifactSha256 and configSha256; the pins carry no member outside
    PINS_MEMBERS; a party on both sides is equal. Anything else is False."""
    if not (isinstance(pins, dict) and isinstance(subject, dict)):
        return False
    if set(subject) != set(SUBJECT_MEMBERS) or not set(pins) <= set(PINS_MEMBERS):
        return False
    a, b = pins.get('artifactSha256'), subject.get('artifactSha256')
    if not (isinstance(a, list) and isinstance(b, list) and all(isinstance(x, str) for x in a + b)):
        return False
    c, d = pins.get('configSha256'), subject.get('configSha256')
    if not (isinstance(c, str) and isinstance(d, str)):
        return False
    if 'party' in pins and _canon(pins['party']) != _canon(subject['party']):
        return False
    return sorted(a) == sorted(b) and c == d


def _signed(p, run, shards, head, start, signed_at):
    stable = _stable(p, head)
    s = p['SIGNED']
    _real_dir(s)
    main = [sh for sh in shards if not sh['carried']]
    began = _run_start(start, min(sh['started'] for sh in main))
    at = _ts(signed_at, f'{p["SIGNED_AT"]}')
    if at >= began:
        raise Refused(f'{p["SIGNED_AT"]} ({signed_at}) is not before the run started: the statements were not signed first')
    raw, parsed = {}, {}
    for f in SIGNED_FILES + tuple(f for f in OPTIONAL_SIGNED if os.path.lexists(os.path.join(s, f))):
        path = os.path.join(s, f)
        raw[f] = _bytes(path, s)
        parsed[f] = _parse(raw[f], path)   # the bytes that are hashed below are the bytes parsed here (round 11)
        if os.path.getmtime(path) >= began:
            raise Refused(f'{path} changed at or after the run started ({start}): not the statements the run carried')
        if os.path.getmtime(path) > at + SIGNED_AT_SLACK:
            raise Refused(f'{path} is newer than {p["SIGNED_AT"]} ({signed_at}): changed after signing was confirmed')
    pub = _text(p['PUB'])
    want = ''.join(pub.split())
    signers = parsed['trust-root.json']
    signers = signers.get('signers') if isinstance(signers, dict) else None
    if not want or not isinstance(signers, dict) or not signers or \
            any(not isinstance(k, str) or ''.join(k.split()) != want for k in signers.values()):
        raise Refused(f'{s}/trust-root.json does not name only the official public key (empty, throwaway or foreign key)')
    for sh in shards:
        if os.path.lexists(os.path.join(sh['dir'], 'run', 'statements-void.txt')):
            raise Refused(f'{sh["dir"]} wrote run/statements-void.txt: the run voided the signed statements')
    digests = set()
    for sh in shards:
        abytes = _bytes(os.path.join(sh['dir'], 'run', 'assessment.json'), sh['dir'])
        if hashlib.sha256(abytes).hexdigest() != sh['files']['assessment']:
            raise Refused(f'{sh["dir"]}/run/assessment.json changed while the gate read it (the bytes parsed are not the bytes hashed)')
        a = _parse(abytes, sh['dir'] + '/run/assessment.json')
        v = a.get('subjectPinDigest') if isinstance(a, dict) else None
        if not (isinstance(v, str) and HEX64.fullmatch(v)):
            raise Refused(f'{sh["dir"]}/run/assessment.json has no 64-hex subjectPinDigest')
        digests.add(v)
    if len(digests) != 1:
        raise Refused(f'the shards record {len(digests)} different subjectPinDigest values')
    want = subject_sha256(parsed['subject.json'])
    if want != next(iter(digests)):
        raise Refused(f'subjectPinDigest {next(iter(digests))[:12]} is not the digest of {s}/subject.json ({(want or "none")[:12]})')
    pins = {}
    for sh in shards:
        path, text, obj, pins_sha = _pins_text(sh['dir'])
        if pins_sha != sh['files']['pins']:
            raise Refused(f'{path} changed while the gate read it (the bytes parsed are not the bytes hashed)')
        pins[text] = (path, obj)
    if len(pins) != 1:
        raise Refused(f'the shards record {len(pins)} different subject pins')
    pins_path, pins_obj = next(iter(pins.values()))
    # round 10 (P1-1): the same-subject test is a comparison of two JSON files and is made here, with no launch (scripts/subject-pins.mjs
    # --same-subject made it before, in a node the permission model did not cover)
    if not same_subject(pins_obj, parsed['subject.json']):
        raise Refused('the signed subject is not this run\'s pins (artifactSha256 or configSha256 differ)')
    material = hashlib.sha256(b'\0'.join([raw[f] for f in SIGNED_FILES] + [raw.get(f, b'\0absent') for f in OPTIONAL_SIGNED]
                                          + [pub.encode(), signed_at.encode(), stable.encode()])).hexdigest()
    return {'signedDir': s, 'subjectPins': pins_path, 'subjectPinDigest': digests.pop(), 'signedMaterial': material}


def _canon(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':'))


def _resolve(run, p):
    _pin_git()   # round 11: git is resolved once, before anything is judged
    shards, head, start = _counted(p, run)
    out = {'run': run, 'mode': 'unsigned', 'testRun': bool(p.get('TEST')), 'shards': [s['dir'] for s in shards],
           'suite': head['suite'], 'kit': head['kit'], 'psCommit': head['product'][0], 'psTree': head['product'][1],
           'kitConformance': os.path.join(p['CACHE'], 'kit-' + head['kit'][:12], 'conformance'),
           'signedDir': None, 'subjectPins': None, 'subjectPinDigest': None, 'signedMaterial': None,
           'artifactSha256': _artifacts(shards), 'carried': [s['origin'] for s in shards if s.get('origin')],
           'began': _run_start(start, min(s['started'] for s in shards if not s['carried'])), 'carryWindow': CARRY_WINDOW}
    caches = [verify_cache(p, 'kit', head['kit'], head['suite']), verify_cache(p, 'suite', head['suite'])]
    # round 10 (P2-3): no package.json above any folder a launch can read (node's package scope lookup is not permission-checked)
    for what, path in read_list_folders(p, head):
        _no_package_json_above(path, what)
        _no_node_modules_above(path, what)
    interp = interpreters()
    deps, tsx, built = deps_digest(p, head['suite'])
    if p.get('DEPS_DIGEST') and deps != p['DEPS_DIGEST']:
        raise Refused(f'the deps tree {p["DEPS"]} has digest {deps[:12]}, the gate names {p["DEPS_DIGEST"][:12]}: it changed (or was rebuilt) after the gate named it; '
                      f'restore it, or rebuild it with build-deps-tree.sh and commit its new digest (gate.py --deps-digest {head["suite"]})')
    scripts = gate_scripts()
    repo = gate_repo()
    if os.path.realpath(p['PSR']) == os.path.realpath(_FIXED['PSR'][1]) and repo['top'] != os.path.realpath(p['PSR']):
        raise Refused(f'the gate folder is in {repo["top"]}, not in the kit checkout {p["PSR"]}: the folder that is run must be the one the answer names')
    out.update(scriptsRepo=repo, deps=p['DEPS'], tsx=tsx, depsDigest=deps, depsBuiltFrom=built, scripts=scripts, interpreters=interp, pdpp=p['PDPP'], psr=p['PSR'], cache=p['CACHE'], v=p['V'])
    signed_at = _signed_at(p)
    if signed_at:
        if out['artifactSha256'] is None:
            raise Refused('a signed run binds exactly two 64-hex artifactSha256 entries (one subject pins file for all shards); these pins carry none, one, three or a non-hex entry')
        out.update(_signed(p, run, shards, head, start, signed_at), mode='signed')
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
        'caches': caches, 'deps': deps, 'scripts': out['scripts'], 'scriptsRepo': repo, 'interpreters': interp,
        'artifactSha256': out['artifactSha256'], 'began': out['began']}).encode()).hexdigest()
    # only a signed run that is no test run is the published result; an unsigned run is a rehearsal and no consumer counts it
    out['countable'] = out['mode'] == 'signed' and not out['testRun']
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
    """The shard checks only (no cache, no statements): the heads a consumer builds its caches for, with the repos and cache
    folder to build them from (the gate's own, not the caller's) and whether this is a test run."""
    def go():
        _pin_git()
        q = p or official()
        shards, head, _ = _counted(q, run)
        return head['suite'], head['kit'], q['PDPP'], q['PSR'], q['CACHE'], q['DEPS'], '1' if q['TEST'] else '0', _git_record()['path']
    return _guard(go)


def resolve(run, p=None):
    return _guard(lambda: _resolve(run, p or official()))


def verify(run, digest, p=None):
    """Re-judge the run now; Refused unless its answer still has this digest (nothing the answer covered has changed)."""
    g = resolve(run, p)
    if g['digest'] != digest:
        raise Refused(f'the gate answer for {run} changed since it was given ({digest[:12]} -> {g["digest"][:12]})')
    return g


def page_ok(path, g):
    """A page (public or private JSON) counts only when the join wrote it under this very gate answer: unmarked, scratch,
    test-run or another answer's pages (run, digest or mode) are refused."""
    def go():
        mark = _json(path).get('gateAnswer')
        if not isinstance(mark, dict) or mark.get('scratch') is not False:
            raise Refused(f'{path}: not marked as an official join of this run (unmarked or scratch page)')
        if mark.get('run') != g['run'] or mark.get('digest') != g['digest'] or mark.get('mode') != g['mode']:
            raise Refused(f'{path}: was joined under another gate answer than the current one ({str(mark.get("digest"))[:12]} vs {g["digest"][:12]})')
    _guard(go)


def page_pair_ok(public, g):
    """The public page and its private page were written by the same join: both carry this answer's mark, and the public
    page names the private page's content hash."""
    def go():
        private = public + '.private.json'
        page_ok(public, g)
        page_ok(private, g)
        if _json(public)['gateAnswer'].get('privateSha256') != _sha(private):
            raise Refused(f'{public}: names another private page than {private} (two joins mixed)')
    _guard(go)


def main(argv):
    usage = 'usage: gate.py RUN [--env|--heads|--verify DIGEST] | gate.py --verify-cache kit|suite SHA | gate.py --carries kit|suite THEN NOW | gate.py --deps-digest SUITE'
    try:
        if len(argv) == 2 and argv[0] == '--deps-digest' and HEX40.fullmatch(argv[1]):
            print(deps_digest(official(required=False), argv[1])[0])
            return 0
        if len(argv) == 4 and argv[0] == '--carries':
            return 0 if carries(official(required=False), argv[1], argv[2], argv[3]) else 3
        if len(argv) in (3, 4) and argv[0] == '--verify-cache' and argv[1] in ('kit', 'suite'):
            verify_cache(official(), argv[1], argv[2], argv[3] if len(argv) == 4 else None)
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
                     ('V', g['v']), ('CACHE', g['cache']), ('PDPP', g['pdpp']), ('PSR', g['psr']), ('DEPS', g['deps']), ('TSX', g['tsx']),
                     ('NODE', g['interpreters']['node']['path']), ('GIT', g['interpreters']['git']['path']), ('PYTHON', g['interpreters']['python3']['path']),
                     ('HOME', _HOME), ('BEGAN', str(int(g['began']))), ('CARRY_WINDOW', str(g['carryWindow'])),
                     ('COUNTABLE', '1' if g['countable'] else ''), ('TEST', '1' if g['testRun'] else '')):
            print(f'GATE_{k}={shlex.quote(v)}')
    elif len(argv) == 1:
        print(json.dumps(g))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
