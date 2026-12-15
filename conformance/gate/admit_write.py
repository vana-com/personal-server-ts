"""The admissions tally: the suite's own admissions check (assessAdmissions) over the private report of one COMPLETE full run,
written to the file named by the caller. Fixed labels, one per line.
Every run read here is first accepted by gate.py, the one entry point; a refusal is returned as the result and nothing is
written. Only a signed run that is no test run is counted (an unsigned run is a rehearsal: refused). The page must be the
official join of this very gate answer, both the public and the private page. No statements dir is passed from here:
run.sh's admit-gate.sh takes it from gate.py itself. The answer is verified again after run.sh read it. Whatever goes wrong
(a refusal, a timeout, an unreadable file) is a refusal string, never an exception."""
import hashlib, os, subprocess, sys
sys.dont_write_bytecode = True   # nothing is written into the gate folder (a __pycache__ there would be a file no digest names)
import importlib.util as _ilu
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = _ilu.spec_from_file_location('gate', os.path.join(HERE, 'gate.py'))
gate = _ilu.module_from_spec(_spec); _spec.loader.exec_module(gate)
RUN = os.path.join(HERE, 'run.sh')


def gate_line(g):
    """The header line that records which gate answer a tally was made under: run, mode, heads, shard list, signed dir and the
    answer's digest."""
    return (f'# gate.py: run {g["run"]}, {g["mode"]}{" TEST RUN" if g["testRun"] else ""}, kit {g["kit"][:12]} suite {g["suite"][:12]} '
            f'PS {g["psCommit"][:12]}, {len(g["shards"])} shards #{g["shardsHash"][:12]}, signed statements: {g["signedDir"] or "none"}, '
            f'digest {g["digest"]}')


def _child_env(digest):
    """The whole environment of the run.sh child: a base, the gate's own settings, and the flags; nothing else is inherited."""
    env = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'TMPDIR', 'LANG') or k.startswith('PDPP_GATE_')}
    # GATE_PY: run.sh and everything it starts use the python this answer was made under (its path is in the answer)
    env.update(ADMIT_SUMMARY='1', PDPP_GATE_EXPECT_DIGEST=digest, GATE_PY=os.path.realpath(sys.executable))
    if os.environ.get('ADMIT_MISSIDS'):
        env['ADMIT_MISSIDS'] = os.environ['ADMIT_MISSIDS']
    return env


def _sha(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def write(run, out):
    try:
        return _write(run, out)
    except gate.Refused as e:
        return f'admit: REFUSED {run}: {e}'
    except subprocess.TimeoutExpired:
        return f'admit: REFUSED {run}: the admissions check did not finish in time'
    except Exception as e:  # noqa: BLE001 - an unforeseen failure is a refusal too
        return f'admit: REFUSED {run}: {e.__class__.__name__}: {e}'


def _write(run, out):
    if not (isinstance(out, str) and os.path.isabs(out) and not any(c.isspace() for c in out)):
        raise gate.Refused(f'the tally file {out!r} is not an absolute path without whitespace')
    P = gate.official()
    g = gate.resolve(run)
    if not g['countable']:
        raise gate.Refused('a ' + ('test run (PDPP_GATE_TEST_MODE)' if g['testRun'] else 'run in unsigned mode') + ' is never counted')
    src = os.path.join(P['V'], run + '.page.json')
    gate.page_pair_ok(src, g)   # both pages are the join of this very gate answer, and of each other
    src += '.private.json'
    page_sha = _sha(src)   # the page the tally will name is the one run.sh is about to read
    kit, suite = g['kit'], g['suite']
    results = g['shards'][0] + '/run/evidence/private/results.json'
    kd, sd = os.path.join(P['CACHE'], 'kit-' + kit[:12]), os.path.join(P['CACHE'], 'suite-' + suite[:12])
    r = subprocess.run(['nice', 'bash', RUN, src, results, kd, sd], env=_child_env(g['digest']), cwd='/',
                       capture_output=True, text=True, timeout=900)
    body = r.stdout
    if r.returncode != 0 or 'SUMMARY-BEGIN' not in body:
        return f'admit: check failed (exit {r.returncode}): ' + (r.stderr or body)[-300:]
    # the answer and the pages must still hold after the read: a swap while run.sh read the statements and the page is a refusal
    gate.verify(run, g['digest'])
    gate.page_pair_ok(os.path.join(P['V'], run + '.page.json'), g)
    if _sha(src) != page_sha:
        raise gate.Refused(f'{src} changed while the admissions check read it')
    summary = body.split('SUMMARY-BEGIN\n', 1)[1].split('SUMMARY-END', 1)[0]
    head = f'# full run {run}\n' + gate_line(g) + '\n'
    head += (f'# source {os.path.basename(src)} sha256 {page_sha}; kit {kit[:9]} suite {suite[:10]}; suite assessAdmissions, Registered, '
             f'intake items aside; counts are distinct rules; pair totals in the last comment line\n')
    tmp = out + '.new'
    with open(tmp, 'w') as f:
        f.write(head + summary)
    os.replace(tmp, out)
    return 'admit: wrote ' + out
