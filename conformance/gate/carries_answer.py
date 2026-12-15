"""carries_answer.py ASKED CARRIES SUITE KIT: answers the carry questions the admission's node pass asked (round 10: that node starts no
child process; round 11: it cannot write its own answers either).

ASKED is the file node wrote in its own write-only folder: one question per line ("kind then now": kind suite or kit, two 40-hex
heads), every question the pass asked, once each, in the order it asked them; it is untrusted input, and a missing file is no
question. CARRIES is the answers file in the folder node may only read:
  {"suite": SUITE, "kit": KIT, "qhash": sha256 of the questions joined by newlines, "answers": {"kind then now": true|false}}
It is built from scratch from ASKED each time: no entry of an earlier file is read or kept, so nothing node wrote can stay in it. Each
answer is gate.py's own rule (gate.carries) over the gate's own repos; a question whose "now" is not the counted run's head for its
kind, or that is not well formed, is answered false.

Exit 0: CARRIES was (re)written for these questions, so run node again. Exit 10: CARRIES on disk is exactly what these questions give
now (compared as a whole with the answers just computed, its qhash being the hash of ASKED, same set and order, for these two heads):
the pass that asked them saw only real answers, and it is final.
Any other exit is a refusal."""
import hashlib, json, os, sys
sys.dont_write_bytecode = True   # nothing is written into the gate folder
import importlib.util as _ilu
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = _ilu.spec_from_file_location('gate', os.path.join(HERE, 'gate.py'))
gate = _ilu.module_from_spec(_spec); _spec.loader.exec_module(gate)
MAX_QUESTIONS = 2000


def asked(path):
    try:
        data = open(path, 'rb').read(1 << 20).decode()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError):
        raise SystemExit('carries_answer: the questions file is not readable text')
    lines = data.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    if len(lines) > MAX_QUESTIONS or len(set(lines)) != len(lines):
        raise SystemExit('carries_answer: too many questions, or one asked twice')
    return lines


def qhash(lines):
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest()


def main(needs, carries, suite, kit):
    heads = {'suite': suite, 'kit': kit}
    if not (gate.HEX40.fullmatch(suite) and gate.HEX40.fullmatch(kit)):
        print('carries_answer: SUITE and KIT must be 40-hex commits', file=sys.stderr)
        return 2
    lines = asked(needs)
    want = qhash(lines)
    p = gate.official(required=False)
    answers = {}
    for line in lines:
        parts = line.split(' ')
        ok = len(parts) == 3 and parts[0] in heads and gate.HEX40.fullmatch(parts[1]) and parts[2] == heads[parts[0]]
        try:
            answers[line] = bool(ok and gate.carries(p, parts[0], parts[1], parts[2]))
        except gate.Refused:
            answers[line] = False
    doc = {'suite': suite, 'kit': kit, 'qhash': want, 'answers': answers}
    try:
        if json.load(open(carries)) == doc:
            return 10   # the file on disk is exactly what these questions give now (it is compared, never trusted)
    except (OSError, ValueError):
        pass
    tmp = carries + '.new'
    with open(tmp, 'w') as f:
        json.dump(doc, f)
    os.replace(tmp, carries)
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 5:
        print('usage: carries_answer.py ASKED CARRIES SUITE KIT', file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
