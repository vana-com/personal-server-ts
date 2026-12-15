"""carries_answer.py NEEDS CARRIES SUITE KIT: answers the carry questions the admission's node pass could not answer (round 10: that
node starts no child process). NEEDS holds one question per line, "kind then now" (kind suite or kit, two 40-hex heads); CARRIES is the
answers file the next pass reads: {"suite": SUITE, "kit": KIT, "answers": {"kind then now": true|false}}. Each answer is gate.py's
own rule (gate.carries) over the gate's own repos. A question whose "now" is not the counted run's head for its kind, or that is not
well formed, is answered false: nothing else is asked. Exit 0 only when the file was written."""
import json, os, sys
sys.dont_write_bytecode = True   # nothing is written into the gate folder
import importlib.util as _ilu
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = _ilu.spec_from_file_location('gate', os.path.join(HERE, 'gate.py'))
gate = _ilu.module_from_spec(_spec); _spec.loader.exec_module(gate)


def main(needs, carries, suite, kit):
    heads = {'suite': suite, 'kit': kit}
    try:
        doc = json.load(open(carries))
        answers = doc['answers']
        assert isinstance(answers, dict) and doc['suite'] == suite and doc['kit'] == kit
    except (OSError, ValueError, KeyError, AssertionError):
        print('carries_answer: the answers file is not the one this run made', file=sys.stderr)
        return 1
    p = gate.official(required=False)
    for line in open(needs).read().splitlines():
        parts = line.split(' ')
        if line in answers:
            continue
        ok = len(parts) == 3 and parts[0] in heads and gate.HEX40.fullmatch(parts[1]) and parts[2] == heads[parts[0]]
        try:
            answers[line] = bool(ok and gate.carries(p, parts[0], parts[1], parts[2]))
        except gate.Refused:
            answers[line] = False
    tmp = carries + '.new'
    with open(tmp, 'w') as f:
        json.dump({'suite': suite, 'kit': kit, 'answers': answers}, f)
    os.replace(tmp, carries)
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 5:
        print('usage: carries_answer.py NEEDS CARRIES SUITE KIT', file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
