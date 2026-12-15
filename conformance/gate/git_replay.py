"""git_replay.py REPO BOOK ASKED GIT COMMIT: runs, outside node, the git questions the static-rows pass asked (git-replay.mjs).

ASKED is the JSON file node wrote in its own write-only folder: a list of argument lists ("git -C REPO <args>"), every question
the pass asked, once each, in the order asked. It is untrusted input. BOOK is the answer book in the folder node may only read:
  {"commit": COMMIT, "qhash": sha256 of the canonical JSON of the questions, "answers": {"<JSON of args>": {status, stdout, stderr}}}
It is built from scratch from ASKED every time (no entry of an earlier book is read or kept), and it is bound to the server commit
it was answered at: REPO's HEAD must be COMMIT, else this refuses.

Only three kinds of question are run, each from a closed grammar (see QUESTION below): every token is from a fixed set or is one
operand that cannot start with "-"; anything else, whatever it looks like (combined short flags, an abbreviated long option, a
pathspec with magic), is answered as a git that failed and is never run. git runs with --no-pager and --no-optional-locks, the
recorded git binary, an environment of its own (no GIT_* of the caller; no system or global configuration) and "--" before paths.

Exit 0: BOOK was (re)written for these questions: run node again. Exit 10: BOOK on disk is exactly what these questions give now at
this commit (compared as a whole): the pass that asked them saw only real answers, and it is final. Any other exit is a refusal."""
import hashlib, json, os, re, subprocess, sys
sys.dont_write_bytecode = True
MAX_QUESTIONS = 500
REV = r'(?:[0-9a-f]{7,40}|HEAD)(?::[A-Za-z0-9_@+][A-Za-z0-9_./@+-]*)?(?:\^\{tree\})?'   # a commit, HEAD, or COMMIT:path (a tree), never starting with "-"
HEX = r'[0-9a-f]{40}'
PATHSPEC = r'(?::!)?[A-Za-z0-9_.*/@+][A-Za-z0-9_.*/@+{},\[\]-]*'   # a path, or an exclusion ":!path": no other pathspec magic
PATTERN = r'[^\x00-\x1f\x7f-][^\x00-\x1f\x7f]*'                    # one pattern; never starts with "-"


def question_ok(args):
    """True when ARGS (everything after `git -C REPO`) is one of the questions the static-rows script asks, spelled exactly."""
    if not (isinstance(args, list) and args and len(args) <= 400 and all(isinstance(a, str) and 0 < len(a) <= 4096 for a in args)):
        return False
    cmd, rest = args[0], args[1:]
    if cmd == 'rev-parse':
        # rev-parse HEAD | rev-parse [--verify [-q]] REV
        if len(rest) == 1:
            return re.fullmatch(REV, rest[0]) is not None
        if rest[:1] == ['--verify'] and len(rest) in (2, 3):
            return (len(rest) == 2 or rest[1] == '-q') and re.fullmatch(REV, rest[-1]) is not None
        return False
    if cmd == 'cat-file':
        # cat-file -e REV | cat-file blob 40-HEX
        return (len(rest) == 2 and rest[0] == '-e' and re.fullmatch(REV, rest[1]) is not None) or \
               (len(rest) == 2 and rest[0] == 'blob' and re.fullmatch(HEX, rest[1]) is not None)
    if cmd == 'grep':
        # grep -n -E PATTERN [HEAD] -- PATHSPEC...
        if rest[:2] != ['-n', '-E'] or len(rest) < 4:
            return False
        rest = rest[2:]
        if re.fullmatch(PATTERN, rest[0]) is None:
            return False
        rest = rest[1:]
        if rest[:1] == ['HEAD']:
            rest = rest[1:]
        return rest[:1] == ['--'] and len(rest) >= 2 and all(re.fullmatch(PATHSPEC, a) is not None for a in rest[1:])
    return False


def qhash(questions):
    return hashlib.sha256(json.dumps(questions, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def key_of(args):
    return json.dumps(args, separators=(',', ':'), ensure_ascii=False)   # JSON.stringify's spelling


def main(repo, book, asked, git, commit):
    if not (all(os.path.isabs(x) for x in (repo, book, asked, git)) and re.fullmatch(HEX, commit)):
        print('git_replay: absolute paths and a 40-hex commit only', file=sys.stderr)
        return 2
    try:
        questions = json.load(open(asked)) if os.path.exists(asked) else []
    except (OSError, ValueError):
        print('git_replay: the questions file is not JSON', file=sys.stderr)
        return 2
    if not (isinstance(questions, list) and len(questions) <= MAX_QUESTIONS and len({key_of(q) for q in questions}) == len(questions)):
        print('git_replay: too many questions, or one asked twice', file=sys.stderr)
        return 2
    want = qhash(questions)
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': '/', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_REPLACE_OBJECTS': '1'}
    base = [git, '--no-pager', '--no-optional-locks', '-C', repo]
    head = subprocess.run([*base, 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=60, env=env, cwd='/')
    if head.returncode != 0 or head.stdout.strip() != commit:
        print(f'git_replay: {repo} is not at commit {commit}', file=sys.stderr)
        return 2
    answers = {}
    for args in questions:
        if not question_ok(args):
            answers[key_of(args)] = {'status': 128, 'stdout': '', 'stderr': 'git_replay: not a question the gate answers'}
            continue
        r = subprocess.run([*base, *args], capture_output=True, timeout=120, env=env, cwd='/')
        answers[key_of(args)] = {'status': r.returncode, 'stdout': r.stdout.decode('utf-8', errors='replace'), 'stderr': r.stderr.decode('utf-8', errors='replace')[-2000:]}
    doc = {'commit': commit, 'qhash': want, 'answers': answers}
    try:
        if json.load(open(book)) == doc:
            return 10   # the book on disk is exactly what these questions give now (compared as a whole, never trusted)
    except (OSError, ValueError):
        pass
    tmp = book + '.new'
    with open(tmp, 'w') as f:
        json.dump(doc, f)
    os.replace(tmp, book)
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 6:
        print('usage: git_replay.py REPO BOOK ASKED GIT COMMIT', file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
