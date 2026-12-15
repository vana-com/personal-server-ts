"""git_replay.py REPO BOOK NEEDS GIT: runs, outside node, the git questions the static-rows pass could not answer (git-replay.mjs).
NEEDS is a JSON list of argument lists ("git -C REPO <args>"); each answer is added to the JSON file BOOK as
{"<JSON of args>": {status, stdout, stderr}}. Only read-only commands are run (rev-parse, cat-file, grep), none that names another
repository, config, a file to read patterns from, or a program to run; anything else is answered as a git that failed. GIT is the
git gate.py resolved. Exit 0 when BOOK was written."""
import json, os, subprocess, sys
sys.dont_write_bytecode = True
ALLOWED = ('rev-parse', 'cat-file', 'grep')
REFUSED = ('-C', '-c', '--git-dir', '--work-tree', '--exec-path', '--no-index', '-f', '--file', '--open-files-in-pager', '--output', '--ext-diff', '--textconv')


def refused(args):
    if not (isinstance(args, list) and args and all(isinstance(a, str) for a in args)) or args[0] not in ALLOWED:
        return True
    return any(a in REFUSED or a.startswith('-O') or a.startswith('--git-dir=') or a.startswith('--work-tree=') or a.startswith('--open-files-in-pager=')
               or a.startswith('--exec-path=') or a.startswith('--file=') for a in args[1:])


def main(repo, book, needs, git):
    if not (os.path.isabs(repo) and os.path.isabs(git) and os.path.isabs(book) and os.path.isabs(needs)):
        print('git_replay: absolute paths only', file=sys.stderr)
        return 2
    answers = json.load(open(book))
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': os.path.dirname(book), 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'}
    for args in json.load(open(needs)):
        key = json.dumps(args, separators=(',', ':'), ensure_ascii=False)   # JSON.stringify's spelling
        if key in answers:
            continue
        if refused(args):
            answers[key] = {'status': 128, 'stdout': '', 'stderr': 'git_replay: not a question the gate answers'}
            continue
        r = subprocess.run([git, '-C', repo, *args], capture_output=True, timeout=120, env=env, cwd='/')
        answers[key] = {'status': r.returncode, 'stdout': r.stdout.decode('utf-8', errors='replace'), 'stderr': r.stderr.decode('utf-8', errors='replace')[-2000:]}
    tmp = book + '.new'
    with open(tmp, 'w') as f:
        json.dump(answers, f)
    os.replace(tmp, book)
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 5:
        print('usage: git_replay.py REPO BOOK NEEDS GIT', file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
