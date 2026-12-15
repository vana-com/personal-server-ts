"""launch_table.py: lists every program the gate folder's own files start, derived from the files, and prints GUARANTEE.md's
launch table. `python3 -I launch_table.py` prints the table (the table cell of test_gate_table.py compares GUARANTEE.md with it
row by row, so the table in the document is this program's output and nothing a person typed).

What counts (tests excluded):
 - a shell file: every word in command position (start of a line, after ; & | ( { ` $( then do else if !, after a case pattern),
   after the leading NAME=value words are dropped, that is not a shell builtin or keyword. A word that is a variable
   ("$GATE_PY", "$GATE_GIT", "$GIT", "$GATE_NODE") is the program the variable names. The functions of node-env.sh that start a
   program are listed as that program: gate_node_launch is node (under timeout and env), gate_git is git. Heredoc bodies are Python
   or text, not shell commands, and are skipped (the line that opens one is scanned). The && and || inside [[ ]] are not separators (a $(...) inside one is code); (( )) and quoted text are not command position.
 - a Python file: every subprocess call, os.exec*, os.system, os.popen, os.spawn*, Popen, with the text of its program argument.
 - a JavaScript file: every child_process call.
A line is a launch site when it has at least one program. Programs found on PATH by name are listed as such: they are not bound."""
import os, re, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SKIP_FILES = ('GUARANTEE.md', 'README.md', 'package.json')
BUILTINS = set('''echo printf return exit read local export unset set shift cd source . eval trap mapfile declare typeset case esac for in done fi then
else elif do while until if break continue wait true false : [[ ]] [ ] test let readonly getopts umask pwd pushd popd type command hash exec
function select time ! { } ( ) (( ))'''.split())
# functions of this folder's shell files that are not programs themselves (they start programs only through the ones listed below)
FUNCTIONS = set('''gate_py_once gate_invert_case gate_case_clear gate_node_env gate_node_done gate_node_perm cache_ok cleanup gate_gain'''.split())
VAR_PROGRAMS = {'GATE_PY': 'python3', 'GATE_NODE': 'node', 'GATE_GIT': 'git', 'GIT': 'git', 'PSR': None}
GIT_VERBS = ('archive', 'cat-file', 'show', 'rev-parse', 'status', 'worktree add', 'worktree prune', 'grep', 'diff')


def _clean(line, state):
    """One shell line with the text of quotes and comments removed, as (code, state). `state` is the stack of quotes and command
    substitutions a line left open (a multi-line string: its lines are not commands; a `"$(dirname ...)"` inside double quotes IS
    code). Quoted text becomes Q, except a double-quoted bare variable ("$NAME"), which stays. [[ ]] and (( )) content and
    ${NAME:?message} text are dropped."""
    stack, out, i, n = list(state or ()), [], 0, len(line)
    while i < n:
        c, top = line[i], (stack[-1] if stack else None)
        if top == "'":
            if c == "'":
                stack.pop()
            i += 1
        elif top == '"':
            if c == '\\':
                i += 2
            elif c == '"':
                stack.pop(); i += 1
            elif line.startswith('$(', i):
                out.append('$('); stack.append('('); i += 2
            else:
                i += 1
        else:
            m = re.match(r'"(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)"', line[i:])
            if c == '#' and (i == 0 or line[i - 1] in ' \t;('):
                break
            if c == "'":
                out.append('Q'); stack.append("'"); i += 1
            elif m:
                out.append(m.group(1).strip('"')); i += len(m.group(0))
            elif c == '"':
                out.append('Q'); stack.append('"'); i += 1
            elif c == '\\':
                out.append('Q'); i += 2
            elif line.startswith('$(', i):
                out.append('$('); stack.append('('); i += 2
            elif c == '(':
                out.append(c); stack.append('('); i += 1
            elif c == ')':
                out.append(c)
                if stack and stack[-1] == '(':
                    stack.pop()
                i += 1
            else:
                out.append(c); i += 1
    code = ''.join(out)
    code = re.sub(r'\[\[(.*?)\]\]', lambda m: '[[' + m.group(1).replace('&&', ' ').replace('||', ' ') + ']]', code)   # tests: their && and || are not command separators; a $(...) in one is code
    code = re.sub(r'\(\(.*?\)\)', '(())', code)
    code = re.sub(r'\$\{[^}]*:\?[^}]*\}', '${}', code)
    return code, tuple(stack)


def _words(code):
    """The command-position words of one cleaned shell line."""
    code = re.sub(r'\b(?:exec|command(?! -v))\s+', '', code)           # `exec timeout ...`: the program is the next word
    code = re.sub(r'(?<![\w$])[A-Za-z_][A-Za-z0-9_]*\+?=\([^()]*\)', '', code)                        # array assignments
    code = re.sub(r'(?<![\w$])[A-Za-z_][A-Za-z0-9_]*\+?=(?=\$\()', '', code)                       # NAME=$(...): the substitution is code
    code = re.sub(r'(?<![\w$])[A-Za-z_][A-Za-z0-9_]*=(?!\$\()\S*\s+(?=\S)', '', code)       # NAME=value words before a command
    out = []
    sep = r'(?:^|[;&|{`]|(?<!=)\(|\$\(|\bthen\b|\bdo\b|\belse\b|\bif\b|!|(?<=\s)[\w*|]+\))\s*'
    for m in re.finditer(sep + r'((?:[A-Za-z_./]|\$(?!\())[\w./${}-]*)(\s*\(\))?', code):
        if m.group(2) or code[m.end(1):m.end(1) + 2] == '+=' or code[m.end(1):m.end(1) + 1] in ('=', '['):
            continue   # a function definition, an assignment, an array element
        if code[m.start(1) - 1:m.start(1)] == '{' and code[m.start(1) - 2:m.start(1) - 1] == '$':
            continue   # ${NAME ...}
        out.append(m.group(1))
    # a program that another one starts: env [-i] [NAME=value ...] PROGRAM, timeout DURATION PROGRAM
    for m in re.finditer(r'\benv\b((?:\s+(?:-\w+|Q|[A-Za-z_]\w*=\S*))*)\s+([A-Za-z_./$][\w./${}-]*)', code):
        out.append(m.group(2))
    for m in re.finditer(r'\btimeout\b\s+(\S+)\s+([A-Za-z_./$][\w./${}-]*)', code):
        out.append(m.group(2))
    return out


def sh_programs(code):
    progs = []
    for w in _words(code):
        bare = w.strip('${}')
        if w in BUILTINS or bare in FUNCTIONS or w == 'Q':
            continue
        if w.startswith('$'):
            name = VAR_PROGRAMS.get(bare)
            if name:
                progs.append(name)
            elif bare == 't':
                progs.append('timeout')
            else:
                progs.append(f'${bare}')
            continue
        if w == 'gate_node_launch':
            progs.append('node (gate_node_launch)')
        elif w == 'gate_git':
            progs.append('git (gate_git)')
        elif w.startswith(('/', './')):
            progs.append(w)
        elif '=' not in w:
            progs.append(os.path.basename(w))
    seen = []
    for p in progs:
        if p not in seen:
            seen.append(p)
    return seen


PY_LAUNCH = re.compile(r'\b(?:subprocess\.(?:run|Popen|check_output|check_call|call|getoutput)|os\.(?:exec\w*|system|popen|spawn\w*)|Popen)\(')
JS_LAUNCH = re.compile(r'(?<![\w.])(?:execFileSync|execSync|spawnSync|spawn|execFile|fork)\s*\(|\b(?:child_process|cp)\.(?:exec\w*|spawn\w*|fork)\s*\(')


def sites():
    """[(file, line number, kind, programs, text)] for every launch line of the gate folder's own files."""
    out = []
    for n in sorted(os.listdir(HERE)):
        if n.startswith('test') or n in SKIP_FILES or not os.path.isfile(os.path.join(HERE, n)):
            continue
        lines = open(os.path.join(HERE, n)).read().splitlines()
        heredoc, state = None, None
        for i, line in enumerate(lines, 1):
            if n.endswith('.sh'):
                if heredoc:
                    if line.strip() == heredoc:
                        heredoc = None
                    continue
                if state is None and line.lstrip().startswith('#'):
                    continue
                m = re.search(r"<<-?\s*'(\w+)'", line)
                code, state = _clean(line, state)
                progs = sh_programs(code)
                if m:
                    heredoc = m.group(1)
                if progs:
                    out.append((n, i, 'sh', progs, line.strip()))
            elif n.endswith('.py'):
                if line.lstrip().startswith('#'):
                    continue
                m = PY_LAUNCH.search(line)
                if m:
                    arg = line[m.end():].strip().lstrip('[').strip()
                    elems = []
                    for part in arg.split(','):
                        part = part.strip().rstrip(']').strip()
                        if re.fullmatch(r"'[^']*'", part) and (elems or True):
                            elems.append(part)
                            continue
                        if not elems:
                            elems.append(part)
                        break
                    out.append((n, i, 'py', [', '.join(elems)], line.strip()))
            elif n.endswith(('.mts', '.mjs', '.js')):
                code = line.split('//', 1)[0]
                if JS_LAUNCH.search(code):
                    out.append((n, i, 'js', ['child_process'], line.strip()))
    return out


def launch_sites():
    return [f'{n}:{i}' for n, i, *_ in sites()]


HOW = {
    'python3': ('the python gate.py recorded (`GATE_PY`; a preset one that differs from the answer refuses)', '`-I`', 'caller env', 'caller cwd'),
    'node': ('the node gate.py recorded (`GATE_NODE`, absolute; version pinned)', 'see the gate_node_launch row', 'see the gate_node_launch row', 'see the gate_node_launch row'),
    'node (gate_node_launch)': ('node-env.sh `gate_node_launch` (the node gate.py recorded)', '`--permission --allow-worker`, read and write lists named by the call (write: home, tmp, ask only); never child process, addons or WASI',
                                '`env -i`: PATH=/usr/bin:/bin, HOME, LANG=C, TMPDIR (fresh empty folders), TSX_TSCONFIG_PATH, the target\'s dummy settings, what the call names', 'fresh empty `GATE_RUN_TMP/cwd`'),
    'git (gate_git)': ('node-env.sh `gate_git` (the git gate.py recorded, `GATE_GIT`)', '`--no-pager --no-optional-locks`', '`env -i`: PATH=/usr/bin:/bin, LANG=C, HOME=/, no GIT_*, no system or global config', 'caller cwd (`-C repo`)'),
    'git': ('the git on PATH, resolved once to its real path (`GIT`)', 'read-only commands', 'caller env', 'caller cwd (`-C repo`)'),
    'timeout': ('PATH (not bound)', 'the time limit, then the command', 'the caller\'s, passed to `env -i`', 'the subshell\'s: the empty cwd'),
    'env': ('PATH (not bound)', '`-i` and the names given', 'cleared', 'as the caller'),
}
PATHPROG = ('found on PATH by name (not bound)', 'as written', 'caller env', 'caller cwd')
PYHOW = {
    ('admit_write.py', "'nice', 'bash'"): ('`nice bash run.sh`: both found on PATH (not bound)', 'none', '`_child_env`: PATH, HOME, TMPDIR, LANG, PDPP_GATE_*, ADMIT_SUMMARY, PDPP_GATE_EXPECT_DIGEST, GATE_PY', '`/`'),
    ('gate.py', 'path'): ('the binary being recorded (node, git; its real path)', '`--version`', 'empty', '`/`'),
    ('gate.py', '_git_path()'): ('the git of this judgement (`_git_record`: resolved once, hashed before it first ran)', '`--no-optional-locks -C repo`, read-only commands', '`CLEAN_ENV`: fixed PATH, HOME, LANG, no GIT_*, no system or global config', '`/` (`-C repo`)'),
    ('git_replay.py', '*base'): ('the git argument (`GATE_GIT`)', '`--no-pager --no-optional-locks -C repo`, then only the closed grammar of `question_ok` (rev-parse, cat-file, grep); `HEAD` check first', 'fixed: PATH, LANG, HOME=/, no GIT_*, no system or global config', '`/` (`-C repo`)'),
}


def describe(n, kind, progs, text):
    how, flags, env, cwd = [], [], [], []
    if kind == 'py':
        key = (n, progs[0])
        k = PYHOW.get(key) or ('UNCLASSIFIED: add it to PYHOW in launch_table.py',) * 4
        return k
    if kind == 'js':
        return ('UNCLASSIFIED',) * 4
    for p in progs:
        h = HOW.get(p, PATHPROG)
        if p == 'git (gate_git)':
            verbs = [v for v in GIT_VERBS if re.search(r'(?<![\w-])' + v + r'(?![\w-])', text)]
            h = (h[0], h[1] + (' ' + ', '.join(f'`{v}`' for v in verbs) if verbs else ''), h[2], h[3])
        if p == 'git':
            verbs = [v for v in GIT_VERBS if re.search(r'(?<![\w-])' + v + r'(?![\w-])', text)]
            h = (h[0], ', '.join(f'`{v}`' for v in verbs) or h[1], h[2], h[3])
        if len(progs) == 1:
            how, flags, env, cwd = [h[0]], [h[1]], [h[2]], [h[3]]
        else:
            how.append(f'{p}: {h[0]}'); flags.append(f'{p}: {h[1]}'); env.append(f'{p}: {h[2]}'); cwd.append(f'{p}: {h[3]}')
    return ('; '.join(how), '; '.join(flags), '; '.join(env), '; '.join(cwd))


def rows():
    out = []
    for n, i, kind, progs, text in sites():
        how, flags, env, cwd = describe(n, kind, progs, text)
        esc = lambda s: s.replace('|', '\\|')   # noqa: E731
        out.append(f'| `{n}:{i}` | {esc(", ".join(progs))} | {esc(how)} | {esc(flags)} | {esc(env)} | {esc(cwd)} |')
    return out


def table():
    head = ['| file:line | programs | resolved how | flags | env | working folder |', '|---|---|---|---|---|---|']
    return '\n'.join(head + rows()) + '\n'


if __name__ == '__main__':
    sys.stdout.write(table())
