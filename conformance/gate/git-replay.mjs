// git-replay.mjs: a preload (node --import) for conformance/scripts/repin-static-rows.mjs, which runs git through
// child_process.execFileSync. No node process of the gate may start a child, so this node runs without the child-process permission
// and git is run outside it. The preload replaces execFileSync with an answer book: every `git -C REPO ARGS` the script asks is looked
// up in GIT_REPLAY (a JSON file {commit, qhash, answers: {"<JSON of ARGS>": {status, stdout, stderr}}}, written by git_replay.py in
// a folder this process can only read, and bound to GIT_REPLAY_COMMIT); a question the book does not hold fails like a git that
// exited non-zero (status 98). Round 11: every question asked (answered or not) is written once, in order, to GIT_REPLAY_ASKED (a
// folder this process may write and which holds nothing else) when the process exits; the wrapper (static-rows-env.sh) answers that
// whole list from scratch and runs the script again until the answers cover exactly the questions asked: that last pass saw only real
// answers. Any other child_process call fails.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";

const require = createRequire(import.meta.url);
const cp = require("node:child_process");
const { GIT_REPLAY: book, GIT_REPLAY_ASKED: askedFile, GIT_REPLAY_REPO: repo, GIT_REPLAY_COMMIT: commit } = process.env;
if (!(book && askedFile && repo && commit)) {
  throw new Error("git-replay: GIT_REPLAY, GIT_REPLAY_ASKED, GIT_REPLAY_REPO and GIT_REPLAY_COMMIT are required");
}
const doc = JSON.parse(readFileSync(book, "utf8"));
if (doc.commit !== commit || typeof doc.answers !== "object" || doc.answers === null) {
  throw new Error(`git-replay: the answer book is not for commit ${commit}`);
}
const answers = doc.answers;
const asked = [];
const seen = new Set();
cp.execFileSync = (file, args, options) => {
  if (file !== "git" || !Array.isArray(args) || args[0] !== "-C" || args[1] !== repo) {
    throw new Error(`git-replay: only git -C ${repo} is answered`);
  }
  const ask = args.slice(2);
  const key = JSON.stringify(ask);
  if (!seen.has(key)) {
    seen.add(key);
    asked.push(ask);
  }
  const a = Object.hasOwn(answers, key) ? answers[key] : undefined;
  if (a === undefined) {
    throw Object.assign(new Error("git-replay: not answered yet"), { status: 98, stderr: "" });
  }
  if (a.status !== 0) {
    throw Object.assign(new Error(`git ${ask.join(" ")} exited ${a.status}`), { status: a.status, stderr: a.stderr });
  }
  return options?.encoding ? a.stdout : Buffer.from(a.stdout);
};
for (const name of ["exec", "execSync", "execFile", "spawn", "spawnSync", "fork"]) {
  if (name in cp) {
    cp[name] = () => {
      throw new Error(`git-replay: child_process.${name} is not available`);
    };
  }
}
syncBuiltinESMExports();
process.on("exit", () => {
  writeFileSync(askedFile, JSON.stringify(asked));
});
