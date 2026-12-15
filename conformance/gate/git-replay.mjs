// git-replay.mjs: a preload (node --import) for conformance/scripts/repin-static-rows.mjs, which runs git through
// child_process.execFileSync. Round 10: no node process of the gate may start a child, so this node runs without the child-process
// permission and git is run outside it. The preload replaces execFileSync with an answer book: every `git -C REPO ARGS` the script
// asks is looked up in GIT_REPLAY (a JSON file {"<JSON of ARGS>": {status, stdout, stderr}}); a question the book does not hold is
// written to GIT_REPLAY_NEEDS (JSON list of ARGS lists) when the process exits and fails like a git that exited non-zero. The wrapper
// (static-rows-env.sh) runs git for each listed question and runs the script again until a pass lists none: the last pass saw only
// real answers. Any other child_process call fails.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";

const require = createRequire(import.meta.url);
const cp = require("node:child_process");
const { GIT_REPLAY: book, GIT_REPLAY_NEEDS: needsFile, GIT_REPLAY_REPO: repo } = process.env;
if (!(book && needsFile && repo)) {
  throw new Error("git-replay: GIT_REPLAY, GIT_REPLAY_NEEDS and GIT_REPLAY_REPO are required");
}
const answers = JSON.parse(readFileSync(book, "utf8"));
const needs = [];
cp.execFileSync = (file, args, options) => {
  if (file !== "git" || !Array.isArray(args) || args[0] !== "-C" || args[1] !== repo) {
    throw new Error(`git-replay: only git -C ${repo} is answered`);
  }
  const ask = args.slice(2);
  const a = answers[JSON.stringify(ask)];
  if (a === undefined) {
    needs.push(ask);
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
  if (needs.length > 0) {
    writeFileSync(needsFile, JSON.stringify(needs));
  }
});
