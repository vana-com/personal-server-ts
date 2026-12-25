#!/usr/bin/env node
// Writes build-identity.json into each given directory, so a packaged build
// reports the commit it was built from (src/build-identity.ts reads it).
//
//   node write-build-identity.mjs <dir>...
//
// The commit comes from PERSONAL_SERVER_BUILD_COMMIT and
// PERSONAL_SERVER_BUILD_DIRTY ("true" or "false") when the build sets them
// (an image build has no .git), else from git in this package's checkout.
// When neither is known, any old file is removed and none is written: the
// server then reports no build rather than a guessed one.
import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const FILE = "build-identity.json";
const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;

function git(args) {
  try {
    return execFileSync("git", args, {
      cwd: dirname(fileURLToPath(import.meta.url)),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return undefined;
  }
}

function fromEnv(env) {
  const commit = env.PERSONAL_SERVER_BUILD_COMMIT;
  if (commit === undefined || commit === "") return undefined;
  if (!COMMIT.test(commit)) {
    throw new Error(
      `PERSONAL_SERVER_BUILD_COMMIT is not a full commit id: ${commit}`,
    );
  }
  const dirty = env.PERSONAL_SERVER_BUILD_DIRTY;
  if (dirty !== "true" && dirty !== "false") {
    throw new Error(
      'PERSONAL_SERVER_BUILD_COMMIT is set, so PERSONAL_SERVER_BUILD_DIRTY must be "true" or "false".',
    );
  }
  return { commit, dirty: dirty === "true" };
}

function fromGit() {
  const commit = git(["rev-parse", "HEAD"])?.trim();
  if (commit === undefined || !COMMIT.test(commit)) return undefined;
  const status = git(["status", "--porcelain", "--untracked-files=no"]);
  if (status === undefined) return undefined;
  return { commit, dirty: status.trim().length > 0 };
}

const dirs = process.argv.slice(2);
if (dirs.length === 0) {
  console.error("usage: node write-build-identity.mjs <dir>...");
  process.exit(2);
}
const identity = fromEnv(process.env) ?? fromGit();
for (const dir of dirs) {
  const path = join(dir, FILE);
  if (identity) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(path, `${JSON.stringify(identity)}\n`);
  } else {
    rmSync(path, { force: true });
  }
}
console.log(
  identity
    ? `build identity ${identity.commit}${identity.dirty ? " (dirty)" : ""} -> ${dirs.join(", ")}`
    : "build identity unknown: none written",
);
