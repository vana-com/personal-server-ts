#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Check that what the static "does not apply" rows say about Vana Account still reads true on the Account tree a run
// executed, so the rows can cite that tree's commit instead of a constant.
//
// The rows say Account makes no declaration retrieval: its only outbound request toward a Personal Server is a
// credential-free HEAD of the AS metadata document, and no other fetch in apps/account/src or packages names a declaration
// (vana-ps-inapplicable.ts, NO_DECLARATION_RETRIEVAL). A person read that in the files below. This script decides
// whether the Account tree under assessment still reads the same, by two tests:
//   1. The files in Account's consent code that can make an outbound request, and every file of apps/account/src or
//      packages that has both a fetch call and the word "declaration", are exactly the files read, by path.
//   2. Each of them has a git blob that was read, and the tree has no uncommitted edit under apps or packages.
// When both hold the run records the commit it executed; when either fails the rows that cite Account stay out of the run
// until a person reads the changed file again and updates READ_BLOBS.
//
//   node conformance/scripts/account-reading.mjs --account DIR     prints "ACCOUNT <40-hex commit> holds" (exit 0)
//                                                                  or "ACCOUNT <commit> stale: <reason>" (exit 1)
// Account commits are never written in this file: it names blobs, and the commit comes from the tree the run executed.
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

/**
 * Every version of each Account file a person has read for this evidence: path -> git blob ids. A file's second blob is a
 * later version that was read again and changes nothing the evidence says (http-consent-transport.ts exports mapError;
 * pdpp-authorization-journey.ts parses the Personal Server's refusal of invalid authorization details; recovery-transport.ts
 * calls the authorize review and decision routes of the session it was given, and names no declaration).
 */
export const READ_BLOBS = {
  "apps/account/src/lib/pdpp-consent/browser-grant-ending.ts": ["b5de45910e803a933073caf69b5869cf4599ece7"],
  "apps/account/src/lib/pdpp-consent/cg-flow-context.ts": ["62547aef56ac1f333b5fcd7d7ff2b4c4d9ba3514"],
  "apps/account/src/lib/pdpp-consent/consent-http.ts": ["3d4af8f7d1145b34119de2dd6fa1877119da24b6"],
  "apps/account/src/lib/pdpp-consent/grant-ending.ts": ["7cdd5d8f2d79f723893d3e886842ddc347a093c7"],
  "apps/account/src/lib/pdpp-consent/http-consent-transport.ts": ["22545a86b98c0a2656f6d7db9231dfe911bd68ec", "97bf5b3b747bcf294006e9f54d2bfa72f8db4c1c"],
  "apps/account/src/lib/pdpp-consent/owner-credential.ts": ["58ef4f33c6930d32b21cc0104ad0cff610d8a9c7"],
  "apps/account/src/lib/pdpp-consent/owner-personal-server.ts": ["c8a090d8056adb15eea3428ceb2e9868d93b771a"],
  "apps/account/src/lib/pdpp-consent/owner-sources.ts": ["4faf3a8e088f1ef83210688375b5db91db2fd517"],
  "apps/account/src/lib/pdpp-consent/owner-token-exchange.ts": ["5e0f1f869d8751448d59ef5d5a5dd68435702c48"],
  "apps/account/src/lib/pdpp-consent/recovery-transport.ts": ["81dec4f4efce5faa9d4190100378f890f346a310"],
  "apps/account/src/lib/pdpp-consent/pdpp-authorization-journey.ts": ["1392a5c1b0bd5c78bb7f6ca8724b7a9d73c7291e", "98d0f28556fe9c032cc68f7eacbeac6476fd059b"],
};

const FETCH = "fetchImpl|fetch\\(";
const NOT_TESTS = [":!*test*", ":!*.test.*", ":!*node_modules*"];
const CONSENT_CODE = ["apps/account/src/lib/pdpp-consent", "apps/account/src/app/api/pdpp", "apps/account/src/app/api/pdpp-consent"];

function git(dir, args) {
  try {
    return execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "pipe"] });
  } catch (error) {
    // git grep exits 1 for "no match".
    if (error.status === 1 && typeof error.stdout === "string") return error.stdout;
    throw error;
  }
}

const lines = (text) => text.split("\n").filter(Boolean);

/**
 * { commit, holds, problems[] } for the Account tree in `dir` (a checkout, at `rev`, HEAD by default). `read` is the
 * path -> blob table to compare with; only a test passes another.
 */
export function readAccount(dir, { rev = "HEAD", read = READ_BLOBS } = {}) {
  const commit = git(dir, ["rev-parse", rev]).trim();
  const problems = [];
  if (rev === "HEAD" && git(dir, ["status", "--porcelain", "--untracked-files=no", "--", "apps", "packages"]).trim() !== "") {
    problems.push("the tree has uncommitted edits under apps or packages");
  }
  const found = new Set(lines(git(dir, ["grep", "-l", "-E", FETCH, rev, "--", ...CONSENT_CODE, ...NOT_TESTS])).map((l) => l.slice(rev.length + 1)));
  for (const hit of lines(git(dir, ["grep", "-l", "-E", FETCH, "HEAD", "--", "apps/account/src", "packages", ...NOT_TESTS]))) {
    const path = hit.slice("HEAD:".length);
    if (/declaration/i.test(git(dir, ["show", `HEAD:${path}`]))) found.add(path);
  }
  for (const path of [...found].sort()) {
    if (!(path in read)) problems.push(`${path} makes or names a fetch and was not read`);
  }
  for (const [path, blobs] of Object.entries(read)) {
    // A file that is gone makes no request, and a file that moved shows up above as one that fetches and was not read.
    let now;
    try {
      now = git(dir, ["rev-parse", `${rev}:${path}`]).trim();
    } catch {
      continue;
    }
    if (!blobs.includes(now)) problems.push(`${path} changed since it was read`);
  }
  return { commit, holds: problems.length === 0, problems };
}

/** "<40-hex commit> holds" or "<40-hex commit> stale" as `PDPP_VANA_ACCOUNT_READING` carries it between launcher and run. */
export function readingToken({ commit, holds }) {
  return `${commit} ${holds ? "holds" : "stale"}`;
}

/** The inverse of readingToken; null for anything that is not exactly one. */
export function parseReadingToken(token) {
  const m = /^([0-9a-f]{40}) (holds|stale)$/.exec((token ?? "").trim());
  return m ? { commit: m[1], holds: m[2] === "holds" } : null;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { account: { type: "string" }, rev: { type: "string" } } });
  if (!values.account) {
    process.stderr.write("usage: account-reading.mjs --account DIR [--rev COMMIT]\n");
    process.exit(2);
  }
  const result = readAccount(resolve(values.account), values.rev ? { rev: values.rev } : {});
  process.stdout.write(`ACCOUNT ${result.commit} ${result.holds ? "holds" : `stale: ${result.problems.join("; ")}`}\n`);
  process.exit(result.holds ? 0 : 1);
}
