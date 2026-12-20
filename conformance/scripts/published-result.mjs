#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const isCommit = (value) => typeof value === "string" && /^[0-9a-f]{40}$/u.test(value);

function readJson(file) {
  try { return { value: JSON.parse(readFileSync(file, "utf8")) }; }
  catch (error) { return error?.code === "ENOENT" ? { missing: true } : { invalid: true }; }
}

export function publishedResult(root, head) {
  const reports = path.join(root, "conformance", "reports");
  const run = readJson(path.join(reports, "run.json"));
  if (!isCommit(head)) {
    return { code: "unknown", message: "Could not determine the checked-out Personal Server commit." };
  }
  if (run.missing) {
    const legacy = readJson(path.join(reports, "provenance.json")).value?.personalServer?.commit;
    return isCommit(legacy)
      ? { code: "legacy", message: "Only a pre-v3 result is published: Personal Server " + legacy + "; code under check " + head +
          ". Publish the thin kit's run.json and assessment.json from the same finished run." }
      : { code: "missing", message: "No published thin-kit result for Personal Server " + head +
          ": conformance/reports/run.json is missing." };
  }
  const published = run.value?.subject?.pins?.product;
  if (!isCommit(published)) {
    return { code: "unknown", message: "The published run.json does not name an exact Personal Server commit; code under check " + head + "." };
  }
  const assessment = readJson(path.join(reports, "assessment.json"));
  if (!["complete", "failed"].includes(run.value.status) || ![0, 1, 2].includes(run.value.exit) ||
      run.value.cleanup?.ok !== true ||
      !assessment.value || typeof assessment.value !== "object" || Array.isArray(assessment.value)) {
    return { code: "incomplete", message: "Published result " + published + " is incomplete or has unconfirmed cleanup; code under check " +
      head + ". Publish run.json and assessment.json from the same finished run." };
  }
  if (published !== head) {
    return { code: "stale", message: "Published conformance result describes Personal Server " + published +
      "; code under check is " + head + ". Re-measure and publish before claiming conformance for this commit." };
  }
  return { code: "current", message: "Published conformance result names this Personal Server commit: " + head + "." };
}

export const exitCode = (result, strict) => strict && result.code !== "current" ? 1 : 0;

export function main(argv, root = fileURLToPath(new URL("../../", import.meta.url))) {
  if (argv.some((arg) => arg !== "--strict" && arg !== "--annotate")) {
    console.error("Usage: node conformance/scripts/published-result.mjs [--strict] [--annotate]");
    return 64;
  }
  let head;
  try {
    head = execFileSync("git", ["-C", root, "rev-parse", "--verify", "HEAD^{commit}"], {
      encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch { /* publishedResult reports the unresolved checked-out commit */ }
  const result = publishedResult(root, head);
  if (result.code === "current") console.log(result.message);
  else if (argv.includes("--annotate")) console.log("::warning title=Published conformance result::" + result.message);
  else console.warn(result.message);
  return exitCode(result, argv.includes("--strict"));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = main(process.argv.slice(2));
}
