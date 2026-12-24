// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Run via conformance/sign-statements.sh --run RUNDIR [--run RUNDIR ...] [--dry-run] [--accept-all].
// Options: --suite DIR --slots DIR --declarations DIR --out DIR --config-dir DIR --key FILE --days N --hold ID,ID
// --report FILE --party-id NAME --signer-name NAME --signer-title TITLE --signer-org ORG --now TIMESTAMP.
// To read existing declaration results: --verify-declarations SIGNEDDIR --run RUNDIR [--suite DIR].

import { existsSync, readdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { checkDeclarations as checkWithProfile, main as runWithProfile, runCli } from "./statement-signer-core.mjs";
import { readingSlots } from "./reading-slots.mjs";

export { declarationPayload, declarationRefusals, loadTestRecords, observedDeclarationCaseIds, subjectDigest } from "./statement-signer-core.mjs";

const statementDir = join(dirname(new URL(import.meta.url).pathname), "..", "statements");

function expandRunDirectory(dir) {
  const parent = dirname(dir);
  const prefix = `${basename(dir)}-s`;
  const shards = existsSync(parent)
    ? readdirSync(parent)
        .filter((name) => name.startsWith(prefix) && /^\d+$/u.test(name.slice(prefix.length)) && existsSync(join(parent, name, "run")))
        .sort((a, b) => Number(a.slice(prefix.length)) - Number(b.slice(prefix.length)))
    : [];
  return shards.length === 0 ? [dir] : shards.map((name) => join(parent, name, "run"));
}

function joinedReportPath(runDirs) {
  const names = new Set(runDirs.map((dir) => /^(.*)-s\d+$/u.exec(basename(dirname(dir)))?.[1] ?? null));
  const [name] = [...names];
  if (names.size === 1 && name !== null) {
    const candidate = join(dirname(dirname(runDirs[0])), `${name}.page.json.private.json`);
    return candidate;
  }
  return undefined;
}

const profile = {
  partyId: "Vana Foundation",
  partyDisplayName: "Vana Foundation",
  slotsDir: join(statementDir, "slots"),
  declarationsDir: join(statementDir, "declarations"),
  artifactLabels: ["Personal Server", "Account"],
  configLabel: "configuration",
  componentLabels: { personalServer: "the Personal Server build", account: "the Account build", config: "the configuration" },
  voidDeclarationReason: "void: signed for another build, Account or configuration",
  pinsProductPath: "conformance/v3",
  expandRunDirectory,
  joinedReportPath,
  slotReaders: [readingSlots],
};

export const checkDeclarations = (input) => checkWithProfile(input, profile);
export const main = (argv, io = {}) => runWithProfile(argv, profile, io);

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) runCli(main);
