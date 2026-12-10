// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Sign the operator's statements for one run, with a key that stays on this machine, and check them with the suite's own
// screening. Run it through conformance/sign-statements.sh. Needs Node 22.18 or later: it imports the suite's TypeScript.
//
//   conformance/sign-statements.sh --run RUNDIR [--run RUNDIR ...] [--dry-run]
//       [--suite DIR] [--slots DIR] [--out DIR] [--config-dir DIR] [--key FILE] [--days N]
//       [--party-id ID --signer-name NAME --signer-title TITLE --signer-org ORG]
//
// A run writes RUNDIR/subject-pins.json (scripts/subject-pins.mjs): the SHA-256 of the Personal Server build, the Account
// build and the configuration it executed. This command signs for exactly those pins; nobody types a digest.
//
// Who signs. The party of record is the deploying organisation (party.id, default "Vana Foundation"; you confirm or change
// it at signing). A named responsible person signs for it: the trust root lists the person as the signer
// ("Name, Title, Organisation") and maps that name to the organisation through its `principals` table, which is how the
// suite binds a signer to the assessed party. The signer is never the party itself.
//
// Key. An Ed25519 key is created on first use in the config directory (default ~/.config/pdpp-conformance), mode 0600, and
// reused after. The private half is never printed, logged, copied or written anywhere else, and the command refuses a key
// path inside a git work tree.
//
// Review. Each `ready` statement is shown one at a time: its Core sentence, its text and its evidence pointer. a accepts,
// s skips, q quits and signs nothing. After the last one you confirm once more. Only the accepted ones are signed.
//
// Outputs (DIR = --out, default <config-dir>/signed): statements.json, subject.json, trust-root.json, subject-pins.json,
// assessment.screened.json (the run's report screened with these statements). Pass DIR to `run.sh --statements-dir`.
// A statement closes its slot as attested. It never becomes a pass and never changes a measured result.
//
// Build changed. If DIR holds statements signed for other pins, the command says which signatures are void, which of the
// build, the Account or the configuration changed, and offers the same review again. The old statements are kept as
// statements.void-<digest>.json.
//
// --dry-run signs with a throwaway key that is deleted before the command ends, accepts every ready statement without
// asking, writes into RUNDIR/signing-dry-run, and touches no real key or identity. It shows what the run's report will say.

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const DEFAULT_PARTY = "Vana Foundation";
const DRY_RUN_SIGNER = "DRY RUN throwaway key, not a signature";
const SHA256 = /^[a-f0-9]{64}$/u;

class UsageError extends Error {}

const writeJson = (file, value, mode = 0o644) => {
  const temporary = `${file}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode });
  renameSync(temporary, file);
};
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));
const oneLine = (text) => text.replace(/\s+/gu, " ").trim();

// ---------------------------------------------------------------- input: keys and lines

/** Reads single keys and lines from a terminal (raw mode) or a pipe. End of input reads as `q`, never as consent. */
class Keyboard {
  constructor(stream, out) {
    this.stream = stream;
    this.out = out;
    this.queue = [];
    this.waiting = null;
    this.ended = false;
    stream.on("data", (chunk) => {
      for (const char of chunk.toString("utf8")) {
        if (char === "\u0003") {
          this.close();
          out.write("\nInterrupted. Nothing was signed.\n");
          process.exit(130);
        }
        this.queue.push(char);
      }
      this.wake();
    });
    stream.on("end", () => {
      this.ended = true;
      this.wake();
    });
    if (stream.isTTY) stream.setRawMode(true);
    stream.resume();
  }

  wake() {
    const waiting = this.waiting;
    this.waiting = null;
    waiting?.();
  }

  async next() {
    while (this.queue.length === 0) {
      if (this.ended) return null;
      await new Promise((resolveWait) => {
        this.waiting = resolveWait;
      });
    }
    return this.queue.shift();
  }

  /** One of `allowed` (lowercase). Anything else asks again. End of input answers `q`. */
  async key(prompt, allowed) {
    for (;;) {
      this.out.write(prompt);
      const char = await this.next();
      if (char === null) {
        this.out.write("q\n");
        return "q";
      }
      const lower = char.toLowerCase();
      if (allowed.includes(lower)) {
        this.out.write(`${lower}\n`);
        return lower;
      }
      if (lower === "\r" || lower === "\n") this.out.write("\n");
    }
  }

  /** A line, with `fallback` when empty. End of input ends the line. */
  async line(prompt, fallback) {
    this.out.write(`${prompt}${fallback ? ` [${fallback}]` : ""}: `);
    let text = "";
    for (;;) {
      const char = await this.next();
      if (char === null || char === "\n" || char === "\r") break;
      if (char === "\u007f" || char === "\b") text = text.slice(0, -1);
      else text += char;
    }
    this.out.write(this.stream.isTTY ? "\n" : `${text}\n`);
    return oneLine(text) || fallback || "";
  }

  close() {
    if (this.stream.isTTY) this.stream.setRawMode(false);
    this.stream.pause();
  }
}

// ---------------------------------------------------------------- key and identity

function insideGitWorkTree(path) {
  for (let dir = resolve(path); ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return true;
    if (dirname(dir) === dir) return false;
  }
}

/** Create the signing key on first use (mode 0600) or reuse it. Never prints or returns the private half as text. */
function ensureKey(keyPath) {
  if (insideGitWorkTree(dirname(keyPath))) {
    throw new UsageError(`The key path ${keyPath} is inside a git work tree. Keep the key outside any repository.`);
  }
  if (existsSync(keyPath)) {
    if (statSync(keyPath).mode & 0o077) {
      throw new UsageError(`The key ${keyPath} is readable by others. Run: chmod 600 ${keyPath}`);
    }
    return { privateKey: createPrivateKey(readFileSync(keyPath)), created: false };
  }
  mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
  writeFileSync(`${keyPath}.pub`, publicKey.export({ type: "spki", format: "pem" }), { mode: 0o644 });
  return { privateKey, created: true };
}

async function resolveIdentity({ options, configDir, keyboard, out, dryRun }) {
  if (dryRun) {
    return { partyId: options["party-id"] ?? DEFAULT_PARTY, signer: DRY_RUN_SIGNER };
  }
  const file = join(configDir, "signer.json");
  const saved = existsSync(file) ? readJson(file) : {};
  const flagged = {
    partyId: options["party-id"],
    name: options["signer-name"],
    title: options["signer-title"],
    organisation: options["signer-org"],
  };
  let identity = { ...saved };
  for (const [key, value] of Object.entries(flagged)) if (value !== undefined) identity[key] = value;
  const complete = ["partyId", "name", "title", "organisation"].every((key) => identity[key]);
  const given = Object.values(flagged).every((value) => value !== undefined);
  if (!given) {
    if (complete) {
      out.write(`\nParty of record: ${identity.partyId}\nSigner: ${identity.name}, ${identity.title}, ${identity.organisation}\n`);
      if ((await keyboard.key("Confirm [Enter or c = keep, e = change]: ", ["c", "e", "\r", "\n"])) === "e") {
        identity = {};
      }
    }
    if (!identity.partyId) {
      identity.partyId = await keyboard.line("Party of record (the deploying organisation)", saved.partyId ?? DEFAULT_PARTY);
      identity.name = await keyboard.line("Responsible person who signs for it: name", saved.name);
      identity.title = await keyboard.line("Their title", saved.title);
      identity.organisation = await keyboard.line("Their organisation", saved.organisation ?? identity.partyId);
    }
  }
  for (const key of ["partyId", "name", "title", "organisation"]) {
    if (!identity[key] || /[\u0000-\u001f\u007f]/u.test(identity[key])) {
      throw new UsageError(`The signing identity needs a one-line ${key}.`);
    }
  }
  const signer = `${identity.name}, ${identity.title}, ${identity.organisation}`;
  if (signer === identity.partyId || identity.name === identity.partyId) {
    throw new UsageError("The signer must be a named person, not the party itself.");
  }
  return { partyId: identity.partyId, signer, saved: { ...identity } };
}

// ---------------------------------------------------------------- suite

function resolveSuite(options, env, runDirs) {
  const explicit = options.suite ?? env.PDPP_SUITE_DIR;
  if (explicit) return resolve(explicit);
  const provenance = join(runDirs[0], "provenance.json");
  const commit = existsSync(provenance) ? readJson(provenance).suite?.commit : undefined;
  const cache = env.PDPP_SUITE_CACHE ?? join(env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "pdpp-conformance");
  const candidate = commit ? join(cache, commit, "packages", "conformance-suite") : undefined;
  if (candidate && existsSync(candidate)) return candidate;
  throw new UsageError(
    "Cannot find the suite this run used. Pass --suite DIR (the packages/conformance-suite of the checkout that ran it).",
  );
}

const loadSuite = (suiteDir) => (rel) => import(pathToFileURL(join(suiteDir, rel)).href);

// ---------------------------------------------------------------- slots

/** The `ready` slots with a statement, merged when they share one text and one statementGroup. */
function readySlots(slotsDir) {
  const merged = new Map();
  const notReady = {};
  for (const file of readdirSync(slotsDir).filter((name) => name.endsWith(".json")).sort()) {
    const slot = readJson(join(slotsDir, file));
    const status = slot._slot?.status ?? "no _slot";
    if (status !== "ready" || typeof slot.statement !== "string" || slot.statement.trim() === "") {
      notReady[status] = (notReady[status] ?? 0) + 1;
      continue;
    }
    const group = slot._slot.statementGroup;
    const key = group ? `${JSON.stringify([...group].sort())}\u0000${slot.statement}` : file;
    const held = merged.get(key);
    const entry = {
      requirementId: slot.requirementIds.join(","),
      requirementIds: slot.requirementIds,
      statement: slot.statement,
      coreLines: [{ id: slot.requirementIds.join(","), line: slot._slot.coreLine, text: slot._slot.coreText }],
      evidence: slot._slot.reviewState ?? "",
    };
    if (held) {
      held.requirementIds = [...held.requirementIds, ...entry.requirementIds];
      held.coreLines.push(...entry.coreLines);
    } else {
      merged.set(key, entry);
    }
  }
  return { slots: [...merged.values()], notReady };
}

function describeChange(oldPins, newPins) {
  if (!oldPins) return "the pins it was signed for are not on file";
  const names = { personalServer: "the Personal Server build", account: "the Account build", config: "the configuration" };
  const changed = Object.entries(names).filter(
    ([key]) => oldPins.components?.[key]?.sha256 !== newPins.components?.[key]?.sha256,
  );
  return changed.length === 0 ? "the pins differ" : `changed: ${changed.map(([, text]) => text).join(", ")}`;
}

// ---------------------------------------------------------------- main

export async function main(argv, io = {}) {
  const env = io.env ?? process.env;
  const out = io.stdout ?? process.stdout;
  const err = io.stderr ?? process.stderr;
  const { values: options } = parseArgs({
    args: argv,
    options: {
      run: { type: "string", multiple: true },
      suite: { type: "string" },
      slots: { type: "string" },
      out: { type: "string" },
      "config-dir": { type: "string" },
      key: { type: "string" },
      days: { type: "string" },
      now: { type: "string" },
      "dry-run": { type: "boolean" },
      "party-id": { type: "string" },
      "signer-name": { type: "string" },
      "signer-title": { type: "string" },
      "signer-org": { type: "string" },
    },
  });
  const dryRun = options["dry-run"] === true;
  const runDirs = (options.run ?? []).map((dir) => resolve(dir));
  if (runDirs.length === 0) throw new UsageError("Need --run RUNDIR (a run written by conformance/run.sh).");
  const days = Number(options.days ?? "90");
  if (!(days > 0 && days <= 365)) throw new UsageError("--days must be above 0 and at most 365.");

  // 1. The pins the run wrote. Several runs (shards) must agree.
  const allPins = runDirs.map((dir) => {
    const file = join(dir, "subject-pins.json");
    if (!existsSync(file)) {
      throw new UsageError(`${dir} has no subject-pins.json. Only a run made by this kit's run.sh writes one.`);
    }
    return { dir, pins: readJson(file) };
  });
  const [{ pins }] = allPins;
  for (const entry of allPins) {
    const digests = [...entry.pins.artifactSha256, entry.pins.configSha256];
    if (!digests.every((digest) => SHA256.test(digest))) throw new UsageError(`${entry.dir}/subject-pins.json is malformed.`);
    if (JSON.stringify([...entry.pins.artifactSha256].sort()) !== JSON.stringify([...pins.artifactSha256].sort()) ||
      entry.pins.configSha256 !== pins.configSha256) {
      throw new UsageError(`${entry.dir} ran a different build or configuration than ${runDirs[0]}. Sign for one build at a time.`);
    }
  }

  const suiteDir = resolveSuite(options, env, runDirs);
  const load = loadSuite(suiteDir);
  const attestation = await load("src/report/attestation.ts");
  const publish = await load("src/report/publish.ts");

  const configDir = resolve(options["config-dir"] ?? join(env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "pdpp-conformance"));
  const outDir = resolve(options.out ?? (dryRun ? join(runDirs[0], "signing-dry-run") : join(configDir, "signed")));
  const slotsDir = resolve(options.slots ?? join(dirname(new URL(import.meta.url).pathname), "..", "statements", "slots"));
  if (!existsSync(slotsDir)) throw new UsageError(`No statement slots at ${slotsDir}. Pass --slots DIR.`);

  const { slots, notReady } = readySlots(slotsDir);
  out.write(
    `Run ${runDirs.join(", ")}\nPins: Personal Server ${pins.artifactSha256[0].slice(0, 12)}, Account ${pins.artifactSha256[1].slice(0, 12)}, configuration ${pins.configSha256.slice(0, 12)}\n` +
      `${slots.length} statement(s) ready to review. Not ready: ${
        Object.entries(notReady).map(([status, count]) => `${count} ${status}`).join(", ") || "none"
      }.\n${dryRun ? "DRY RUN: a throwaway key, every ready statement accepted, nothing real signed.\n" : ""}`,
  );

  // 2. Signatures made for other pins are void.
  let signedBefore = new Set();
  const previousSubject = join(outDir, "subject.json");
  if (existsSync(previousSubject) && existsSync(join(outDir, "statements.json"))) {
    const previous = readJson(previousSubject);
    const previousStatements = readJson(join(outDir, "statements.json"));
    const oldSubjectSha = attestation.subjectSha256(previous);
    const newSubjectSha = attestation.subjectSha256({ ...previous, artifactSha256: pins.artifactSha256, configSha256: pins.configSha256 });
    if (oldSubjectSha !== newSubjectSha) {
      const oldPins = existsSync(join(outDir, "subject-pins.json")) ? readJson(join(outDir, "subject-pins.json")) : undefined;
      out.write(
        `\nVOID: ${previousStatements.length} signature(s) in ${outDir} were made for another build or configuration (${describeChange(oldPins, pins)}).\n` +
          `Void statements: ${previousStatements.flatMap(({ requirementIds }) => requirementIds).join(", ")}\n` +
          "The same review follows. Accept again what still holds.\n",
      );
      renameSync(join(outDir, "statements.json"), join(outDir, `statements.void-${oldSubjectSha.slice(0, 12)}.json`));
    } else {
      signedBefore = new Set(previousStatements.flatMap(({ requirementIds }) => requirementIds));
    }
  }

  if (slots.length === 0) {
    out.write("Nothing to sign: no slot is ready with a statement.\n");
    return 0;
  }

  const keyboard = dryRun ? undefined : new Keyboard(io.stdin ?? process.stdin, out);
  try {
    // 3. Who signs.
    const identity = await resolveIdentity({ options, configDir, keyboard, out, dryRun });

    // 4. Review.
    const accepted = [];
    if (dryRun) {
      accepted.push(...slots);
    } else {
      for (const [index, slot] of slots.entries()) {
        out.write(`\n[${index + 1}/${slots.length}] ${slot.requirementIds.join(", ")}${slot.requirementIds.some((id) => signedBefore.has(id)) ? "  (already signed for this build)" : ""}\n`);
        for (const { id, line, text } of slot.coreLines) out.write(`  Core ${line}${slot.coreLines.length > 1 ? ` (${id})` : ""}: ${oneLine(text)}\n`);
        out.write(`  Statement: ${oneLine(slot.statement)}\n  Evidence: ${slot.evidence || "none recorded"}\n`);
        const answer = await keyboard.key("  [a] accept  [s] skip  [q] quit and sign nothing: ", ["a", "s", "q"]);
        if (answer === "q") {
          out.write("Quit. Nothing was signed and nothing was written.\n");
          return 0;
        }
        if (answer === "a") accepted.push(slot);
      }
      if (accepted.length === 0) {
        out.write("\nNothing accepted. Nothing was signed.\n");
        return 0;
      }
      out.write(`\n${accepted.length} accepted: ${accepted.flatMap(({ requirementIds }) => requirementIds).join(", ")}\n`);
      out.write(`You sign as ${identity.signer} for ${identity.partyId}, for these pins, ${days} days.\n`);
      if ((await keyboard.key("Sign them? [y] yes  [n] no: ", ["y", "n"])) !== "y") {
        out.write("Nothing was signed.\n");
        return 0;
      }
    }

    // 5. Key: created now, not before, so a quit leaves nothing behind. A dry run's key lives and dies in a temporary directory.
    let throwawayDir;
    try {
      let privateKey;
      if (dryRun) {
        throwawayDir = mkdtempSync(join(tmpdir(), "pdpp-sign-dry-"));
        const onSignal = () => {
          rmSync(throwawayDir, { recursive: true, force: true });
          process.exit(130);
        };
        process.once("SIGINT", onSignal);
        process.once("SIGTERM", onSignal);
        ({ privateKey } = ensureKey(join(throwawayDir, "dry-run-key.pem")));
      } else {
        const keyPath = resolve(options.key ?? join(configDir, "signing-key.pem"));
        let created;
        ({ privateKey, created } = ensureKey(keyPath));
        out.write(created ? `Created a new signing key at ${keyPath} (mode 0600). Back it up; it is the only copy.\n` : `Using the signing key at ${keyPath}.\n`);
      }

      const subject = { party: { id: identity.partyId }, artifactSha256: pins.artifactSha256, configSha256: pins.configSha256 };
      const subjectSha = attestation.subjectSha256(subject);
      const issued = options.now ? new Date(options.now) : new Date();
      issued.setUTCMilliseconds(0);
      const stamp = (date) => date.toISOString().replace(".000Z", "Z");
      const statements = accepted.map((slot) => {
        const fields = {
          kind: "self-signed",
          requirementIds: slot.requirementIds,
          signer: identity.signer,
          statement: slot.statement,
          issuedAt: stamp(issued),
          expiresAt: stamp(new Date(issued.getTime() + days * 86_400_000)),
          subjectSha256: subjectSha,
        };
        const signature = edSign(null, Buffer.from(attestation.statementPayload(fields)), privateKey).toString("base64");
        return { ...fields, signature };
      });
      const trustRoot = {
        signers: { [identity.signer]: createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString() },
        principals: { [identity.signer]: identity.partyId },
      };

      mkdirSync(outDir, { recursive: true });
      writeJson(join(outDir, "statements.json"), statements);
      writeJson(join(outDir, "subject.json"), subject);
      writeJson(join(outDir, "trust-root.json"), trustRoot);
      writeJson(join(outDir, "subject-pins.json"), pins);
      if (!dryRun && identity.saved) {
        mkdirSync(configDir, { recursive: true, mode: 0o700 });
        writeJson(join(configDir, "signer.json"), identity.saved);
      }

      // 6. The suite's own screening, on the run's report when there is one.
      return await verify({ out, suiteLoad: load, publish, attestation, runDirs, outDir, statements, subject, trustRoot, now: options.now ? new Date(options.now) : new Date(), dryRun });
    } finally {
      if (throwawayDir) rmSync(throwawayDir, { recursive: true, force: true });
    }
  } finally {
    keyboard?.close();
  }
}

async function verify({ out, suiteLoad, publish, attestation, runDirs, outDir, statements, subject, trustRoot, now, dryRun }) {
  const context = publish.buildAttestationContext({ now, subject, trustRoot });
  const parsed = publish.readStatements(statements);
  const ids = [...new Set(parsed.flatMap(({ requirementIds }) => requirementIds))];
  const assessmentFile = join(runDirs[0], "assessment.json");
  let report;
  let source;
  if (existsSync(assessmentFile)) {
    report = readJson(assessmentFile);
    source = "the run's assessment.json";
  } else {
    const { buildAssessmentReport } = await suiteLoad("src/report/result.ts");
    const { reason } = await suiteLoad("src/report/verdict.ts");
    const { CORE_RECORDS } = await suiteLoad("src/requirements/records/index.ts");
    const plan = ids.map((id) => ({ caseId: `statement-slot/${id}`, requirement: CORE_RECORDS.find((record) => record.id === id) }));
    report = buildAssessmentReport({
      subject: { id: subject.party.id, version: "1", limits: [] },
      plan,
      results: plan.map(({ caseId }) => ({ caseId, outcome: "not-run", reason: reason.fixture("signed-statement", "Signed statement") })),
    });
    source = "a plan of the named records (the run left no assessment.json)";
  }
  const screened = publish.screenAssessment(report, parsed, context);
  const closed = new Set((screened.slots ?? []).map(({ requirementId }) => requirementId));
  const refused = screened.refused ?? [];
  for (const { statement, refusals } of refused) {
    out.write(`NOT CLOSED ${statement.requirementIds.join(",")}: ${refusals.map(({ reason }) => reason).join(", ")}\n`);
  }
  if (existsSync(assessmentFile)) writeJson(join(outDir, "assessment.screened.json"), screened);
  const labels = [...new Set((screened.slots ?? []).map(({ label }) => label))].join(", ");
  out.write(
    `\nVerified with the suite's own screening against ${source}:\n  ${closed.size} of ${ids.length} slot(s) closed${labels ? ` as "${labels}"` : ""}. A statement is attested, never a pass, and changes no measured result.\n` +
      `Wrote ${outDir}\n` +
      (dryRun
        ? "Dry run: the throwaway key is deleted. These statements are not a signature of anyone.\n"
        : `Next: conformance/run.sh --out DIR --statements-dir ${outDir}\n`),
  );
  const open = ids.filter((id) => !closed.has(id));
  if (open.length > 0) out.write(`Not closed: ${open.join(", ")}\n`);
  return open.length > 0 || refused.length > 0 ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      process.stderr.write(`${error instanceof UsageError ? error.message : `sign-statements failed: ${error?.message ?? error}`}\n`);
      process.exit(error instanceof UsageError ? 64 : 70);
    },
  );
}
