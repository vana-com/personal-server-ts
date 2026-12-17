// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The pins of a run: a SHA-256 of each workload the run executed and of the configuration it ran with, computed from the
// run's own trees and files. Nobody types a digest. The same build gives the same digest on any machine.
//
//   node subject-pins.mjs --personal-server DIR --account DIR --kit DIR --pics FILE --out FILE
//   node subject-pins.mjs --same-subject PINS.json SUBJECT.json     exit 0 when the artifacts and configuration agree
//
// A workload digest covers three things, in this order:
//   source   every file of the committed tree (path, mode, SHA-256 of the content), read from git's object store, so
//            a file the run rewrote on disk cannot move it, and the commit's own id, time and parents are left out:
//            two merge commits of the same content give one digest;
//   changes  `git diff --binary --full-index HEAD` of tracked files, empty when the tree is clean, so an edit made to a tracked file
//            after checkout still shows;
//   built    the build output the Personal Server runs from (packages/core/dist: path and SHA-256 of each file). Account
//            runs from source under `next dev`, so it has no build output.
// For the Personal Server, "the committed tree" is only its product paths (PRODUCT_PATHS): the run executes the kit's own
// commit, and conformance/ there is the kit, not the product, so a kit-only commit leaves the digest where it was.
// Untracked files (dependencies installed from the lockfile, the generated boot file that holds this run's paths) are not
// part of the digest: the lockfile is, and the boot file differs by directory without changing the build.
//
// The configuration digest covers the target configuration, the entry route file, the PICS worksheet this run wrote, and
// the two launchers that set every fixed value of the run (clients, lifetimes). Ports and directories are not in any of them.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

function git(dir, args, options = {}) {
  const result = spawnSync("git", ["-C", dir, ...args], { maxBuffer: 1 << 30, ...options });
  if (result.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed in ${dir}: ${String(result.stderr).trim()}`);
  }
  return result.stdout;
}

/** SHA-256 of every blob of a tree, read once through `git cat-file --batch`. Resolves to Map(oid -> sha256 hex). */
function blobDigests(dir, oids) {
  return new Promise((resolveDigests, reject) => {
    const child = spawn("git", ["-C", dir, "cat-file", "--batch"], { stdio: ["pipe", "pipe", "pipe"] });
    const digests = new Map();
    const waiting = [...oids];
    let pending = Buffer.alloc(0);
    let header = null;
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.stdout.on("data", (chunk) => {
      pending = Buffer.concat([pending, chunk]);
      for (;;) {
        if (header === null) {
          const end = pending.indexOf(0x0a);
          if (end < 0) return;
          const [oid, type, size] = pending.subarray(0, end).toString("utf8").split(" ");
          if (type === "missing" || size === undefined) {
            reject(new Error(`git object ${oid} is missing in ${dir}`));
            child.kill();
            return;
          }
          header = { oid, size: Number(size) };
          pending = pending.subarray(end + 1);
        }
        if (pending.length < header.size + 1) return;
        digests.set(header.oid, sha256(pending.subarray(0, header.size)));
        pending = pending.subarray(header.size + 1);
        header = null;
      }
    });
    child.on("close", (code) => {
      if (code !== 0 && digests.size !== new Set(oids).size) {
        reject(new Error(`git cat-file failed in ${dir}: ${stderr.trim()}`));
      } else {
        resolveDigests(digests);
      }
    });
    child.stdin.end(`${waiting.join("\n")}\n`);
  });
}

function filesUnder(root) {
  const found = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) found.push(path);
    }
  };
  walk(root);
  return found;
}

/**
 * The Personal Server's product inside the tree the run executes: the packages and the root files that `npm ci` and the
 * core build read. The run executes the kit's own commit, which also holds conformance/ (this kit) and docs; those are
 * not the product, and a kit commit must not move the product's digest or a signature made for it.
 */
export const PRODUCT_PATHS = ["packages", "package.json", "package-lock.json", "tsconfig.base.json", "tsconfig.json"];

/** Digest of a committed tree (or only `paths` of it) plus tracked edits to it, and of an optional build output directory. */
export async function workloadDigest(dir, { builtDir, paths } = {}) {
  const pathspec = paths === undefined ? [] : ["--", ...paths];
  const head = git(dir, ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const tree = git(dir, ["rev-parse", "HEAD^{tree}"], { encoding: "utf8" }).trim();
  const listing = git(dir, ["ls-tree", "-r", "-z", "HEAD", ...pathspec]).toString("utf8").split("\0").filter(Boolean);
  const entries = listing.map((line) => {
    const tab = line.indexOf("\t");
    const [mode, type, oid] = line.slice(0, tab).split(" ");
    return { mode, type, oid, path: line.slice(tab + 1) };
  });
  const blobs = entries.filter(({ type }) => type === "blob");
  const digests = await blobDigests(dir, blobs.map(({ oid }) => oid));
  const lines = entries
    .map(({ mode, type, oid, path }) => `${mode} ${path}\0${type === "blob" ? digests.get(oid) : `${type}:${oid}`}`)
    .sort();
  const sourceSha256 = sha256(lines.join("\n"));
  // --full-index: without it each "index" line of the diff carries an object id abbreviated to a length that grows with
  // the size of this machine's object store, so one edit on two machines gave two digests.
  const changes = git(dir, ["diff", "--binary", "--full-index", "HEAD", ...pathspec]);
  const changesSha256 = sha256(changes);
  let builtOutputSha256 = null;
  if (builtDir !== undefined) {
    if (!existsSync(builtDir) || !statSync(builtDir).isDirectory()) {
      throw new Error(`The build output ${builtDir} is missing: the Personal Server was not built here.`);
    }
    const built = filesUnder(builtDir).map((file) => `${relative(builtDir, file)}\0${sha256(readFileSync(file))}`);
    if (built.length === 0) throw new Error(`The build output ${builtDir} holds no files.`);
    builtOutputSha256 = sha256(built.join("\n"));
  }
  return {
    sha256: sha256(JSON.stringify({ source: sourceSha256, changes: changesSha256, built: builtOutputSha256 })),
    commit: head,
    tree,
    ...(paths === undefined ? {} : { paths }),
    files: entries.length,
    sourceSha256,
    changesSha256,
    dirty: changes.length > 0,
    builtOutputSha256,
  };
}

/** Digest of the named configuration files (name -> SHA-256 of its bytes). */
export function configDigest(files) {
  const named = Object.fromEntries(
    Object.entries(files)
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([name, path]) => [name, sha256(readFileSync(path))]),
  );
  return { sha256: sha256(JSON.stringify(named)), files: named };
}

export async function computePins({ personalServer, account, kit, pics }) {
  const [ps, acct] = await Promise.all([
    workloadDigest(personalServer, { builtDir: join(personalServer, "packages", "core", "dist"), paths: PRODUCT_PATHS }),
    workloadDigest(account),
  ]);
  const config = configDigest({
    "conformance/vana-personal-server.target.json": join(kit, "vana-personal-server.target.json"),
    "conformance/vana-entry.json": join(kit, "vana-entry.json"),
    "conformance/scripts/vana-target.sh": join(kit, "scripts", "vana-target.sh"),
    "conformance/scripts/vana-account.sh": join(kit, "scripts", "vana-account.sh"),
    "run/pics.yaml": pics,
  });
  return {
    version: 1,
    note: "Computed by the run from the trees and files it executed. artifactSha256 is [Personal Server, Account].",
    artifactSha256: [ps.sha256, acct.sha256],
    configSha256: config.sha256,
    components: { personalServer: ps, account: acct, config },
  };
}

/** Whether a run's pins and a subject file (the suite's `--subject`) name the same artifacts and configuration. */
export function sameSubject(pins, subject) {
  const sorted = (list) => JSON.stringify([...list].sort());
  return (
    sorted(pins.artifactSha256) === sorted(subject.artifactSha256 ?? []) && pins.configSha256 === subject.configSha256
  );
}

if (import.meta.url === `file://${process.argv[1]}` && process.argv[2] === "--same-subject") {
  const [pinsFile, subjectFile] = process.argv.slice(3);
  const read = (file) => JSON.parse(readFileSync(file, "utf8"));
  process.exit(sameSubject(read(pinsFile), read(subjectFile)) ? 0 : 1);
} else if (import.meta.url === `file://${process.argv[1]}`) {
  const { values } = parseArgs({
    options: {
      "personal-server": { type: "string" },
      account: { type: "string" },
      kit: { type: "string" },
      pics: { type: "string" },
      out: { type: "string" },
    },
  });
  for (const name of ["personal-server", "account", "kit", "pics", "out"]) {
    if (!values[name]) {
      process.stderr.write(`Need --${name}.\n`);
      process.exit(64);
    }
  }
  try {
    const pins = await computePins({
      personalServer: resolve(values["personal-server"]),
      account: resolve(values.account),
      kit: resolve(values.kit),
      pics: resolve(values.pics),
    });
    mkdirSync(dirname(resolve(values.out)), { recursive: true });
    writeFileSync(values.out, `${JSON.stringify(pins, null, 2)}\n`);
    process.stdout.write(`subject pins: PS ${pins.artifactSha256[0].slice(0, 12)} Account ${pins.artifactSha256[1].slice(0, 12)} config ${pins.configSha256.slice(0, 12)}\n`);
  } catch (error) {
    process.stderr.write(`subject pins failed: ${error instanceof Error ? error.message : error}\n`);
    process.exit(70);
  }
}
