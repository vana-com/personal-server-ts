#!/usr/bin/env node
// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Write faults of the Personal Server, made from outside the running server (suite adapter contract section 4.12). The
// launcher's `fault` action calls this with the state folder of the run; nothing here runs inside the product. A failing
// disk is made by the operating system: `strace` attached to the server answers EIO to one chosen rename call, or the
// history anchor file is bound read-only for one write. Both need `sudo -n` (no password prompt); without it the fault is
// not offered (exit 3) and the cases that need it stay not-run, naming the control.
//
//   node write-fault.mjs <name> <stateDir> [argument]
//
//   child-write-arm <n>        fail the nth rename from now on (the anchor rewrite of the nth grant of an ending)
//   child-write-observe <json> print {"grantId","precedingGrantId","instanceId"} read from the tracer's log and the store's
//                              disposition rows, or nothing when they do not show exactly that; detach the tracer
//   pending-action-write-arm   fail the next open of the file the record of an owner action is appended to (EIO, once)
//   pending-action-write-observe  print {"failed":true|false}: whether the tracer's log shows that open failed; detach the tracer
//   evidence-write-arm         bind the anchor file read-only so the next write of it fails
//   evidence-write-release     undo that (safe to repeat)
//   serving-instance           print the server's process id

import { spawn, spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const [name, stateDir = "", argument] = process.argv.slice(2);
const server = join(stateDir, "server");
const ANCHOR = join(server, "pdpp-auth.db.history-anchor.json");
const STORE = join(server, "pdpp-auth.db");
const work = join(stateDir, "write-fault");
const NOT_OFFERED = 3;

const sudo = (...args) => spawnSync("sudo", ["-n", ...args], { encoding: "utf8" });
const privileged = () => sudo("true").status === 0 && sudo("strace", "-V").status === 0;
const recordedPid = () => Number(readFileSync(join(server, "server.pid"), "utf8").trim());
const parentOf = (pid) => {
  try {
    return Number(readFileSync(`/proc/${pid}/stat`, "utf8").replace(/^.*\) \S+ /u, "").split(" ")[0]);
  } catch {
    return 0;
  }
};
const holdsStore = (pid) => {
  try {
    return readdirSync(`/proc/${pid}/fd`).some((fd) => readlinkSync(`/proc/${pid}/fd/${fd}`) === STORE);
  } catch {
    return false;
  }
};
/** The process answering: the recorded one, or the one of its descendants that has the authorization store open (a launcher wrapper may sit above it). */
export function serverPid() {
  const root = recordedPid();
  if (holdsStore(root)) return root;
  const all = readdirSync("/proc").filter((entry) => /^\d+$/u.test(entry)).map(Number);
  const below = (pid) => {
    for (let at = pid, hops = 0; at > 1 && hops < 32; at = parentOf(at), hops += 1) if (at === root) return true;
    return false;
  };
  return all.find((pid) => pid !== root && below(pid) && holdsStore(pid)) ?? root;
}
const fail = (message) => {
  process.stderr.write(`write-fault ${name}: ${message}\n`);
  process.exit(1);
};

const RENAME_LINE = /^(\d+)\s+rename(?:at2?)?\((.*)\)\s+=\s+(-?\d+)\b(.*)$/u;
const QUOTED = /"((?:[^"\\]|\\.)*)"/gu;

/** The rename calls in a `strace -f -o` log, in order. */
export function parseRenames(log) {
  const calls = [];
  for (const line of log.split("\n")) {
    const match = RENAME_LINE.exec(line);
    if (!match) continue;
    const to = [...match[2].matchAll(QUOTED)].map((quoted) => quoted[1]).at(-1);
    if (to === undefined) continue;
    const outcome = match[3] === "0" ? "ok" : match[4].includes("(INJECTED)") ? "injected" : "failed";
    calls.push({ pid: Number(match[1]), to, outcome });
  }
  return calls;
}

/** How many anchor rewrites went through before the kernel failed one, when the log shows exactly that; otherwise null. */
export function anchorRewritesBeforeFailure(calls, anchor, pid) {
  const first = calls.findIndex((call) => call.outcome !== "ok");
  const failed = calls[first];
  if (first < 0 || failed?.outcome !== "injected" || failed.pid !== pid) return null;
  return calls.every((call) => call.to === anchor) ? first : null;
}

function dispositionRows(after) {
  const db = new DatabaseSync(STORE, { readOnly: true });
  try {
    return db
      .prepare("SELECT id, grant_id FROM pdpp_owner_dispositions WHERE id > ? ORDER BY id")
      .all(after)
      .map((row) => ({ id: Number(row.id), grantId: row.grant_id }));
  } finally {
    db.close();
  }
}

/** The observation for an ending of `grants`, where the grant at `position` failed, from the log and the rows. */
export function observation({ log, rows, grants, grantId, position, anchor, pid }) {
  const written = anchorRewritesBeforeFailure(parseRenames(log), anchor, pid);
  const inOrder = grants.slice(0, position + 1).every((id, i) => rows[i]?.grantId === id);
  if (written !== position || !inOrder) return null;
  return { grantId, precedingGrantId: grants[position - 1] ?? "", instanceId: String(pid) };
}

function arm() {
  if (!privileged()) process.exit(NOT_OFFERED);
  const from = Number(argument);
  if (!Number.isInteger(from) || from < 1) fail("child-write-arm needs --arg <n>, n >= 1");
  disarm();
  mkdirSync(work, { recursive: true });
  const pid = serverPid();
  const log = join(work, "strace.log");
  const after = dispositionRows(0).at(-1)?.id ?? 0;
  const said = openSync(join(work, "strace.err"), "w");
  const tracer = spawn(
    "sudo",
    ["-n", "strace", "-f", "-p", String(pid), "-e", "trace=rename,renameat,renameat2", "-e", `inject=rename,renameat,renameat2:error=EIO:when=${from}`, "-o", log],
    { stdio: ["ignore", "ignore", said], detached: true },
  );
  tracer.unref();
  closeSync(said);
  const started = Date.now();
  const poll = setInterval(() => {
    const text = readFileSync(join(work, "strace.err"), "utf8");
    if (text.includes("attached")) {
      writeFileSync(join(work, "state.json"), JSON.stringify({ pid, after, log, tracer: tracer.pid }));
      process.exit(0);
    }
    if (Date.now() - started > 10_000 || tracer.exitCode !== null) {
      clearInterval(poll);
      fail(`the tracer did not attach: ${text.trim() || "no output"}`);
    }
  }, 100);
}

const PENDING = join(server, "pdpp-auth.db.pending-owner-actions.jsonl");

function pendingArm() {
  if (!privileged()) process.exit(NOT_OFFERED);
  disarm();
  mkdirSync(work, { recursive: true });
  const pid = serverPid();
  const log = join(work, "pending.log");
  rmSync(log, { force: true });
  const said = openSync(join(work, "pending.err"), "w");
  const tracer = spawn(
    "sudo",
    ["-n", "strace", "-f", "-p", String(pid), "-P", PENDING, "-e", "trace=openat", "-e", "inject=openat:error=EIO:when=1", "-o", log],
    { stdio: ["ignore", "ignore", said], detached: true },
  );
  tracer.unref();
  closeSync(said);
  const started = Date.now();
  const poll = setInterval(() => {
    const text = readFileSync(join(work, "pending.err"), "utf8");
    if (text.includes("attached")) {
      writeFileSync(join(work, "state.json"), JSON.stringify({ pid, log, tracer: tracer.pid }));
      process.exit(0);
    }
    if (Date.now() - started > 10_000 || tracer.exitCode !== null) {
      clearInterval(poll);
      fail(`the tracer did not attach: ${text.trim() || "no output"}`);
    }
  }, 100);
}

/** Whether a `strace` log shows the kernel failing an open of `file` with the injected error. */
export function openFailedByOperator(log, file) {
  return log.split("\n").some((line) => /\bopenat\(/u.test(line) && line.includes(`"${file}"`) && line.includes("(INJECTED)"));
}

function pendingObserve() {
  const file = join(work, "state.json");
  if (!existsSync(file)) return;
  const state = JSON.parse(readFileSync(file, "utf8"));
  let failed = false;
  try {
    failed = openFailedByOperator(readFileSync(state.log, "utf8"), PENDING);
  } catch {
    failed = false;
  }
  disarm();
  rmSync(work, { recursive: true, force: true });
  process.stdout.write(`${JSON.stringify({ failed })}\n`);
}

function disarm() {
  const file = join(work, "state.json");
  if (!existsSync(file)) return;
  const { tracer } = JSON.parse(readFileSync(file, "utf8"));
  sudo("kill", "-TERM", String(tracer));
}

function observe() {
  const file = join(work, "state.json");
  if (!existsSync(file)) return;
  const state = JSON.parse(readFileSync(file, "utf8"));
  const sent = JSON.parse(argument ?? "{}");
  let result = null;
  try {
    const log = readFileSync(state.log, "utf8");
    result = observation({ log, rows: dispositionRows(state.after), anchor: ANCHOR, pid: state.pid, ...sent });
  } catch {
    result = null;
  }
  disarm();
  rmSync(work, { recursive: true, force: true });
  if (result) process.stdout.write(`${JSON.stringify(result)}\n`);
}

const bound = () => spawnSync("findmnt", ["-n", "-o", "TARGET", "--target", ANCHOR], { encoding: "utf8" }).stdout.trim() === ANCHOR;

function evidenceArm() {
  if (sudo("true").status !== 0) process.exit(NOT_OFFERED);
  if (!bound()) {
    if (sudo("mount", "--bind", ANCHOR, ANCHOR).status !== 0) fail("could not bind the anchor file");
  }
  if (sudo("mount", "-o", "remount,bind,ro", ANCHOR).status !== 0) {
    sudo("umount", ANCHOR);
    fail("could not make the anchor file read-only");
  }
}

function evidenceRelease() {
  if (bound()) sudo("umount", ANCHOR);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  switch (name) {
    case "child-write-arm": arm(); break;
    case "child-write-observe": observe(); break;
    case "pending-action-write-arm": pendingArm(); break;
    case "pending-action-write-observe": pendingObserve(); break;
    case "evidence-write-arm": evidenceArm(); break;
    case "evidence-write-release": evidenceRelease(); break;
    case "serving-instance": process.stdout.write(`${serverPid()}\n`); break;
    default: process.exit(NOT_OFFERED);
  }
}
