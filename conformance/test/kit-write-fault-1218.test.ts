// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's write faults (hooks/life/write-fault.mjs) are made by the operating system, and their witness is the tracer's own
// log plus the store's records, never the product's words. This reads that witness: it holds only when the log shows exactly
// the one injected failure on the anchor at the grant's place, with the earlier grants' records in order. The launcher offers
// the five fault names, and a name it does not know exits 3.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
// @ts-expect-error a plain module of the kit
import { observation, parseRenames } from "../v3/hooks/life/write-fault.mjs";

const ANCHOR = "/s/server/pdpp-auth.db.history-anchor.json";
const line = (pid: number, to: string, result: string) => `${pid} rename("${to}.tmp", "${to}") = ${result}`;
const ok = (pid = 7) => line(pid, ANCHOR, "0");
const injected = (pid = 7) => line(pid, ANCHOR, "-1 EIO (Input/output error) (INJECTED)");
const rows = (...ids: string[]) => ids.map((grantId, i) => ({ id: i + 1, grantId }));
const sent = { grants: ["g1", "g2", "g3"], grantId: "g2", position: 1, anchor: ANCHOR, pid: 7 };

test("the second grant's anchor rewrite failing after the first went through is witnessed, with the grants named", () => {
  const log = [ok(), injected()].join("\n");
  assert.deepEqual(observation({ ...sent, log, rows: rows("g1", "g2") }), { grantId: "g2", precedingGrantId: "g1", instanceId: "7" });
  assert.deepEqual(parseRenames(log).map(({ outcome }: { outcome: string }) => outcome), ["ok", "injected"]);
});

test("no witness when the failure came at another place, from another process, onto another file, or the rows are out of order", () => {
  assert.equal(observation({ ...sent, log: [injected()].join("\n"), rows: rows("g1", "g2") }), null);
  assert.equal(observation({ ...sent, log: [ok(), ok(), injected()].join("\n"), rows: rows("g1", "g2") }), null);
  assert.equal(observation({ ...sent, log: [ok(), injected(9)].join("\n"), rows: rows("g1", "g2") }), null);
  assert.equal(observation({ ...sent, log: [ok(), line(7, "/s/other", "0"), injected()].join("\n"), rows: rows("g1", "g2") }), null);
  assert.equal(observation({ ...sent, log: [ok(), injected()].join("\n"), rows: rows("g2", "g1") }), null);
  assert.equal(observation({ ...sent, log: [ok(), line(7, ANCHOR, "-1 ENOSPC (No space left on device)")].join("\n"), rows: rows("g1", "g2") }), null);
});

test("the launcher routes the write faults to the hook, and a fault it does not know exits 3 from the hook", () => {
  const launch = readFileSync(new URL("../v3/launch", import.meta.url), "utf8");
  for (const name of ["child-write-arm", "child-write-observe", "evidence-write-arm", "evidence-write-release", "serving-instance"]) {
    assert.ok(launch.includes(name), name);
  }
  const hook = new URL("../v3/hooks/life/write-fault.mjs", import.meta.url).pathname;
  assert.equal(spawnSync("node", [hook, "no-such-fault", "/nonexistent"]).status, 3);
});

test("the launcher's stop ends the server before Account, so the suite's five-second grace cannot leave the server answering", () => {
  const launch = readFileSync(new URL("../v3/launch", import.meta.url), "utf8");
  const body = launch.slice(launch.indexOf("stop_all() {"), launch.indexOf("case \"$verb\" in"));
  assert.ok(body.indexOf("vana-target.sh\" stop") >= 0 && body.indexOf("vana-target.sh\" stop") < body.indexOf("vana-account.sh\" stop"));
  const park = launch.slice(launch.indexOf("park_all() {"), launch.indexOf("stop_all() {"));
  // Park ends the server only: Account stays up, so the product's next start reuses it within the life of a single-use code.
  assert.ok(park.includes("vana-target.sh\" park"));
  assert.equal(park.includes("vana-account.sh\" stop"), false);
});

test("the record of an owner action failed once by the operating system reads from the tracer's log", async () => {
  const file = "/s/server/pdpp-auth.db.pending-owner-actions.jsonl";
  // @ts-expect-error a plain module of the kit
  const { openFailedByOperator } = await import("../v3/hooks/life/write-fault.mjs");
  assert.equal(openFailedByOperator(`41 openat(AT_FDCWD, "${file}", O_WRONLY|O_APPEND) = -1 EIO (Input/output error) (INJECTED)\n`, file), true);
  assert.equal(openFailedByOperator(`41 openat(AT_FDCWD, "${file}", O_WRONLY|O_APPEND) = 7\n`, file), false);
  assert.equal(openFailedByOperator(`41 openat(AT_FDCWD, "/s/other", O_RDONLY) = -1 EIO (INJECTED)\n`, file), false);
});
