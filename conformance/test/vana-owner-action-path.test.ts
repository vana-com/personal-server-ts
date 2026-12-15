// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The owner-action ledger: one line per action with the way it went, tied to the case by the number of finished cases.

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { finishedCaseCount, LEDGER_NAME, recordOwnerAction, viaAccountRoute, viaServerRoute, WHY } from "../src/vana-owner-action-path.ts";

const scratch = () => mkdtempSync(join(tmpdir(), "owner-action-paths-"));
const lines = (dir: string) =>
  readFileSync(join(dir, LEDGER_NAME), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Record<string, unknown>);

it("a line carries the way, the site, the reason and the number of cases finished before it", () => {
  const dir = scratch();
  const times = join(dir, "case-times.tsv");
  writeFileSync(times, "family:a\t1\nfamily:b\t2\n");
  const env = { PDPP_VANA_PAGE_DIR: dir, PDPP_CASE_TIMES_FILE: times } as NodeJS.ProcessEnv;
  recordOwnerAction({ action: "end-grant", path: "server-route", route: "POST /pdpp/v1/revoke", site: "x", grants: 1, why: WHY.notConverted }, env);
  const [line] = lines(dir);
  assert.equal(line?.finishedCases, 2);
  assert.equal(line?.path, "server-route");
  assert.equal(line?.why, WHY.notConverted);
  assert.equal(line?.grants, 1);
});

it("it writes nothing, and does not throw, when the run has no page directory or the directory is gone", () => {
  assert.doesNotThrow(() => recordOwnerAction({ action: "operator", path: "server-route", route: "r", site: "s" }, {} as NodeJS.ProcessEnv));
  assert.doesNotThrow(() =>
    recordOwnerAction({ action: "operator", path: "server-route", route: "r", site: "s" }, { PDPP_VANA_PAGE_DIR: join(scratch(), "missing") } as NodeJS.ProcessEnv)
  );
  assert.equal(finishedCaseCount({} as NodeJS.ProcessEnv), null);
});

it("viaServerRoute and viaAccountRoute record their way and return what the request returned", async () => {
  const dir = scratch();
  const keep = process.env.PDPP_VANA_PAGE_DIR;
  process.env.PDPP_VANA_PAGE_DIR = dir;
  try {
    assert.equal(await viaServerRoute({ action: "erase", route: "r", site: "s", why: WHY.noControl }, async () => 7), 7);
    assert.equal(await viaAccountRoute({ action: "end-grants", route: "r", site: "s", why: WHY.interfaceUnderTest }, async () => "ok"), "ok");
  } finally {
    if (keep === undefined) delete process.env.PDPP_VANA_PAGE_DIR;
    else process.env.PDPP_VANA_PAGE_DIR = keep;
  }
  assert.deepEqual(
    lines(dir).map((l) => l.path),
    ["server-route", "account-route"]
  );
});
