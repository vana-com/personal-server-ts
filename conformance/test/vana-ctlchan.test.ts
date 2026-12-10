// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's declared `restart` control: a plain restart restarts the disposable server, a restore from backup puts
// back the named or latest backup, and anything the kit does not offer is declined as not supported.

import assert from "node:assert/strict";
import test from "node:test";
import { vanaDeclaredControls } from "../src/vana-ctlchan.ts";

function standIn() {
  const calls: string[] = [];
  let counter = 0;
  const process = {
    restart: async () => {
      calls.push("restart");
    },
  };
  const members = {
    captureMain: async () => `snapshot-${++counter}`,
    restoreMain: async (snapshot: string) => {
      calls.push(`restore ${snapshot}`);
    },
  };
  return { calls, declared: vanaDeclaredControls(process, members) };
}

function restartRun(declared: ReturnType<typeof vanaDeclaredControls>) {
  const binding = declared.controls?.restart;
  assert.equal(binding?.kind, "binding");
  return binding.run;
}

test("a plain restart restarts the disposable server on its own state", async () => {
  const { calls, declared } = standIn();
  const observed = await restartRun(declared)({ action: "restart", deployment: "vana" });
  assert.deepEqual(calls, ["restart"]);
  assert.deepEqual(observed, { state: "ready", persistedState: true });
});

test("a database-only restore puts back the named backup, or the latest one the case took", async () => {
  const { calls, declared } = standIn();
  const first = await declared.captureMain?.();
  assert.ok(first);
  await declared.captureMain?.();
  const run = restartRun(declared);
  await run({ action: "restart", deployment: "vana", restoreFrom: "database-only", terminalEvent: "g", backup: first });
  await run({ action: "restart", deployment: "vana", restoreFrom: "database-only", terminalEvent: "g" });
  assert.deepEqual(calls, ["restore snapshot-1", "restore snapshot-2"]);
});

test("a restore with no backup taken throws; stop alone and other restore sources are not supported", async () => {
  const { declared } = standIn();
  const run = restartRun(declared);
  await assert.rejects(run({ action: "restart", deployment: "vana", restoreFrom: "database-only", terminalEvent: "g" }), /No backup/u);
  await assert.rejects(run({ action: "stop", deployment: "vana" }), { name: "NotSupportedError" });
  await assert.rejects(
    run({ action: "restart", deployment: "vana", restoreFrom: "backup", terminalEvent: "g", backup: "snapshot-1" }),
    { name: "NotSupportedError" },
  );
  await assert.rejects(
    run({ action: "restart", deployment: "vana", restoreFrom: "stale-replica", terminalEvent: "g" }),
    { name: "NotSupportedError" },
  );
});
