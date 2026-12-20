// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `vana-account.sh stop` ends a run's Account: its process groups, its database container and its slot folder. Account's
// dev server writes into the slot's .next as it exits, so a removal right after SIGTERM can meet a folder that is not
// empty. The stop must still remove the database container (a run's cleanup counts its port as bound) and, once the
// writer is gone, the folder.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const script = new URL("../scripts/vana-account.sh", import.meta.url).pathname;

test("stop removes the database container and a slot folder its dev server still writes into on the way out", async () => {
  const root = mkdtempSync(join(tmpdir(), "account-stop-"));
  const state = join(root, "state");
  const checkout = join(root, "checkout");
  const slot = join(checkout, "apps", "account-slot-p4242");
  const bin = join(root, "bin");
  for (const dir of [state, join(slot, ".next", "dev"), bin]) mkdirSync(dir, { recursive: true });
  // A slot is a copy of the app: enough files that removing it takes a while.
  for (let i = 0; i < 3000; i++) writeFileSync(join(slot, `copy-${i}.js`), "x");
  // A docker stand-in that records what it was asked to do.
  writeFileSync(join(bin, "docker"), `#!/bin/sh\necho "$*" >> "${join(root, "docker.log")}"\n`);
  chmodSync(join(bin, "docker"), 0o755);

  // A stand-in dev server: on SIGTERM it keeps writing into the slot's .next for two seconds, then exits.
  const writer = spawn(
    "bash",
    ["-c", `trap 'i=0; end=$((SECONDS + 2)); while [ $SECONDS -lt $end ]; do echo x > "${slot}/.next/dev/_events_$i.json"; i=$((i + 1)); done; exit 0' TERM; while :; do sleep 0.05; done`],
    { detached: true, stdio: "ignore" },
  );
  const exited = new Promise((done) => writer.on("exit", done));
  writeFileSync(join(state, "next.pid"), String(writer.pid));
  await new Promise((done) => setTimeout(done, 200));

  const result = spawnSync("bash", [script, "stop"], {
    encoding: "utf8",
    env: {
      PATH: `${bin}:${process.env.PATH ?? ""}`,
      HOME: root,
      PDPP_VANA_ACCOUNT_STATE_DIR: state,
      PDPP_VANA_ACCOUNT_DB_PORT: "4243",
      PDPP_VANA_ACCOUNT_SLOT: "p4242",
      PDPP_VANA_ACCOUNT_CHECKOUT: checkout,
    },
  });
  await exited;
  assert.equal(result.status, 0, result.stderr);
  assert.match(readFileSync(join(root, "docker.log"), "utf8"), /^rm -f pdpp-vana-account-db-4243$/mu);
  assert.equal(existsSync(slot), false, `the slot folder is still there: ${result.stderr}`);
});
