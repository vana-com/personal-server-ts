// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { historyStorageMember } from "../src/vana-ps-history-devices.ts";

const base = process.env.TMPDIR ?? `${process.env.HOME}/.tmp`;

test("each history file is read from the machine; a journal not yet created reads its directory", async () => {
  const stateDir = await mkdtemp(join(base, "pdpp-history-devices-"));
  await writeFile(join(stateDir, "pdpp-auth.db"), "");
  await writeFile(join(stateDir, "pdpp-auth.db.history-anchor.json"), "{}");
  const devices = await historyStorageMember({ stateDir }).historyStorageDevices?.();
  assert.deepEqual(devices?.files.map(({ name }) => name), ["database", "anchor", "pending-action journal"]);
  assert.equal(new Set(devices?.files.map(({ device }) => device)).size, 1);
  assert.match(devices?.files[0]?.read ?? "", /^st_dev of .*pdpp-auth\.db$/u);
  assert.match(devices?.files[2]?.read ?? "", /is not created until its first record/u);
});

test("a state directory that does not exist is an error, not a device", async () => {
  await assert.rejects(() => historyStorageMember({ stateDir: join(base, "pdpp-no-such-state-dir") }).historyStorageDevices?.() as Promise<unknown>);
});
