// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The upgrade control clears the stored bearer-to-family link of the families issued as "unlinked" while the server is stopped,
// leaves the linked family as issued, and reads each family's link back from the file.

import assert from "node:assert/strict";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { upgradeFamiliesMembers } from "../src/vana-ps-upgrade-families.ts";

async function world() {
  const dir = await mkdtemp(join(tmpdir(), "pdpp-upgrade-families-test-"));
  const db = new DatabaseSync(join(dir, "pdpp-auth.db"));
  db.exec(`CREATE TABLE pdpp_state_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL); INSERT INTO pdpp_state_meta VALUES (1, 2);
    CREATE TABLE pdpp_access_tokens (token_hash TEXT PRIMARY KEY, grant_id TEXT, token_kind TEXT NOT NULL, family_id TEXT);`);
  db.close();
  let count = 0;
  const order: string[] = [];
  const issue = async () => {
    const grantId = `g${++count}`;
    const writer = new DatabaseSync(join(dir, "pdpp-auth.db"));
    writer.prepare("INSERT INTO pdpp_access_tokens VALUES (?, ?, 'client', ?)").run(`t${count}`, grantId, `fam${count}`);
    writer.close();
    return { grantId, accessToken: `a${count}`, refreshToken: `r${count}`, clientId: "c" } as never;
  };
  const process = {
    async restart(whileStopped?: (stateDir: string) => Promise<void>) {
      order.push("stopped");
      await whileStopped?.(dir);
      order.push("started");
    },
  };
  return { order, members: upgradeFamiliesMembers(process as never, issue as never) };
}

test("the unlinked family loses its stored link, the linked one keeps it, and the file says so", async () => {
  const { members, order } = await world();
  const linked = await members.issueLegacyFamily!("linked");
  const missing = await members.issueLegacyFamily!("unlinked");
  const state = await members.upgradeFamilies!();
  assert.deepEqual(order, ["stopped", "started"]);
  assert.deepEqual(state?.families, [
    { grantId: (linked as { grantId: string }).grantId, persistedBearerLink: true },
    { grantId: (missing as { grantId: string }).grantId, persistedBearerLink: false },
  ]);
  assert.notEqual(state?.writerVersion, state?.readerVersion);
});

test("with no family issued there is nothing to upgrade", async () => {
  const { members, order } = await world();
  assert.equal(await members.upgradeFamilies!(), null);
  assert.deepEqual(order, []);
});
