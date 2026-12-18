// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Two facts about the resources part of the kit that a run otherwise finds only on a live server.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const res = JSON.parse(readFileSync(new URL("../v3/parts/res.json", import.meta.url), "utf8")) as {
  routes: Record<string, { method?: string; body?: { body?: Record<string, unknown>; views?: unknown } }>;
};

const base = JSON.parse(readFileSync(new URL("../v3/parameters.base.json", import.meta.url), "utf8")) as {
  instanceRemoval?: string;
  identityClients?: { clientId: string; sources: string[]; trusted: boolean }[];
};

test("the kit offers connection removal and says it retires the handle, because Vana cannot put a removed connection back", () => {
  // Vana's delete erases the connection for good; registering the same id again answers 409 connection_deleted
  // (packages/server/src/storage/pdpp-records-sqlite-store.ts registerConnection). The suite puts the owner's state back
  // with a new connection (`instanceRemoval: "retires-handle"`) and does not offer the cases that can only restore the
  // old handle, so the seeded cast is never left removed.
  assert.equal(res.routes.instanceDisconnect?.method, "DELETE");
  assert.equal(base.instanceRemoval, "retires-handle");
});

test("the kit names the two clients the launcher registers in the registry's identity states", () => {
  // scripts/vana-target.sh registers identity_named (client_name) and identity_approved (client_name, app_approved).
  assert.deepEqual(
    base.identityClients?.map(({ clientId, sources, trusted }) => ({ clientId, sources, trusted })),
    [
      { clientId: "identity_named", sources: ["registration"], trusted: false },
      { clientId: "identity_approved", sources: ["registration"], trusted: true },
    ]
  );
});

test("the kit's ingest passes a record's op through, so a delete the suite sends is not stored as an upsert", () => {
  // The suite's record writes carry `op` only when a record has one; `{record.op?}` drops the member otherwise.
  assert.equal(res.routes.ingest?.body?.body?.op, "{record.op?}");
});

test("the kit's declaration routes publish views only on the stream that declares them, as Core 5 says", () => {
  // Core publishes a view on its stream (`streams[].views`, each with `id`, `label` and `fields`). The product serves
  // that list in owner stream metadata, so the kit adds no source-level list: such a list would also show the view on
  // every other stream that declares its fields.
  for (const name of ["declarationSubmit", "declarationWithdraw", "viewChange"]) {
    assert.equal(res.routes[name]?.body?.views as unknown, undefined, name);
    const streams = res.routes[name]?.body?.streams as { body?: { views?: unknown } } | undefined;
    assert.equal(streams?.body?.views, "{stream.views?}", name);
  }
});
