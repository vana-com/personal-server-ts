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

test("the kit names the clients the launcher registers in the registry's identity states", () => {
  // music_recommendations is the app that asks with no name and no trust. scripts/vana-target.sh registers
  // identity_named (client_name) and identity_approved (client_name, app_approved).
  assert.deepEqual(
    base.identityClients?.map(({ clientId, sources, trusted }) => ({ clientId, sources, trusted })),
    [
      { clientId: "music_recommendations", sources: [], trusted: false },
      { clientId: "identity_named", sources: ["registration"], trusted: false },
      { clientId: "identity_approved", sources: ["registration"], trusted: true },
    ]
  );
});

test("the kit's ingest passes a record's op through, so a delete the suite sends is not stored as an upsert", () => {
  // The suite's record writes carry `op` only when a record has one; `{record.op?}` drops the member otherwise.
  assert.equal(res.routes.ingest?.body?.body?.op, "{record.op?}");
});

test("the kit's declaration routes pass the suite's views through on each stream, and add no source-wide list", () => {
  // Core publishes a view on its stream (`streams[].views`, each with `id`, `label` and `fields`). The product serves
  // each stream's own declared views in owner stream metadata, so the kit passes the suite's stream lists through
  // unchanged (`{...?}` drops a list the suite does not send) and writes no source-wide list built from them.
  for (const name of ["declarationSubmit", "declarationWithdraw", "viewChange"]) {
    assert.equal(res.routes[name]?.body?.views as unknown, undefined, name);
    const streams = (res.routes[name]?.body as Record<string, unknown> | undefined)?.["streams"] as { body?: { views?: unknown } } | undefined;
    assert.equal(streams?.body?.views, "{stream.views?}", name);
  }
});

test("the kit binds declarationDocumentSubmit whole, so RS-17 can be judged from admission refusals", () => {
  // RS-17 (Core 2596): the suite case falls back to declaration admission when no openProvenanceProbe is
  // offered -- baseline accepted, then an unrecognized streams[].semantics and an unrecognized source.kind
  // refused (suite unknown-declaration-values.ts). That needs the exact document the case wrote to reach
  // the product's operator route, so the body is {document} alone and the credential is the operator's.
  const decl = JSON.parse(readFileSync(new URL("../v3/parts/decl.json", import.meta.url), "utf8")) as {
    routes: Record<string, { method?: string; url?: string; as?: string; body?: unknown }>;
  };
  assert.deepEqual(decl.routes.declarationDocumentSubmit, {
    method: "POST",
    url: "{rs}/pdpp/declarations",
    as: "operator",
    body: "{document}",
    returns: { declarationVersion: "$.version", retainedDigest: "$.digest" },
  });
});

test("the kit carries both known stream semantics and the producer decision decoder", () => {
  // The known controls RS-17 compares an unrecognized semantic against: one append_only stream, one
  // mutable_state stream, and where the producer's reply states accepted / unchanged / conflict.
  const operator = JSON.parse(readFileSync(new URL("../v3/parts/operator.json", import.meta.url), "utf8")) as {
    producerReceipt: Record<string, string>;
    operatorHttp: { retainedRevision: { streams: { name: string; semantics: string }[] } };
  };
  assert.deepEqual(
    operator.operatorHttp.retainedRevision.streams.map(({ name, semantics }) => [name, semantics]),
    [
      ["operator_append", "append_only"],
      ["operator_mutable", "mutable_state"],
    ]
  );
  assert.equal(operator.producerReceipt.accepted, "accepted");
  assert.equal(operator.producerReceipt.conflict, "append_only_conflict");
});
