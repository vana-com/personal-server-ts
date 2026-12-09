// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The disposable producer fixture: a fresh connection per call, writes through the ordinary ingest route with the
// envelope the suite gives (a delete carries its key fields), and the product's decision passed back unchanged.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  VANA_OPERATOR_CONNECTOR,
  VANA_OPERATOR_SOURCE_ID,
  VANA_OPERATOR_STREAMS,
  vanaOperatorDeclaration,
  vanaOperatorScopes,
  vanaRecordOperatorFixture,
} from "../src/vana-ps-operator.ts";

const BASE = "http://ps.test";

interface Call {
  readonly body: unknown;
  readonly method: string;
  readonly url: string;
}

/** A server that registers connections, mints scoped owner tokens, and answers each ingest with the given result. */
function server(result: Record<string, unknown>) {
  const calls: Call[] = [];
  const http = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ url, method: init?.method ?? "GET", body });
    if (url.endsWith("/pdpp/v1/owner/token")) {
      return Response.json({ access_token: body?.instance_id ? "scoped-token" : "source-token" });
    }
    if (url.includes("/pdpp/connections/")) {
      return Response.json({}, { status: 200 });
    }
    return Response.json({ results: [{ index: 0, ...result }] });
  }) as typeof fetch;
  return { calls, http };
}

const record = (extra: Record<string, unknown> = {}) => ({
  stream: VANA_OPERATOR_STREAMS.mutable_state,
  key: "k",
  emitted_at: "2026-01-01T00:00:00Z",
  data: { id: "k", label: "x" },
  ...extra,
});

test("the declaration has one stream per write semantics, keyed by a required string id", () => {
  const declaration = vanaOperatorDeclaration() as { source: { id: string }; streams: Record<string, unknown>[] };
  assert.equal(declaration.source.id, VANA_OPERATOR_SOURCE_ID);
  assert.deepEqual(
    declaration.streams.map((stream) => [stream.semantics, stream.name]),
    [
      ["append_only", "operator_append"],
      ["mutable_state", "operator_mutable"],
    ]
  );
  for (const stream of declaration.streams) {
    assert.deepEqual(stream.primary_key, ["id"]);
    assert.equal(stream.cursor_field, "event_at");
  }
  assert.deepEqual(vanaOperatorScopes(), [
    `${VANA_OPERATOR_CONNECTOR}.operator_append`,
    `${VANA_OPERATOR_CONNECTOR}.operator_mutable`,
  ]);
});

test("each call registers a new connection and reads it with a token scoped to that connection", async () => {
  const { calls, http } = server({ outcome: "accepted" });
  const open = vanaRecordOperatorFixture({ baseUrl: BASE, ownerBootstrapToken: "boot" }, http);
  const first = await open("mutable_state");
  const second = await open("append_only");
  assert.ok(first && second);
  assert.notEqual(first.instanceId, second.instanceId);
  assert.match(first.instanceId, /^conn_[0-9a-f-]{36}$/u);
  assert.equal(first.ownerToken, "scoped-token");
  assert.equal(first.stream, "operator_mutable");
  assert.equal(second.stream, "operator_append");
  const scoped = calls.find((call) => (call.body as { instance_id?: string } | undefined)?.instance_id);
  assert.equal((scoped?.body as { instance_id: string }).instance_id, first.instanceId);
});

test("a write goes to the ingest route with the envelope as given, and a delete keeps its key fields", async () => {
  const { calls, http } = server({ outcome: "accepted" });
  const fixture = await vanaRecordOperatorFixture({ baseUrl: BASE, ownerBootstrapToken: "boot" }, http)("mutable_state");
  assert.ok(fixture);
  await fixture.write(record());
  await fixture.write(record({ op: "delete", data: { id: "other" } }));
  const ingests = calls.filter((call) => call.url.includes("/records/ingest"));
  assert.equal(ingests.length, 2);
  assert.match(ingests[0]?.url ?? "", /\/v1\/streams\/operator_mutable\/records\/ingest\?method=.*&binding_generation=1$/u);
  const [upsert] = ingests[0]?.body as Record<string, unknown>[];
  assert.equal(upsert?.op, undefined);
  assert.deepEqual(upsert?.data, { id: "k", label: "x" });
  const [removal] = ingests[1]?.body as Record<string, unknown>[];
  assert.equal(removal?.op, "delete");
  assert.deepEqual(removal?.data, { id: "other" });
});

test("the producer's decision is reported in the write profile's words, never reshaped", async () => {
  const decide = async (result: Record<string, unknown>) => {
    const { http } = server(result);
    const fixture = await vanaRecordOperatorFixture({ baseUrl: BASE, ownerBootstrapToken: "boot" }, http)("append_only");
    return await fixture?.write(record());
  };
  assert.equal(await decide({ outcome: "accepted" }), "accepted");
  assert.equal(await decide({ outcome: "unchanged" }), "duplicate");
  assert.equal(await decide({ outcome: "unchanged", flag: "append_only_conflict" }), "conflict");
  assert.equal(await decide({ outcome: "rejected", reason: "no" }), "rejected");
});
