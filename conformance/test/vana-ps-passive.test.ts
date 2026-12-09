// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The passive operator records are what the server answered, whatever it answered, and a section the server would
// not let the kit arrange is left out.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { FixtureRecordWrite, RecordOperatorFixture } from "@pdpp/conformance-suite";
import { vanaPassiveOperatorEvidence } from "../src/vana-ps-passive.ts";

const BASE = "http://ps.test";

interface Call {
  readonly method: string;
  readonly url: string;
}

/** A server whose DELETE answers with the given status; everything else is live and accepted. */
function server(deleteStatus: number) {
  const calls: Call[] = [];
  const http = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ method, url });
    const headers = { "pdpp-version": "0.1" };
    if (url.endsWith("/pdpp/v1/owner/token")) {
      return Response.json({ access_token: "source-token" });
    }
    if (url.endsWith("/pdpp/v1/introspect")) {
      return Response.json({ active: true, pdpp_token_kind: "owner", source_id: "s", instance_ids: ["conn_1"], subject_id: "o" });
    }
    if (method === "DELETE") {
      return deleteStatus === 204
        ? new Response(null, { status: 204, headers })
        : Response.json({ error: { code: "not_implemented", type: "api_error" } }, { status: deleteStatus, headers });
    }
    return Response.json({ object: "record", id: "x", instance_id: "conn_1", stream: "operator_mutable", data: {} }, { headers });
  }) as typeof fetch;
  return { calls, http };
}

const fixture = (): RecordOperatorFixture => ({
  instanceId: "conn_1",
  ownerToken: "scoped",
  stream: "operator_mutable",
  write: (_record: FixtureRecordWrite) => Promise.resolve("accepted"),
});
const noSeed = {
  singleInstanceClientReadFixture: () => Promise.resolve(null),
  singleInstanceOwnerReadFixture: () => Promise.resolve(null),
};

test("an owner DELETE the server refused is recorded as refused, not as 204", async () => {
  const { http, calls } = server(405);
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(fixture()),
    http
  );
  await passive.capture();
  const evidence = await passive.read();
  assert.equal(evidence?.ownerDelete?.response.status, 405);
  assert.equal(evidence?.ownerDelete?.response.code, "not_implemented");
  assert.equal(evidence?.ownerDelete?.authorization.active, true);
  assert.equal(evidence?.ownerDelete?.request.path, "/v1/streams/operator_mutable/records/passive-delete-1");
  assert.equal(calls.filter(({ method }) => method === "DELETE").length > 0, true);
});

test("a record the server will not write leaves the section out", async () => {
  const { http } = server(204);
  const refusing = { ...fixture(), write: () => Promise.resolve("rejected" as const) };
  const passive = vanaPassiveOperatorEvidence(
    { baseUrl: BASE, ownerBootstrapToken: "boot" },
    noSeed,
    () => Promise.resolve(refusing),
    http
  );
  await passive.capture();
  const evidence = await passive.read();
  assert.equal(evidence?.ownerDelete, undefined);
  assert.equal(evidence?.withheldRecord, undefined);
});

test("reading before capture sends nothing and returns no records", async () => {
  const { http, calls } = server(204);
  const passive = vanaPassiveOperatorEvidence({ baseUrl: BASE, ownerBootstrapToken: "boot" }, noSeed, () => Promise.resolve(null), http);
  assert.equal(await passive.read(), null);
  assert.equal(calls.length, 0);
});
