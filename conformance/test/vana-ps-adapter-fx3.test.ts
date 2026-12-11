// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { VanaPsAdapter } from "../src/vana-ps-adapter.ts";

function adapter(streams: ConstructorParameters<typeof VanaPsAdapter>[0]["streams"] = []) {
  return new VanaPsAdapter({
    baseUrl: "https://ps.example",
    capabilities: {
      blobs: false,
      incrementalSync: false,
      ownerTokens: false,
      refreshTokens: true,
      selfExport: false,
      separatedDeployment: false,
      singleUseGrants: false,
      views: false,
    },
    clientId: "client",
    ownerBootstrapToken: "owner-bootstrap",
    redirectUri: "https://client.example/callback",
    roles: ["authorization-server"],
    sourceId: "https://source.example",
    streams,
    targetId: "test-vana",
    targetVersion: "1",
  });
}

it("preserves the OAuth error and status from a refresh refusal", async (t) => {
  const target = adapter();
  const fixture = target as unknown as {
    ownerToken: () => Promise<string | null>;
    stageApproval: () => Promise<{ handle: string; reviewRevision: string }>;
  };
  fixture.ownerToken = () => Promise.resolve("owner-token");
  fixture.stageApproval = () => Promise.resolve({ handle: "approval", reviewRevision: "revision" });
  let tokenExchanges = 0;
  t.mock.method(globalThis, "fetch", (input: Parameters<typeof fetch>[0]) => {
    const url = String(input);
    if (url.endsWith("/approve")) {
      return new Response(JSON.stringify({ redirect_uri: "https://client.example/callback?code=code" }), {
        status: 200,
      });
    }
    tokenExchanges += 1;
    return tokenExchanges === 1
      ? new Response(JSON.stringify({ access_token: "access", refresh_token: "refresh" }), { status: 200 })
      : new Response(JSON.stringify({ error: "wrong_error" }), { status: 400 });
  });

  const grant = await target.issueRefreshableGrant({ streams: [], accessMode: "continuous" });
  assert.ok(grant);
  assert.deepEqual(await grant.refresh(grant.refreshToken), { refused: true, status: 400, errorCode: "wrong_error" });
});

it("does not accept a non-string OAuth token value on a successful response", async (t) => {
  const target = adapter();
  const fixture = target as unknown as {
    ownerToken: () => Promise<string | null>;
    stageApproval: () => Promise<{ handle: string; reviewRevision: string }>;
  };
  fixture.ownerToken = () => Promise.resolve("owner-token");
  fixture.stageApproval = () => Promise.resolve({ handle: "approval", reviewRevision: "revision" });
  t.mock.method(globalThis, "fetch", (input: Parameters<typeof fetch>[0]) =>
    String(input).endsWith("/approve")
      ? new Response(JSON.stringify({ redirect_uri: "https://client.example/callback?code=code" }), { status: 200 })
      : new Response(JSON.stringify({ access_token: 42, refresh_token: "refresh" }), { status: 200 })
  );

  assert.equal(await target.issueRefreshableGrant({ streams: [], accessMode: "continuous" }), null);
});

const seededFieldStream = [{
  name: "items",
  primaryKey: ["id"],
  fields: ["id", "label"],
  recordCount: 1,
  semantics: "mutable_state",
}] as const;

it("writes the exact field value to the instance observed with the record", async (t) => {
  const target = adapter(seededFieldStream);
  t.mock.method(target, "ownerToken", async () => "fixture-owner");
  let posted: unknown;
  t.mock.method(globalThis, "fetch", (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    if (path.endsWith("/records")) {
      return Response.json({ data: [{ id: "record", instance_id: "observed-instance", data: { id: "record", label: "old" } }] });
    }
    if (path.endsWith("/ingest")) {
      posted = JSON.parse(String(init?.body));
      return Response.json({ accepted: 1 });
    }
    assert.equal(path, "/v1/streams/items");
    return Response.json({ primary_key: ["id"], schema: { properties: { label: { type: "array" } } } });
  });
  assert.equal(await target.writeRecordField("items", "record", "label", ["exact"]), true);
  assert.deepEqual(
    (posted as { instance: string; data: unknown }[]).map(({ instance, data }) => ({ instance, data })),
    [{ instance: "observed-instance", data: { id: "record", label: ["exact"] } }],
  );
});

it("declines a field write when the same record id is observed in two instances", async (t) => {
  const target = adapter(seededFieldStream);
  t.mock.method(target, "ownerToken", async () => "fixture-owner");
  let requests = 0;
  t.mock.method(globalThis, "fetch", (input: Parameters<typeof fetch>[0]) => {
    assert.equal(new URL(String(input)).pathname, "/v1/streams/items/records");
    requests++;
    return Response.json({ data: ["a", "b"].map((instance_id) => ({ id: "same", instance_id, data: { id: "same" } })) });
  });
  assert.equal(await target.writeRecordField("items", "same", "label", "changed"), false);
  assert.equal(requests, 1);
});
