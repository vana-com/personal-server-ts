// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaOwnerListSortFixture, vanaResourceReferenceFixture } from "../src/vana-ps-records-fixtures.ts";
import { VANA_SEED_TARGET_STREAM, type VanaSeedKit } from "../src/vana-ps-seed-fixtures.ts";

for (const targetHandle of ["client-handle", "different-handle", null] as const) {
  test(`reference sync needs the exact independently witnessed target handle: ${targetHandle}`, async () => {
    let connections = 0;
    const kit: VanaSeedKit = {
      sourceOwner: async () => "fixture-owner",
      endedInstanceHandle: async () => null,
      openInstance: async () => ({ id: `owned-${++connections}`, scoped: "fixture-owner-scoped" }),
      ingest: async () => true,
      remove: async () => true,
      frozen: () => ({}),
      issueClient: async (_owner, instances, fields, extra) => {
        assert.deepEqual(instances.map(({ id }) => id), ["owned-1"]);
        assert.deepEqual(fields, ["id", "ref"]);
        assert.deepEqual(extra, [{ name: VANA_SEED_TARGET_STREAM, fields: ["id"] }]);
        return {
          accessToken: "fixture-client",
          grantId: "fixture-grant",
          grant: {
            streams: targetHandle === null ? [] : [{
              name: VANA_SEED_TARGET_STREAM,
              instance_ids: [targetHandle],
            }],
          },
          handles: ["client-handle"],
          handleOf: new Map([["owned-1", "client-handle"]]),
          tokenResponse: {},
        };
      },
      issued: ({ accessToken, grantId, grant }) => ({ accessToken, grantId, rawGrant: grant, streams: [] }),
    };
    const fixture = await vanaResourceReferenceFixture(kit)();
    assert.ok(fixture);
    assert.equal(fixture.ownerLookup?.targetInstanceId, "owned-1");
    assert.equal(fixture.allowed.referringInstanceId, "client-handle");
    assert.equal(!!fixture.sync, targetHandle === "client-handle");
    if (fixture.sync) assert.equal(fixture.target.instanceId, "client-handle");
  });
}

test("owner sort publishes prior then current cursor revisions and returns the three captures after the second", async () => {
  const published: { version: string; cursor: string }[] = [];
  const ingested: { instance: string; ids: string[]; stream: string }[] = [];
  const reads: string[] = [];
  let connections = 0;
  const kit: VanaSeedKit = {
    sourceOwner: async () => "fixture-owner",
    endedInstanceHandle: async () => null,
    openInstance: async () => ({ id: `conn-${++connections}`, scoped: "fixture-scoped" }),
    ingest: async (_owner, instance, rows, stream) => {
      ingested.push({ instance, ids: rows.map(({ id }) => id), stream: stream ?? "" });
      return true;
    },
    remove: async () => true,
    frozen: () => ({}),
    issued: ({ accessToken, grantId, grant }) => ({ accessToken, grantId, rawGrant: grant, streams: [] }),
    issueClient: async (_owner, instances, fields, _extra, main) => {
      // One grant per connection: the server refuses a grant that lists two connections of one stream.
      assert.equal(instances.length, 1);
      assert.deepEqual(fields, ["id", "prior_at", "current_at"]);
      assert.equal(main?.name, "sort_witnesses");
      const [instance] = instances;
      const handle = instance?.id === "conn-1" ? "client-1" : "client-2";
      return {
        accessToken: `fixture-client-${handle}`,
        grantId: `fixture-grant-${handle}`,
        grant: { streams: [] },
        handles: [],
        tokenResponse: {},
        handleOf: new Map([[instance!.id, handle]]),
      };
    },
  };
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url.endsWith("/pdpp/declarations")) {
      const body = JSON.parse(String(init?.body)) as { declaration_version: string; streams: { name: string; cursor_field?: string }[] };
      const stream = body.streams.find(({ name }) => name === "sort_witnesses");
      published.push({ version: body.declaration_version, cursor: stream?.cursor_field ?? "" });
      return new Response(JSON.stringify({ version: body.declaration_version, digest: "d" }), { status: 200 });
    }
    reads.push(url);
    return new Response(JSON.stringify({ data: [] }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;

  const fixture = await vanaOwnerListSortFixture(kit, { baseUrl: "http://127.0.0.1:1", http, operatorToken: "op" })();

  assert.deepEqual(
    published.map(({ cursor }) => cursor),
    ["prior_at", "current_at"]
  );
  assert.equal(ingested.length, 2);
  assert.deepEqual(
    ingested.map(({ stream }) => stream),
    ["sort_witnesses", "sort_witnesses"]
  );
  assert.deepEqual(ingested[0]?.ids.sort(), ["b", "c", "e"].sort());
  assert.deepEqual(ingested[1]?.ids.sort(), ["a", "d", "f"].sort());
  assert.equal(reads.length, 4, "two client reads (one per connection) and two owner reads");
  assert.equal(fixture?.priorDeclaration.version, published[0]?.version);
  assert.equal(fixture?.currentDeclaration.version, published[1]?.version);
  assert.equal(fixture?.currentDeclaration.cursorField, "current_at");
  assert.equal(fixture?.owner.asc.query?.order, "asc");
  assert.equal(fixture?.owner.desc.query?.order, "desc");
  const client = fixture?.client;
  assert.ok(client && "grants" in client);
  assert.deepEqual(
    client.grants.map(({ asc }) => asc.clientRecordScope?.grantId),
    ["fixture-grant-client-1", "fixture-grant-client-2"]
  );
  assert.deepEqual(fixture?.instances, [
    { owner: "conn-1", client: "client-1" },
    { owner: "conn-2", client: "client-2" },
  ]);
});
