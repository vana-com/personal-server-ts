// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaResourceReferenceFixture } from "../src/vana-ps-records-fixtures.ts";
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
