// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { ownerInventory } from "../src/vana-ps-owner-inventory.ts";

const streams = [
  { name: "notes", instanceIds: ["a", "b"] },
  { name: "tags", instanceIds: ["a"] },
];

const listing = (ids: readonly string[], status = 200): typeof fetch =>
  (async () =>
    status === 200
      ? Response.json({ connections: ids.map((connection_id) => ({ connection_id })) })
      : Response.json({}, { status })) as typeof fetch;

test("the inventory keeps the seeded handles the owner's connection list shows, per stream", async () => {
  const inventory = await ownerInventory("http://ps.test", "t", "src", listing(["a", "b", "z"]), streams, ["a", "b"]);
  assert.deepEqual(inventory, {
    ownerStreams: ["notes", "tags"],
    ownerAuthorizedInstances: { notes: ["a", "b"], tags: ["a"] },
  });
});

test("a connection the server does not list is left out, not asserted", async () => {
  const inventory = await ownerInventory("http://ps.test", "t", "src", listing(["a"]), streams, ["a", "b"]);
  assert.deepEqual(inventory?.ownerAuthorizedInstances, { notes: ["a"], tags: ["a"] });
});

test("no readable connection list, or none of the seeded handles in it, supplies no inventory", async () => {
  assert.equal(await ownerInventory("http://ps.test", "t", "src", listing([], 403), streams, ["a", "b"]), undefined);
  assert.equal(await ownerInventory("http://ps.test", "t", "src", listing(["z"]), streams, ["a", "b"]), undefined);
});
