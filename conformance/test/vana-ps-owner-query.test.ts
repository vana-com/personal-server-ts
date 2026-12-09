// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES, resourceData } from "@pdpp/conformance-suite";
import { vanaOwnerOrder, vanaOwnerQueryViews } from "../src/vana-ps-owner-query.ts";
import { vanaResourcesDeclaration } from "../src/vana-ps-resources.ts";

const names = { ...DEFAULT_NAMES, instances: { first: "conn-a", second: "conn-b", absent: "conn-z" } };

test("the owner order is derived from the cast's cursor values: valid instants, then the rest, each reversed for descending", () => {
  const data = resourceData(names);
  const stored = new Set([names.instances.first, names.instances.second]);
  const order = vanaOwnerOrder({
    records: data.initialRecords().filter(({ instance_id }) => stored.has(instance_id)),
    primary: "notes",
    keyOnly: "folders",
    cursorField: "created_at",
  });
  assert.deepEqual(order.ascending, [
    "conn-a/n1",
    "conn-b/n1",
    "conn-a/n2",
    "conn-b/n6",
    "conn-a/n3",
    "conn-a/n4",
    "conn-a/n5",
  ]);
  assert.deepEqual(order.descending, [
    "conn-a/n3",
    "conn-b/n6",
    "conn-a/n2",
    "conn-b/n1",
    "conn-a/n1",
    "conn-a/n5",
    "conn-a/n4",
  ]);
  assert.deepEqual(order.keyOnly?.descending, ["conn-b/f1", "conn-a/f2", "conn-a/f1"]);
});

test("the declaration carries the one view, on a field only the primary stream declares", () => {
  const declaration = vanaResourcesDeclaration() as { views: unknown; streams: { name: string; schema: { properties: object } }[] };
  assert.deepEqual(declaration.views, vanaOwnerQueryViews());
  const carrying = declaration.streams.filter(({ schema }) => "title" in schema.properties).map(({ name }) => name);
  assert.deepEqual(carrying, ["notes"]);
});
