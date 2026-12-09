// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES, resourceData } from "@pdpp/conformance-suite";
import { vanaOwnerOrder, vanaOwnerQueryViews, vanaViewChange } from "../src/vana-ps-owner-query.ts";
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
    declaredCursorField: "created_at",
  });
  assert.ok(order);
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
  assert.deepEqual(declaration.views, [{ name: "title", fields: ["title"] }]);
  const carrying = declaration.streams.filter(({ schema }) => "title" in schema.properties).map(({ name }) => name);
  assert.deepEqual(carrying, ["notes"]);
});

test("missing or inconsistent cursor fields omit the order witness", () => {
  const cast = { primary: "notes", keyOnly: "folders", records: [] };
  assert.equal(vanaOwnerOrder({ ...cast, cursorField: undefined, declaredCursorField: "created_at" }), undefined);
  assert.equal(vanaOwnerOrder({ ...cast, cursorField: "created_at", declaredCursorField: undefined }), undefined);
  assert.equal(vanaOwnerOrder({ ...cast, cursorField: "created_at", declaredCursorField: "updated_at" }), undefined);
});

test("order rejects calendar rollovers and compares all fractional digits", () => {
  const cast = { primary: "notes", keyOnly: "folders", cursorField: "created_at", declaredCursorField: "created_at" };
  const row = (id: string, created_at: string) => ({ id, stream: "notes", instance_id: "conn-a", data: { created_at } });
  const records = [
    row("a-later", "2026-02-28T01:00:00.123456790+01:00"),
    row("z-earlier", "2026-02-28T00:00:00.123456789Z"),
    row("invalid-day", "2026-02-30T01:00:00Z"),
    row("invalid-hour", "2026-02-28T24:00:00Z"),
    row("invalid-offset", "2026-02-28T00:00:00+00:60"),
  ];
  const order = vanaOwnerOrder({ ...cast, records });
  assert.deepEqual(order?.ascending, ["conn-a/z-earlier", "conn-a/a-later", "conn-a/invalid-day", "conn-a/invalid-hour", "conn-a/invalid-offset"]);
  assert.deepEqual(order?.descending, ["conn-a/a-later", "conn-a/z-earlier", "conn-a/invalid-offset", "conn-a/invalid-hour", "conn-a/invalid-day"]);
  assert.equal(vanaOwnerOrder({ ...cast, records: [row("leap", "2016-12-31T23:59:60Z")] }), undefined);
});

test("every view change, on one fixture or several, posts a distinct revision with exactly the asked fields", async () => {
  const published: { url: string; method: string; auth: string; version: string; views: unknown }[] = [];
  const http: typeof fetch = async (url, init) => {
    const body = JSON.parse(String(init?.body)) as { declaration_version: string; views: unknown };
    const headers = new Headers(init?.headers);
    published.push({
      url: String(url),
      method: String(init?.method),
      auth: headers.get("authorization") ?? "",
      version: body.declaration_version,
      views: body.views,
    });
    return Response.json({ version: body.declaration_version, digest: "mock-digest" });
  };
  const config = {
    baseUrl: "https://fixture.example",
    http,
    operatorToken: "synthetic",
    boot: () => ({ declaration_version: "initial", views: vanaOwnerQueryViews() }),
  };
  const first = vanaViewChange(config);
  const second = vanaViewChange(config);
  assert.ok(first && second);
  await first(["id"]);
  await first(["id", "body"]);
  await second(["title"]);
  assert.deepEqual(
    published.map(({ url, method, auth }) => [url, method, auth]),
    Array(3).fill(["https://fixture.example/pdpp/declarations", "POST", "Bearer synthetic"])
  );
  assert.deepEqual(
    published.map(({ views }) => views),
    [[{ name: "title", fields: ["id"] }], [{ name: "title", fields: ["id", "body"] }], [{ name: "title", fields: ["title"] }]]
  );
  assert.equal(new Set(published.map(({ version }) => version)).size, 3);
  assert.equal(vanaViewChange({ ...config, operatorToken: undefined }), undefined);
  assert.equal(vanaViewChange({ ...config, operatorToken: "" }), undefined);
});

test("order compares code points, not UTF-16 units, and omits the witness for an unknown local offset", () => {
  const cast = { primary: "notes", keyOnly: "folders", cursorField: "at", declaredCursorField: "at" };
  const row = (id: string, at: string) => ({ id, stream: "notes", instance_id: "conn-a", data: { at } });
  // U+FF61 is one UTF-16 unit above the surrogate range; U+1F600 is a surrogate pair that string < puts first.
  const order = vanaOwnerOrder({ ...cast, records: [row("\u{1F600}", "2026-01-01T00:00:00Z"), row("\uFF61", "2026-01-01T00:00:00Z")] });
  assert.deepEqual(order?.ascending, ["conn-a/\uFF61", "conn-a/\u{1F600}"]);
  assert.equal(vanaOwnerOrder({ ...cast, records: [row("x", "2026-01-01T00:00:00-00:00")] }), undefined);
});
