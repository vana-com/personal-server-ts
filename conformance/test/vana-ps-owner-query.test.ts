// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES, resourceData } from "@pdpp/conformance-suite";
import { vanaOwnerOrder } from "../src/vana-ps-owner-query.ts";
import { vanaResourcesDeclaration } from "../src/vana-ps-resources.ts";
import { vanaViewRevision } from "../src/vana-w4-build-a.ts";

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
  // The suite fixture holds two keys per instance that order differently by code unit and by code point
  // (pdpp b5cccb02b0, Core 2245): U+10000 sorts after U+FF5E by code point, so it comes first descending.
  assert.deepEqual(order.keyOnly?.descending, [
    "conn-b/f1",
    "conn-b/cp-\u{10000}",
    "conn-b/cp-\uFF5E",
    "conn-a/f2",
    "conn-a/f1",
    "conn-a/cp-\u{10000}",
    "conn-a/cp-\uFF5E",
  ]);
});

test("the declaration carries the owner-query view and the titles view, on a field only the primary stream declares", () => {
  const declaration = vanaResourcesDeclaration() as {
    views: unknown;
    streams: { name: string; cursor_field?: string; schema: { properties: object } }[];
  };
  assert.deepEqual(declaration.views, [
    { name: "title", fields: ["title"] },
    { name: "titles", fields: ["id", "title"] },
  ]);
  const carrying = declaration.streams.filter(({ schema }) => "title" in schema.properties).map(({ name }) => name);
  assert.deepEqual(carrying, ["notes"]);
  // The order witness needs the primary stream's declared cursor; without it the order cases would silently not run.
  assert.equal(declaration.streams.find(({ name }) => name === "notes")?.cursor_field, "created_at");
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

test("order compares code points, not UTF-16 units, and omits the witness for an unknown local offset", () => {
  const cast = { primary: "notes", keyOnly: "folders", cursorField: "at", declaredCursorField: "at" };
  const row = (id: string, at: string) => ({ id, stream: "notes", instance_id: "conn-a", data: { at } });
  // U+FF61 is one UTF-16 unit above the surrogate range; U+1F600 is a surrogate pair that string < puts first.
  const order = vanaOwnerOrder({ ...cast, records: [row("\u{1F600}", "2026-01-01T00:00:00Z"), row("\uFF61", "2026-01-01T00:00:00Z")] });
  assert.deepEqual(order?.ascending, ["conn-a/\uFF61", "conn-a/\u{1F600}"]);
  assert.equal(vanaOwnerOrder({ ...cast, records: [row("x", "2026-01-01T00:00:00-00:00")] }), undefined);
});

test("the view change republishes only the titles view's fields and keeps the owner-query view", async () => {
  const posted: { url: string; method: string | undefined; authorization: string | undefined; document: Record<string, unknown> }[] = [];
  const http = (async (url: string, init: { method?: string; headers: Record<string, string>; body: string }) => {
    const document = JSON.parse(init.body) as Record<string, unknown>;
    posted.push({ url, method: init.method, authorization: init.headers.authorization, document });
    return new Response(JSON.stringify({ version: document.declaration_version, digest: "d" }), { status: 200 });
  }) as unknown as typeof fetch;
  const boot = vanaResourcesDeclaration();
  const revision = vanaViewRevision({ baseUrl: "http://ps.invalid", http, operatorToken: "op" }, () =>
    vanaResourcesDeclaration()
  );
  await revision.change(["body"]);
  await revision.restore();
  assert.equal(posted.length, 2);
  for (const call of posted) {
    // The operator's own admission route, authenticated as the operator.
    assert.equal(call.url, "http://ps.invalid/pdpp/declarations");
    assert.equal(call.method, "POST");
    assert.equal(call.authorization, "Bearer op");
    const { views: _views, declaration_version: _version, ...rest } = call.document;
    const { views: _bootViews, declaration_version: _bootVersion, ...bootRest } = boot;
    assert.deepEqual(rest, bootRest);
  }
  assert.deepEqual(posted[0]?.document.views, [
    { name: "title", fields: ["title"] },
    { name: "titles", fields: ["body"] },
  ]);
  assert.deepEqual(posted[1]?.document.views, boot.views);
  const versions = [boot.declaration_version, ...posted.map(({ document }) => document.declaration_version)];
  assert.equal(new Set(versions).size, 3);
});
