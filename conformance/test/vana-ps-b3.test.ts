// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { test } from "node:test";
import { DECLARATION_SELECTION_FIXTURE as SEEDS } from "@pdpp/conformance-suite";
import { temporalSortDeclarations, VANA_B3_VIEW, vanaB3Adapter, vanaB3Authorization } from "../src/vana-ps-b3.ts";

type Json = Record<string, unknown>;

const metadataFor = (entry: typeof SEEDS.dates | typeof SEEDS.instants, change: Json = {}): Json => ({
  object: "stream_metadata",
  name: entry.stream,
  cursor_field: entry.cursor,
  consent_time_field: entry.consent,
  schema: {
    properties: {
      [entry.cursor]: { type: "string", format: entry.format },
      [entry.consent]: { type: "string", format: entry.format },
    },
  },
  ...change,
});

const reader = (change: Record<string, Json> = {}) => (stream: string) =>
  Promise.resolve(
    [SEEDS.dates, SEEDS.instants]
      .filter((entry) => entry.stream === stream)
      .map((entry) => metadataFor(entry, change[stream]))[0]
  );

test("temporal sort declarations are read back from the two streams' owner metadata", async () => {
  const rows = await temporalSortDeclarations(reader());
  assert.deepEqual(rows, [SEEDS.dates, SEEDS.instants].map((entry) => ({ ...entry })));
  assert.ok(isDeepStrictEqual(rows?.[0], SEEDS.dates) && isDeepStrictEqual(rows?.[1], SEEDS.instants));
});

test("a stream whose metadata shows another cursor, another consent field or no metadata supplies nothing", async () => {
  assert.equal(await temporalSortDeclarations(reader({ [SEEDS.dates.stream]: { cursor_field: "other" } })), undefined);
  assert.equal(
    await temporalSortDeclarations(reader({ [SEEDS.instants.stream]: { consent_time_field: SEEDS.instants.cursor } })),
    undefined
  );
  assert.equal(await temporalSortDeclarations(() => Promise.resolve(undefined)), undefined);
});

test("the deployment claim is the target configuration's own answer, and absent when it gives none", () => {
  const base = { baseUrl: "http://127.0.0.1:1", ownerBootstrapToken: "x" };
  assert.equal(vanaB3Authorization({ ...base, deployment: "test" }).deployment?.purpose, "test");
  assert.equal(vanaB3Authorization({ ...base, deployment: "production" }).deployment?.purpose, "production");
  assert.equal(vanaB3Authorization({ ...base, deployment: "staging" }).deployment, undefined);
  assert.equal(vanaB3Authorization(base).deployment, undefined);
  const source = vanaB3Authorization({ ...base, deployment: "test" }).deployment?.source ?? "";
  assert.ok(URL.canParse(source) && new URL(source).protocol === "https:");
});

test("the view the adapter records is the one the launcher declares and the target restates", async () => {
  const [view] = (await vanaB3Adapter().declaredViews?.()) ?? [];
  assert.deepEqual(view, { stream: VANA_B3_VIEW.stream, view: VANA_B3_VIEW.view, fields: [...VANA_B3_VIEW.fields] });
  const target = JSON.parse(readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8")) as {
    capabilities: { views: boolean };
    streams: { name: string; expectedOwnerMetadata?: { query?: unknown; views?: unknown; schemaFieldTypes?: Json } }[];
  };
  assert.equal(target.capabilities.views, true);
  const stream = target.streams.find((entry) => entry.name === VANA_B3_VIEW.stream);
  for (const field of VANA_B3_VIEW.fields) {
    assert.ok(Object.hasOwn(stream?.expectedOwnerMetadata?.schemaFieldTypes ?? {}, field), `${field} is declared`);
  }
  assert.deepEqual(stream?.expectedOwnerMetadata?.views, [
    { id: VANA_B3_VIEW.view, label: "Title only", fields: [...VANA_B3_VIEW.fields] },
  ]);
  const launcher = readFileSync(new URL("../scripts/vana-target.sh", import.meta.url), "utf8");
  assert.ok(launcher.includes(`views: [{ id: "${VANA_B3_VIEW.view}", label: "Title only", fields: ["id", "title"] }]`));
  // RS-9's declared range filter: a stream with records, whose field is in its fields.
  const range = stream?.expectedOwnerMetadata?.query as { range_filters: Record<string, string[]> };
  assert.deepEqual(range, { range_filters: { source_updated_at: ["gte", "lte"] } });
  assert.ok(launcher.includes('query: { range_filters: { source_updated_at: ["gte", "lte"] } }'));
});
