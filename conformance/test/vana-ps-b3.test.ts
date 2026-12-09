// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { test } from "node:test";
import { DECLARATION_SELECTION_FIXTURE as SEEDS } from "@pdpp/conformance-suite";
import { temporalSortDeclarations, vanaB3Authorization } from "../src/vana-ps-b3.ts";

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

test("metadata that shows another cursor or consent field reaches the case as shown; no document supplies nothing", async () => {
  const other = await temporalSortDeclarations(reader({ [SEEDS.dates.stream]: { cursor_field: "other" } }));
  assert.equal(other?.[0]?.cursor, "other");
  assert.equal(isDeepStrictEqual(other?.[0], SEEDS.dates), false);
  const swapped = await temporalSortDeclarations(
    reader({ [SEEDS.instants.stream]: { consent_time_field: SEEDS.instants.cursor } })
  );
  assert.equal(swapped?.[1]?.consent, SEEDS.instants.cursor);
  const missing = await temporalSortDeclarations(reader({ [SEEDS.dates.stream]: { cursor_field: undefined } }));
  assert.equal(missing?.[0]?.cursor, "");
  assert.equal(await temporalSortDeclarations(() => Promise.resolve(undefined)), undefined);
});

test("no deployment claim is supplied (S10-grant-integrity-2 stays Not verified at the pinned suite, which asks for one)", () => {
  const base = { baseUrl: "http://127.0.0.1:1", ownerBootstrapToken: "x" };
  assert.equal(Object.hasOwn(vanaB3Authorization(base), "deployment"), false);
  assert.equal(Object.hasOwn(vanaB3Authorization({ ...base, deployment: "test" } as never), "deployment"), false);
});

test("the range filter the target restates is the one the launcher declares, and no stream-level view is declared", () => {
  const target = JSON.parse(readFileSync(new URL("../vana-personal-server.target.json", import.meta.url), "utf8")) as {
    streams: { name: string; expectedOwnerMetadata?: { query?: unknown; views?: unknown } }[];
  };
  const stream = target.streams.find((entry) => entry.name === "saved_tracks");
  // The product builds owner view metadata from source-level views only (packages/core/src/pdpp-http/stream-declarations.ts:41
  // at fe4271e1a), so saved_tracks declares no stream-level view and the target restates none.
  assert.equal(stream?.expectedOwnerMetadata?.views, undefined);
  const launcher = readFileSync(new URL("../scripts/vana-target.sh", import.meta.url), "utf8");
  assert.equal(launcher.includes('id: "title-only"'), false);
  // RS-9's declared range filter: a stream with records, whose field is in its fields.
  const range = stream?.expectedOwnerMetadata?.query as { range_filters: Record<string, string[]> };
  assert.deepEqual(range, { range_filters: { source_updated_at: ["gte", "lte"] } });
  assert.ok(launcher.includes('query: { range_filters: { source_updated_at: ["gte", "lte"] } }'));
});
