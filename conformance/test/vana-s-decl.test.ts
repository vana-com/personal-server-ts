// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The declaration readers report what the product's own owner routes serve, and name what a boot-only
// registry cannot serve instead of judging it.

import assert from "node:assert/strict";
import { test } from "node:test";
import { DECLARATION_SELECTION_FIXTURE as SEEDS, SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import { vanaDeclarationReader, vanaTwoStreamFloorReader } from "../src/vana-s-decl.ts";

const json = (body: unknown, status = 200) => Promise.resolve(Response.json(body, { status }));
const metadata = (name: string, primary_key: string[], required: string[]) => ({
  object: "stream_metadata",
  name,
  primary_key,
  schema: { required },
  views: [{ id: "summary", label: "summary", fields: ["title"] }],
});
const http = ((input: string | URL | Request) => {
  const url = String(input);
  if (url.endsWith("/pdpp/v1/owner/token")) return json({ access_token: "owner" });
  if (url.endsWith(`/v1/streams/${FIXTURE.stream}`)) return json(metadata(FIXTURE.stream, [FIXTURE.floor], [FIXTURE.floor]));
  if (url.endsWith(`/v1/streams/${SEEDS.fieldFloor.stream}`))
    return json(metadata(SEEDS.fieldFloor.stream, [...SEEDS.fieldFloor.primaryKey], [...SEEDS.fieldFloor.required]));
  if (url.endsWith("/pdpp/v1/authorize")) return json({ session_id: "s1" }, 201);
  if (url.endsWith("/review"))
    return json({ review: { data: { source: { kind: "connector" }, source_declaration_version: FIXTURE.revision } } });
  return json({}, 404);
}) as typeof fetch;
const config = {
  baseUrl: "http://x",
  http,
  ownerBootstrapToken: "b",
  clientId: "c",
  redirectUri: "http://r",
  purposeCode: "p",
};

test("the fixture source's declaration is read from owner metadata and the owner review", async () => {
  const read = (await vanaDeclarationReader(config)(FIXTURE.source, FIXTURE.revision)) as {
    source: { kind: string };
    declaration_version: string;
    streams: { views: unknown[] }[];
  };
  assert.equal(read.source.kind, "connector");
  assert.equal(read.declaration_version, FIXTURE.revision);
  assert.equal(read.streams[0]?.views.length, 1);
});

// Kit d6647b208: the server serves no streams for a source it did not boot with, and the reader reports that served
// state (no streams, no views) instead of stopping, so the case can judge it.
test("a source the server did not boot with is read as served: no streams, so no view is read back", async () => {
  assert.deepEqual(await vanaDeclarationReader(config)("urn:other", "r1"), { source: { id: "urn:other" }, streams: [] });
});

test("the two-stream floor declaration carries each stream's primary key and required fields", async () => {
  const read = await vanaTwoStreamFloorReader(config)();
  assert.deepEqual(read?.streams.map(({ name }) => name), [FIXTURE.stream, SEEDS.fieldFloor.stream]);
  assert.deepEqual(read?.streams[1]?.required, [...SEEDS.fieldFloor.required]);
  assert.equal(read?.revision, FIXTURE.revision);
});
