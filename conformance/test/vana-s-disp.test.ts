// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { SELECTION_FIXTURE } from "@pdpp/conformance-suite";
import { VANA_SELECTION_STREAMS, seedVanaSelectionFixture } from "../src/vana-ps-selection.ts";

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

test("the seed writes a record in every fixture stream except the empty one", async () => {
  const ingested: string[] = [];
  const http: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/pdpp/v1/authorize")) return json(201, { session_id: "s" });
    if (url.endsWith("/review")) return json(200, { review: { data: { streams: [{ instance_ids: ["pwi_x"] }] } } });
    ingested.push(decodeURIComponent(/\/streams\/([^/]+)\/records\/ingest/.exec(url)?.[1] ?? ""));
    return json(200, { accepted: 1, rejected: [] });
  };
  await seedVanaSelectionFixture({
    baseUrl: "http://ps.test",
    clientId: "c",
    redirectUri: "http://c.test/cb",
    purposeCode: "p",
    ownerBearer: async () => "owner",
    http,
  });
  assert.ok(!ingested.includes(SELECTION_FIXTURE.dateTime));
  assert.equal(ingested.length, VANA_SELECTION_STREAMS.length - 1);
});
