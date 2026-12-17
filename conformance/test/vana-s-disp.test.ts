// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { SELECTION_FIXTURE } from "@pdpp/conformance-suite";
import { VANA_SELECTION_STREAMS, seedVanaSelectionFixture } from "../src/vana-ps-selection.ts";
import { vanaCountRecords } from "../src/vana-s-disp.ts";

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

function server(records: Record<string, unknown[]>) {
  const calls: string[] = [];
  const http: typeof fetch = async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (url.endsWith("/pdpp/v1/owner/token")) return json(200, { access_token: "owner" });
    const stream = /\/v1\/streams\/([^/?]+)\/records/.exec(url)?.[1] ?? "";
    return json(200, { data: records[decodeURIComponent(stream)] ?? [] });
  };
  return { calls, http };
}

const config = (http: typeof fetch) => ({
  baseUrl: "http://ps.test",
  ownerBootstrapToken: "boot",
  sourceId: SELECTION_FIXTURE.source,
  http,
});

test("the owner's read counts the records a stream holds, and zero for an empty one", async () => {
  const { http } = server({ [SELECTION_FIXTURE.stream]: [{ id: "r1" }] });
  const count = vanaCountRecords(config(http));
  assert.equal(await count(SELECTION_FIXTURE.stream), 1);
  assert.equal(await count(SELECTION_FIXTURE.dateTime), 0);
});

test("a refused owner read goes to the suite as the product's answer", async () => {
  const http: typeof fetch = async (input) =>
    String(input).endsWith("/pdpp/v1/owner/token") ? json(200, { access_token: "owner" }) : json(403, {});
  await assert.rejects(vanaCountRecords(config(http))(SELECTION_FIXTURE.dateTime), { status: 403 });
});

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
