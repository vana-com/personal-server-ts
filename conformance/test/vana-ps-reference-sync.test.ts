// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaResourceReferenceFixture } from "../src/vana-ps-records-fixtures.ts";
import { VANA_SEED_STREAM, VANA_SEED_TARGET_STREAM, vanaSeedKit } from "../src/vana-ps-seed-fixtures.ts";

const config = {
  baseUrl: "http://vana.test",
  clientId: "c",
  ownerBootstrapToken: "boot",
  purposeCode: "p",
  redirectUri: "http://x/cb",
};

const recording = () => {
  const calls: string[] = [];
  const keys: string[] = [];
  const http = (async (url: string, init?: RequestInit) => {
    const { pathname, search } = new URL(url);
    calls.push(`${init?.method ?? "GET"} ${pathname}${pathname.endsWith("/ingest") ? "" : search}`);
    if (pathname === "/pdpp/v1/authorize") {
      return Response.json({ error: "stop" }, { status: 400 });
    }
    if (pathname.endsWith("/ingest")) {
      const rows = JSON.parse(String(init?.body)) as { key: string }[];
      keys.push(...rows.map((row) => row.key));
      return Response.json({ accepted: rows.length, rejected: [] });
    }
    return Response.json({ access_token: "tok" });
  }) as unknown as typeof fetch;
  return { calls, http, keys };
};

test("the owner removes one record through the ordinary owner DELETE route", async () => {
  const { calls, http } = recording();
  assert.equal(await vanaSeedKit(config, http).remove("tok", VANA_SEED_TARGET_STREAM, "conn_1", "target-1"), true);
  assert.deepEqual(calls, [`DELETE /v1/streams/${VANA_SEED_TARGET_STREAM}/records/target-1?instance_id=conn_1`]);
});

test("the reference fixture stores the target, the referring row, then the larger-keyed filler row", async () => {
  const { calls, http, keys } = recording();
  await vanaResourceReferenceFixture(vanaSeedKit(config, http))().catch(() => null);
  const ingests = calls.filter((call) => call.endsWith("/ingest"));
  assert.deepEqual(ingests.slice(0, 3), [
    `POST /v1/streams/${VANA_SEED_TARGET_STREAM}/records/ingest`,
    `POST /v1/streams/${VANA_SEED_STREAM}/records/ingest`,
    `POST /v1/streams/${VANA_SEED_STREAM}/records/ingest`,
  ]);
  // The product lists a sync read by key, descending by default, so the larger-keyed filler leads the first one-row page.
  assert.deepEqual(keys.slice(0, 3), ["target-1", "referrer-1", "referrer-2"]);
});
