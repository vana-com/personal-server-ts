// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaCrossSourceReference } from "../src/vana-s-secsrc.ts";
import { VANA_SEED_SOURCE_ID, VANA_SEED_TARGET_STREAM } from "../src/vana-ps-seed-fixtures.ts";

const config = {
  baseUrl: "http://vana.test",
  clientId: "c",
  ownerBootstrapToken: "boot",
  purposeCode: "p",
  redirectUri: "http://x/cb",
};

const fakeServer = (refuse?: string) => {
  const calls: string[] = [];
  const http = (async (url: string, init?: RequestInit) => {
    const { pathname } = new URL(url);
    calls.push(`${init?.method ?? "GET"} ${pathname}`);
    if (refuse && pathname.endsWith(refuse)) {
      return Response.json({ error: "no" }, { status: 400 });
    }
    if (pathname.endsWith("/ingest")) {
      const rows = JSON.parse(String(init?.body)) as unknown[];
      return Response.json({ accepted: rows.length, rejected: [] });
    }
    if (pathname.startsWith("/pdpp/connections/")) {
      return Response.json({ connection_id: "x" });
    }
    return Response.json({ access_token: "tok" });
  }) as unknown as typeof fetch;
  return { calls, http };
};

test("the cross-source target is a record of the seed source, written through the ordinary ingest route", async () => {
  const { calls, http } = fakeServer();
  const found = await vanaCrossSourceReference(config, http).fixture({ stream: "folders", id: "f1" });
  assert.equal(found?.source, VANA_SEED_SOURCE_ID);
  assert.equal(found?.stream, VANA_SEED_TARGET_STREAM);
  assert.deepEqual(found?.localTarget, { stream: "folders", id: "f1" });
  assert.ok(calls.includes(`POST /v1/streams/${VANA_SEED_TARGET_STREAM}/records/ingest`));
});

test("the target is written once and reused while its token is fresh", async () => {
  const { calls, http } = fakeServer();
  const cross = vanaCrossSourceReference(config, http);
  await cross.fixture({ stream: "folders", id: "f1" });
  await cross.fixture({ stream: "folders", id: "f1" });
  assert.equal(calls.filter((call) => call.endsWith("/ingest")).length, 1);
});

test("a refused ingest leaves the fixture out", async () => {
  const { http } = fakeServer("/ingest");
  assert.equal(await vanaCrossSourceReference(config, http).fixture({ stream: "folders", id: "f1" }), undefined);
});
