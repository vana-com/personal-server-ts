// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import type { TokenLifecycleFamily } from "@pdpp/conformance-suite";
import { MAX_REAL_WAIT_MS, shortLivedTokenFamily, waitUntil } from "../src/vana-ps-tokens-expiry.ts";

const client = {
  baseUrl: "http://127.0.0.1:1",
  clientId: "short_client",
  grantLifetimeSeconds: 3,
  redirectUri: "https://app.example.com/callback",
  stream: { name: "media", fields: ["caption"] },
};

const base = {
  kind: "tokens",
  client: { id: "ordinary", redirectUri: "https://app.example.com/callback", authentication: "public" },
  controls: { endGrant: async () => undefined },
  ordinaryDetail: { type: "t", source: { id: "s" }, access_mode: "continuous", streams: [{ name: "top", fields: ["a"] }] },
} as unknown as TokenLifecycleFamily;

test("the short-lived family acts as the short-lived client on its stream and supplies only a real wait", () => {
  const family = shortLivedTokenFamily({ ...base, shortLived: base } as TokenLifecycleFamily, client, fetch);
  assert.equal(family.client.id, "short_client");
  assert.deepEqual(family.ordinaryDetail.streams, [{ name: "media", fields: ["caption"] }]);
  assert.equal(family.ordinaryDetail.access_mode, "continuous");
  assert.deepEqual(Object.keys(family.controls ?? {}), ["advanceTo"]);
  assert.equal("shortLived" in family, false);
});

test("waitUntil sleeps the remaining time, returns at once for a past instant, and refuses a long wait", async () => {
  const slept: number[] = [];
  const sleep = async (ms: number) => {
    slept.push(ms);
  };
  await waitUntil(5_500, () => 5_000, sleep);
  await waitUntil(4_000, () => 5_000, sleep);
  assert.deepEqual(slept, [500]);
  assert.throws(() => waitUntil(5_000 + MAX_REAL_WAIT_MS + 1, () => 5_000, sleep), /tokens\.controls\.advanceTo|wait/i);
  assert.throws(() => waitUntil(Number.NaN, () => 5_000, sleep));
});
