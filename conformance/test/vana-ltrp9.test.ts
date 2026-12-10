// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { submitDeclarationDocumentTo } from "../src/vana-s-held6.ts";

const DIGEST = "a".repeat(64);

async function submitting(status: number, body: unknown) {
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })) as typeof fetch;
  try {
    return await submitDeclarationDocumentTo({ baseUrl: "http://ps.test", operatorToken: "operator" }, { a: 1 });
  } finally {
    globalThis.fetch = original;
  }
}

test("an accepted declaration carries the digest the acknowledgment names as retained", async () => {
  const outcome = await submitting(200, { source_id: "s", version: "v", digest: DIGEST, streams: [] });
  assert.equal(outcome?.accepted, true);
  assert.equal(outcome?.retainedDigest, DIGEST);
});

test("an acknowledgment without a digest names no retained revision", async () => {
  const outcome = await submitting(200, { source_id: "s", version: "v" });
  assert.equal(outcome?.accepted, true);
  assert.equal(outcome?.retainedDigest, undefined);
});

test("a refusal carries its error code and no retained digest", async () => {
  const outcome = await submitting(400, { error: "declaration_equivocation", error_description: "x" });
  assert.equal(outcome?.accepted, false);
  assert.equal(outcome?.errorCode, "declaration_equivocation");
  assert.equal(outcome?.retainedDigest, undefined);
});
