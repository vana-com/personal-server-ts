// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { captureBlobRange } from "../src/vana-ps-blob-range.ts";

const BYTES = new TextEncoder().encode("conformance-blob-in-grant");
const URL_ = "http://127.0.0.1:9/v1/blobs/b1?instance_id=h";

/** A fake product. `ranges` says whether it serves byte ranges; the capture must record what comes back, whichever. */
function server(ranges: boolean) {
  const seen: Array<{ range: string | null; authorization: string | null }> = [];
  const http: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    seen.push({ range: headers.get("range"), authorization: headers.get("authorization") });
    const match = /^bytes=(\d+)-(\d+)$/u.exec(headers.get("range") ?? "");
    if (ranges && match) {
      const [first, last] = [Number(match[1]), Number(match[2])];
      return new Response(BYTES.slice(first, last + 1), {
        status: 206,
        headers: { "content-range": `bytes ${first}-${last}/${BYTES.length}`, "accept-ranges": "bytes" },
      });
    }
    return new Response(BYTES, { status: 200, headers: ranges ? { "accept-ranges": "bytes" } : {} });
  };
  return { http, seen };
}

const context = (http: typeof fetch, over: Partial<Parameters<typeof captureBlobRange>[0]> = {}) => ({
  base: "http://127.0.0.1:9", http, clientToken: "t", fetchUrl: URL_, knownBytes: BYTES, buildCommit: "a".repeat(40),
  instance: "h", blobId: "b1", ...over,
});

test("a product that serves ranges is recorded as it answered", async () => {
  const { http, seen } = server(true);
  const receipt = await captureBlobRange(context(http));
  assert.ok(receipt);
  assert.deepEqual(seen.map((request) => request.range), [null, "bytes=5-12"]);
  assert.ok(seen.every((request) => request.authorization === "Bearer t"));
  assert.equal(receipt.range.status, 206);
  assert.equal(receipt.range.contentRange, "bytes 5-12/25");
  assert.equal(receipt.range.bodyHex, Buffer.from(BYTES.slice(5, 13)).toString("hex"));
  assert.equal(receipt.full.acceptRanges, "bytes");
  assert.equal(receipt.full.contentRange, undefined);
  assert.equal(new Set([receipt.known.observerSha256, receipt.full.observerSha256, receipt.range.observerSha256]).size, 3);
  assert.notEqual(receipt.full.requestSha256, receipt.range.requestSha256);
});

test("a product that ignores Range is recorded as answering 200 with the whole file", async () => {
  const { http } = server(false);
  const receipt = await captureBlobRange(context(http));
  assert.ok(receipt);
  assert.equal(receipt.range.status, 200);
  assert.equal(receipt.range.contentRange, undefined);
  assert.equal(receipt.range.bodyHex, Buffer.from(BYTES).toString("hex"));
});

test("the known bytes are the upload, not what the product answered", async () => {
  const wrong: typeof fetch = async (_input, init) => {
    const ranged = new Headers(init?.headers).get("range") !== null;
    return ranged
      ? new Response(new Uint8Array(8), { status: 206, headers: { "content-range": "bytes 5-12/25" } })
      : new Response(BYTES, { status: 200, headers: { "accept-ranges": "bytes" } });
  };
  const receipt = await captureBlobRange(context(wrong));
  assert.ok(receipt);
  assert.equal(receipt.known.bodyHex, Buffer.from(BYTES).toString("hex"));
  assert.notEqual(receipt.range.bodyHex, receipt.known.bodyHex.slice(10, 26));
});

test("no receipt for a file too short to range or a url off this server", async () => {
  const { http, seen } = server(true);
  assert.equal(await captureBlobRange(context(http, { knownBytes: new Uint8Array(5) })), undefined);
  assert.equal(await captureBlobRange(context(http, { fetchUrl: "http://elsewhere.example/v1/blobs/b1" })), undefined);
  assert.equal(seen.length, 0);
});
