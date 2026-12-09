// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { startRecordingProxy } from "../src/vana-ps-recording-proxy.ts";

async function upstream() {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      res.writeHead(req.url === "/nope" ? 401 : 200, { "content-type": "application/json", "x-upstream": "yes" });
      res.end(JSON.stringify({ echoed: Buffer.concat(chunks).toString("utf8"), path: req.url }));
    });
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close: () => { server.closeAllConnections(); server.close(); } };
}

test("the proxy forwards the product's answer unchanged and records both sides", async () => {
  const up = await upstream();
  const proxy = await startRecordingProxy(up.url);
  try {
    const direct = await fetch(`${up.url}/nope`, { method: "POST", body: "a=1" });
    const proxied = await fetch(`${proxy.url}/nope`, { method: "POST", body: "a=1" });
    assert.equal(proxied.status, direct.status);
    assert.equal(proxied.status, 401);
    assert.equal(proxied.headers.get("x-upstream"), "yes");
    assert.equal(await proxied.text(), await direct.text());
    const [seen] = proxy.exchanges();
    assert.equal(seen?.requestBody.toString(), "a=1");
    assert.equal(seen?.status, 401);
  } finally {
    await proxy.close();
    up.close();
  }
});

test("a hold forwards a matching request unchanged only once, even if released twice", async () => {
  const up = await upstream();
  let forwards = 0;
  const proxy = await startRecordingProxy(() => {
    forwards += 1;
    return up.url;
  });
  try {
    const hold = proxy.hold((r) => r.path === "/held");
    const pending = fetch(`${proxy.url}/held`, { method: "POST", body: "x=2" });
    assert.equal(await hold.started, true);
    assert.equal(proxy.exchanges().at(-1)?.status, undefined);
    await hold.release();
    const receiptTime = proxy.exchanges().at(-1)?.forwardedAt;
    assert.ok(receiptTime !== undefined);
    await hold.release();
    assert.equal(forwards, 1);
    assert.equal(proxy.exchanges().at(-1)?.forwardedAt, receiptTime);
    const response = await pending;
    assert.deepEqual(await response.json(), { echoed: "x=2", path: "/held" });
  } finally {
    await proxy.close();
    up.close();
  }
});

test("a hold that sees no matching request reports started false", async () => {
  const up = await upstream();
  const proxy = await startRecordingProxy(up.url);
  try {
    assert.equal(await proxy.hold(() => false, 50).started, false);
  } finally {
    await proxy.close();
    up.close();
  }
});
