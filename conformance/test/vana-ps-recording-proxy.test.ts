// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { forwardableRawHeaders, startRecordingProxy } from "../src/vana-ps-recording-proxy.ts";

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

test("a hold pauses a matching request until release and forwards it unchanged", async () => {
  const up = await upstream();
  const proxy = await startRecordingProxy(up.url);
  try {
    const hold = proxy.hold((r) => r.path === "/held");
    const pending = fetch(`${proxy.url}/held`, { method: "POST", body: "x=2" });
    assert.equal(await hold.started, true);
    assert.equal(proxy.exchanges().at(-1)?.status, undefined);
    await hold.release();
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

test("raw headers keep duplicates and case; hop-by-hop fields are not forwarded", async () => {
  const seen: string[][] = [];
  const server = createServer((req, res) => { seen.push([...req.rawHeaders]); req.resume(); req.on("end", () => res.end("ok")); });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const proxy = await startRecordingProxy(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  try {
    await new Promise<void>((ok, fail) => {
      const out = httpRequest(
        { host: "127.0.0.1", port: Number(new URL(proxy.url).port), method: "POST", path: "/x",
          headers: ["X-Dup", "a", "x-dup", "b", "Keep-Alive", "timeout=5", "Connection", "close, X-Gone", "X-Gone", "1", "Host", "h.example", "Content-Length", "3"] },
        (answer) => { answer.resume(); answer.on("end", ok); },
      );
      out.on("error", fail);
      out.end("abc");
    });
    const raw = seen[0] ?? [];
    const names = raw.filter((_, i) => i % 2 === 0);
    assert.deepEqual(names.filter((n) => n.toLowerCase() === "x-dup"), ["X-Dup", "x-dup"]);
    assert.equal(names.some((n) => ["keep-alive", "x-gone"].includes(n.toLowerCase())), false);
  } finally {
    await proxy.close();
    server.closeAllConnections();
    server.close();
  }
});

test("a chunked request goes upstream with its length", () => {
  const out = forwardableRawHeaders(["Transfer-Encoding", "chunked", "Host", "h"], 4);
  assert.deepEqual(out, ["Host", "h", "Content-Length", "4"]);
});

test("release forwards once, and a release before arrival leaves the request unheld with started false", async () => {
  const hits: string[] = [];
  const server = createServer((req, res) => { hits.push(req.url ?? ""); req.resume(); req.on("end", () => res.end("ok")); });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const proxy = await startRecordingProxy(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  try {
    const early = proxy.hold((r) => r.path === "/early");
    await early.release();
    assert.equal(await early.started, false);
    assert.equal((await fetch(`${proxy.url}/early`, { method: "POST", body: "a" })).status, 200);
    assert.deepEqual(hits, ["/early"]);

    const held = proxy.hold((r) => r.path === "/once");
    const pending = fetch(`${proxy.url}/once`, { method: "POST", body: "a" });
    assert.equal(await held.started, true);
    await held.release();
    await held.release();
    await pending;
    assert.deepEqual(hits, ["/early", "/once"]);
  } finally {
    await proxy.close();
    server.closeAllConnections();
    server.close();
  }
});

test("a request before the upstream is named fails alone", async () => {
  const proxy = await startRecordingProxy("");
  try {
    await assert.rejects(fetch(`${proxy.url}/x`));
    const up = await upstream();
    const live = await startRecordingProxy(up.url);
    try { assert.equal((await fetch(`${live.url}/y`)).status, 200); } finally { await live.close(); up.close(); }
  } finally {
    await proxy.close();
  }
});

test("an exchange the upstream never accepted has no forwardedAt; an accepted one has", async () => {
  const up = await upstream();
  const dead = await startRecordingProxy("http://127.0.0.1:1");
  const live = await startRecordingProxy(up.url);
  try {
    await fetch(`${dead.url}/x`).catch(() => undefined);
    assert.equal(dead.exchanges().length, 1);
    assert.equal(dead.exchanges()[0]?.forwardedAt, undefined);
    await (await fetch(`${live.url}/x`)).text();
    assert.equal(typeof live.exchanges()[0]?.forwardedAt, "number");
  } finally {
    await dead.close();
    await live.close();
    up.close();
  }
});

test("a held request is not forwarded until release", async () => {
  const up = await upstream();
  const proxy = await startRecordingProxy(up.url);
  try {
    const hold = proxy.hold((r) => r.path === "/h");
    const pending = fetch(`${proxy.url}/h`, { method: "POST", body: "a=1" });
    assert.equal(await hold.started, true);
    assert.equal(proxy.exchanges()[0]?.forwardedAt, undefined);
    await hold.release();
    await (await pending).text();
    assert.equal(typeof proxy.exchanges()[0]?.forwardedAt, "number");
  } finally {
    await proxy.close();
    up.close();
  }
});

test("a hold's matcher sees the forwarded headers, without hop-by-hop fields", async () => {
  const up = await upstream();
  const proxy = await startRecordingProxy(up.url);
  try {
    let seen: readonly string[] = [];
    const hold = proxy.hold((r) => { seen = r.forwardedHeaders; return false; }, 50);
    await (await fetch(`${proxy.url}/m`, { method: "POST", body: "a=1", headers: { connection: "close", "x-keep": "1" } })).text();
    await hold.started;
    const names = seen.filter((_, i) => i % 2 === 0).map((n) => n.toLowerCase());
    assert.ok(names.includes("x-keep"));
    assert.ok(!names.includes("connection"));
  } finally {
    await proxy.close();
    up.close();
  }
});
