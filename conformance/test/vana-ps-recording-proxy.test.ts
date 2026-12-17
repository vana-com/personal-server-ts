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

test("a released hold reports written once the request was handed to the upstream, and false when it never was", async () => {
  const up = await upstream();
  const proxy = await startRecordingProxy(up.url);
  try {
    const hold = proxy.hold((r) => r.path === "/held");
    const pending = fetch(`${proxy.url}/held`, { method: "POST", body: "x=3" });
    assert.equal(await hold.started, true);
    await hold.release();
    assert.equal(await hold.written, true);
    assert.deepEqual(await (await pending).json(), { echoed: "x=3", path: "/held" });
    // Nothing arrived: nothing was written.
    assert.equal(await proxy.hold(() => false, 50).written, false);
  } finally {
    await proxy.close();
    up.close();
  }
  // The upstream is gone: the request is released but cannot be written, so a caller times nothing from it.
  const proxy2 = await startRecordingProxy(up.url);
  try {
    const hold = proxy2.hold((r) => r.path === "/gone");
    const pending = fetch(`${proxy2.url}/gone`, { method: "POST", body: "x=4" }).catch(() => undefined);
    assert.equal(await hold.started, true);
    await hold.release();
    assert.equal(await hold.written, false);
    await pending;
  } finally {
    await proxy2.close();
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

async function marked(marker: string) {
  const hits: string[] = [];
  const server = createServer((req, res) => { hits.push(req.url ?? ""); req.resume(); req.on("end", () => res.end(marker)); });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return {
    hits,
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => { server.closeAllConnections(); server.close(); },
  };
}

test("after a cut-over, the same proxy reaches only the new upstream, and a request held across it is never answered", async () => {
  const first = await marked("first");
  const second = await marked("second");
  let current = first.url;
  const proxy = await startRecordingProxy(() => current);
  try {
    assert.equal(await (await fetch(`${proxy.url}/a`)).text(), "first");
    const hold = proxy.hold((r) => r.path === "/across");
    const pending = fetch(`${proxy.url}/across`, { method: "POST", body: "x" });
    assert.equal(await hold.started, true);
    proxy.cutOver();
    current = second.url;
    await hold.release();
    await assert.rejects(pending);
    assert.equal(await (await fetch(`${proxy.url}/b`)).text(), "second");
    assert.deepEqual(first.hits, ["/a"]);
    assert.deepEqual(second.hits, ["/b"]);
    const across = proxy.exchanges().find((e) => e.path === "/across");
    assert.equal(across?.generation, 0);
    assert.equal(across?.status, undefined);
    assert.equal(across?.responseBody, undefined);
    assert.equal(proxy.exchanges().find((e) => e.path === "/b")?.generation, 1);
  } finally {
    await proxy.close();
    first.close();
    second.close();
  }
});

test("a cut-over cancels a request already sent to the old upstream, so its late answer is not recorded", async () => {
  let answerLate!: () => void;
  const slow = createServer((req, res) => { req.resume(); answerLate = () => res.end("late"); });
  await new Promise<void>((ok) => slow.listen(0, "127.0.0.1", ok));
  const proxy = await startRecordingProxy(`http://127.0.0.1:${(slow.address() as AddressInfo).port}`);
  try {
    const pending = fetch(`${proxy.url}/slow`);
    while (!answerLate) await new Promise((ok) => setTimeout(ok, 5));
    proxy.cutOver();
    await assert.rejects(pending);
    answerLate();
    await new Promise((ok) => setTimeout(ok, 20));
    assert.equal(proxy.exchanges()[0]?.status, undefined);
  } finally {
    await proxy.close();
    slow.closeAllConnections();
    slow.close();
  }
});

test("an exchange with a dead upstream records no status and no body", async () => {
  const dead = await startRecordingProxy("http://127.0.0.1:1");
  try {
    await assert.rejects(fetch(`${dead.url}/x`));
    const [seen] = dead.exchanges();
    assert.equal(seen?.status, undefined);
    assert.equal(seen?.responseBody, undefined);
    assert.equal(seen?.respondedAt, undefined);
  } finally {
    await dead.close();
  }
});

test("after a hold times out, a matching request is forwarded unheld; a second match while one is held is not held", async () => {
  const up = await marked("ok");
  const proxy = await startRecordingProxy(up.url);
  try {
    const expired = proxy.hold((r) => r.path === "/m", 30);
    assert.equal(await expired.started, false);
    assert.equal(await (await fetch(`${proxy.url}/m`)).text(), "ok");
    const held = proxy.hold((r) => r.path === "/m");
    const firstMatch = fetch(`${proxy.url}/m`);
    assert.equal(await held.started, true);
    assert.equal(await (await fetch(`${proxy.url}/m`)).text(), "ok");
    assert.deepEqual(up.hits, ["/m", "/m"]);
    await held.release();
    assert.equal(await (await firstMatch).text(), "ok");
  } finally {
    await proxy.close();
    up.close();
  }
});

test("close while a request is held returns promptly, never forwards it, and settles an armed hold", async () => {
  const up = await marked("ok");
  const proxy = await startRecordingProxy(up.url);
  const held = proxy.hold((r) => r.path === "/held");
  const pending = fetch(`${proxy.url}/held`);
  assert.equal(await held.started, true);
  const armed = proxy.hold(() => false, 60_000);
  const began = Date.now();
  await Promise.all([proxy.close(), proxy.close()]);
  assert.ok(Date.now() - began < 1000);
  assert.equal(await armed.started, false);
  await assert.rejects(pending);
  await held.release();
  await new Promise((ok) => setTimeout(ok, 20));
  assert.deepEqual(up.hits, []);
  up.close();
});

test("the proxy names the server behind it, whether it was given an origin or a way to find one", async () => {
  const up = await upstream();
  const fixed = await startRecordingProxy(up.url);
  let current = up.url;
  const named = await startRecordingProxy(() => current);
  try {
    assert.equal(fixed.upstream(), up.url);
    assert.equal(named.upstream(), up.url);
    current = "http://127.0.0.1:1";
    assert.equal(named.upstream(), "http://127.0.0.1:1");
    // The server answers there directly, with no request passing through the proxy.
    assert.equal((await fetch(`${fixed.upstream()}/x`)).status, 200);
    assert.equal(fixed.exchanges().length, 0);
  } finally {
    await fixed.close();
    await named.close();
    up.close();
  }
});
