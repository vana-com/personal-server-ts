import { once } from "node:events";
import { createServer } from "node:http";
import { expect, it } from "vitest";
import { createHostClient } from "./host-client.js";

it("closes an aborted launch and preserves definite refusals", async () => {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const host = createHostClient(
      "http://127.0.0.1:" + (server.address() as { port: number }).port,
    );
    const abort = new AbortController();
    const started = host.start(abort.signal);
    const [, reply] = await once(server, "request");
    const closed = once(reply, "close");
    abort.abort();
    await expect(started).rejects.toThrow();
    await closed;
    server.once("request", (_, res) =>
      res.writeHead(503).end('{"error":"full"}'),
    );
    await expect(host.start()).rejects.toMatchObject({ code: "full" });
  } finally {
    server.close();
  }
});

it("rejects invalid slots, oversized bodies and redirects", async () => {
  const replies = [
    JSON.stringify({
      slotId: "ea431991-2214-4d77-9026-9a47b00fd796",
      address: "10.9.1.2",
      state: "ready",
    }),
    " ".repeat(65537),
  ];
  const server = createServer((_, res) => {
    if (replies.length) res.writeHead(201).end(replies.shift());
    else res.writeHead(302, { Location: "/v1/sandboxes" }).end("{}");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const host = createHostClient(
      "http://127.0.0.1:" + (server.address() as { port: number }).port,
    );
    await expect(host.start()).rejects.toThrow();
    await expect(host.start()).rejects.toThrow(/too large/);
    await expect(host.list()).rejects.toThrow();
  } finally {
    server.close();
  }
});
