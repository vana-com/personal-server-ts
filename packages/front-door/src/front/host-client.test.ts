import { once } from "node:events";
import { createServer } from "node:http";
import { expect, it } from "vitest";
import { systemClock } from "./clock.js";
import { deferred } from "./clock.test-utils.js";
import { createPool } from "./pool.js";
import { createReport } from "./report.js";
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

it("subscribes before listing on every reconnect so a death cannot fall in the gap", async () => {
  const second = deferred<void>();
  let connected = 0;
  const counts: number[] = [];
  const server = createServer((req, res) => {
    if (req.url === "/v1/events") {
      setTimeout(() => {
        connected++;
        res.writeHead(200);
        res.flushHeaders();
        if (connected === 1) setTimeout(() => res.end(), 50);
      }, 25);
    } else {
      counts.push(connected);
      res.end(JSON.stringify({ capacity: 1, slots: [] }));
      if (counts.length === 2) second.resolve();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const host = createHostClient(
    "http://127.0.0.1:" + (server.address() as { port: number }).port,
  );
  const pool = createPool({
    clock: systemClock,
    host,
    spare: 0,
    report: createReport(() => {}),
    prepare: async () => {},
    assign: async () => {
      throw Error();
    },
  });
  try {
    pool.open(() => {});
    await second.promise;
    expect(counts).toEqual([1, 2]);
  } finally {
    await pool.drain(0);
    server.closeAllConnections();
    server.close();
  }
}, 5000);
