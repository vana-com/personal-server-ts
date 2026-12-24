import { gzipSync } from "node:zlib";
import { createServer, type ServerResponse } from "node:http";
import { afterEach, expect, it } from "vitest";
import {
  AdditionsBudget,
  readBoundedResponse,
  readBoundedJson,
} from "./budget.js";

const cleanup: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const close of cleanup.splice(0)) await close();
});
async function transport(handler: (response: ServerResponse) => void) {
  const server = createServer((_request, response) => handler(response));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanup.push(
    () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("Missing local port");
  return `http://127.0.0.1:${address.port}`;
}

it.each(["oversized", "missing", "lying"])(
  "cancels %s encrypted HTTP bodies within the byte budget",
  async (mode) => {
    const url = await transport((response) => {
      if (mode === "lying") {
        const zipped = gzipSync(new Uint8Array(1024));
        response.setHeader("content-encoding", "gzip");
        response.setHeader("content-length", String(zipped.byteLength));
        response.end(zipped);
        return;
      }
      if (mode === "oversized") response.setHeader("content-length", "1000000");
      response.write(new Uint8Array(64));
      if (mode === "missing") response.end(new Uint8Array(64));
      else response.end();
    });
    const budget = new AdditionsBudget(32, 1000);
    const response = await fetch(url, { signal: budget.signal });
    await expect(readBoundedResponse(response, budget)).rejects.toThrow(
      /budget/,
    );
    expect(budget.remaining).toBeGreaterThanOrEqual(0);
  },
);

it("aborts a stalled actual HTTP stream and observes transport cancellation", async () => {
  let disconnected!: () => void;
  const closed = new Promise<void>((resolve) => {
    disconnected = resolve;
  });
  const url = await transport((response) => {
    response.write("x");
    response.on("close", disconnected);
  });
  const budget = new AdditionsBudget(1024, 100);
  const response = await fetch(url, { signal: budget.signal });
  await expect(readBoundedResponse(response, budget)).rejects.toThrow();
  await closed;
  expect(budget.signal?.aborted).toBe(true);
});

it("charges JSON decoding and aggregate responses to one recovery budget", async () => {
  const url = await transport((response) =>
    response.end('{"value":"abcdefgh"}'),
  );
  const budget = new AdditionsBudget(150, 1000);
  expect(await readBoundedJson(await fetch(url), budget)).toEqual({
    value: "abcdefgh",
  });
  await expect(readBoundedJson(await fetch(url), budget)).rejects.toThrow(
    /budget/,
  );
});

it("retains exhaustion after a failed charge", () => {
  const budget = new AdditionsBudget(10);
  expect(() => budget.charge(11)).toThrow();
  expect(() => budget.charge()).toThrow();
});

it("settles late host receipts after child cancellation without spending the checkpoint reservation", () => {
  const owner = new AdditionsBudget(1024 * 1024);
  const controller = new AbortController();
  const child = new AdditionsBudget(
    768 * 1024,
    undefined,
    controller.signal,
    owner,
  );
  const host = new AdditionsBudget(child.remaining);
  host.charge(512 * 1024);
  controller.abort(new Error("source deadline"));
  child.recordSpent(768 * 1024 - host.remaining);
  expect(owner.remaining).toBe(512 * 1024);
  expect(child.remaining).toBe(256 * 1024);
  expect(() => child.charge()).toThrow("source deadline");
  // A rejected speculative allocation cannot consume publication capacity.
  expect(() => child.charge(300 * 1024)).toThrow();
  expect(owner.remaining).toBe(512 * 1024);
  owner.charge(256 * 1024);
  expect(owner.remaining).toBe(256 * 1024);
});

it("holds concurrent host allowances and settles actual bytes after cancellation", () => {
  const owner = new AdditionsBudget(1000);
  const controller = new AbortController();
  const child = new AdditionsBudget(800, undefined, controller.signal, owner);
  const first = child.reserve(300);
  const second = child.reserve(400);
  expect(child.remaining).toBe(100);
  expect(owner.remaining).toBe(300);
  // Other owner work cannot spend bytes promised to either in-flight response.
  owner.charge(200);
  controller.abort(new Error("cancelled"));
  second.settle(150);
  first.settle(200);
  expect(child.remaining).toBe(450);
  expect(owner.remaining).toBe(450);
  expect(() => child.charge()).toThrow("cancelled");
  expect(() => first.settle(0)).toThrow();
  expect(owner.remaining).toBe(450);
  owner.charge(450);
  expect(owner.remaining).toBe(0);
});
it("cancels a response that exceeds its object limit before charging a contiguous copy", async () => {
  let cancelled = false;
  const response = new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(5));
      },
      cancel() {
        cancelled = true;
      },
    }),
  );
  const budget = Object.assign(new AdditionsBudget(8), { maxResponseBytes: 4 });
  await expect(readBoundedResponse(response, budget)).rejects.toThrow(
    /declared byte limit/,
  );
  expect(cancelled).toBe(true);
  expect(budget.remaining).toBe(8);
});
