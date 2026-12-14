/**
 * The gateway read of an owner's signed key_state (`GET /v1/key-state/{owner}`),
 * against a local HTTP server standing in for the gateway.
 */
import { createServer, type Server } from "node:http";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  KeyStateUnavailable,
  createGatewayKeyStateFetch,
} from "./key-state-source.js";

const OWNER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf" as const;

let server: Server;
let url: string;
let answer: { status: number; body: string; headers?: Record<string, string> };
let paths: string[];

beforeEach(async () => {
  paths = [];
  answer = { status: 404, body: '{"success":false,"code":"NOT_FOUND"}' };
  server = createServer((request, response) => {
    paths.push(request.url ?? "");
    response.statusCode = answer.status;
    response.setHeader("content-type", "application/json");
    for (const [name, value] of Object.entries(answer.headers ?? {})) {
      response.setHeader(name, value);
    }
    response.end(answer.body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("no port");
  url = `http://127.0.0.1:${address.port}/`;
});

afterEach(async () => {
  await new Promise((resolve) => server.close(resolve));
});

describe("createGatewayKeyStateFetch", () => {
  it("returns the record and signature of a 200", async () => {
    answer = {
      status: 200,
      body: JSON.stringify({
        success: true,
        keyState: { drkId: "ab" },
        signature: "0x12",
        rootVer: 1,
      }),
    };
    const fetched = await createGatewayKeyStateFetch(url)(OWNER);
    expect(fetched).toEqual({ keyState: { drkId: "ab" }, signature: "0x12" });
    expect(paths).toEqual([`/v1/key-state/${OWNER}`]);
  });

  it("returns null when the gateway has no record", async () => {
    expect(await createGatewayKeyStateFetch(url)(OWNER)).toBeNull();
  });

  it("throws KeyStateUnavailable on a server error, a rate limit or a bad body", async () => {
    for (const next of [
      { status: 500, body: "{}" },
      { status: 429, body: "{}" },
      { status: 200, body: "not json" },
      { status: 200, body: '{"success":false}' },
    ]) {
      answer = next;
      await expect(
        createGatewayKeyStateFetch(url)(OWNER),
      ).rejects.toBeInstanceOf(KeyStateUnavailable);
    }
  });

  it("keeps the gateway's Retry-After on a rate limit", async () => {
    answer = { status: 429, body: "{}", headers: { "retry-after": "30" } };
    await expect(createGatewayKeyStateFetch(url)(OWNER)).rejects.toMatchObject({
      name: "KeyStateUnavailable",
      retryAfter: "30",
    });
    const date = "Wed, 21 Oct 2026 07:28:00 GMT";
    answer = { status: 429, body: "{}", headers: { "retry-after": date } };
    await expect(createGatewayKeyStateFetch(url)(OWNER)).rejects.toMatchObject({
      retryAfter: date,
    });
    answer = { status: 429, body: "{}" };
    const error: unknown = await createGatewayKeyStateFetch(url)(OWNER).catch(
      (thrown: unknown) => thrown,
    );
    expect(error).toBeInstanceOf(KeyStateUnavailable);
    expect((error as KeyStateUnavailable).retryAfter).toBeUndefined();
  });

  it("drops a Retry-After that is neither seconds nor an HTTP date", async () => {
    answer = { status: 429, body: "{}", headers: { "retry-after": "soon" } };
    const error: unknown = await createGatewayKeyStateFetch(url)(OWNER).catch(
      (thrown: unknown) => thrown,
    );
    expect(error).toBeInstanceOf(KeyStateUnavailable);
    expect((error as KeyStateUnavailable).retryAfter).toBeUndefined();
  });

  it("throws KeyStateUnavailable when the gateway is unreachable", async () => {
    await new Promise((resolve) => server.close(resolve));
    await expect(createGatewayKeyStateFetch(url)(OWNER)).rejects.toBeInstanceOf(
      KeyStateUnavailable,
    );
    server = createServer();
  });
});
