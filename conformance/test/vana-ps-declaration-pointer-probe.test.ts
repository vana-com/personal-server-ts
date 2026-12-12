// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { connect } from "node:net";
import { test } from "node:test";
import { createDeclarationPointerProbe } from "../src/vana-ps-declaration-pointer-probe.ts";

const config = (http: typeof fetch) => ({
  baseUrl: "http://product.invalid",
  http,
  operatorToken: "operator",
  ownerBearer: async () => "owner",
});

test("a product that refuses every pointer and connects to nothing leaves the listener silent", async () => {
  const seen: string[] = [];
  const http = (async (url: string) => {
    seen.push(new URL(url).pathname);
    return new Response('{"error":"invalid_declaration"}', { status: 400 });
  }) as unknown as typeof fetch;
  const probe = await createDeclarationPointerProbe(config(http))();
  assert.deepEqual(seen, ["/pdpp/declarations", "/pdpp/declarations", "/pdpp/v1/authorize"]);
  assert.equal(probe.fetches, 0);
  assert.equal(probe.controlHits, 1);
  assert.deepEqual(probe.requests.map(({ status }) => status), [400, 400, 400]);
  assert.match(probe.url, /^https:\/\/127\.0\.0\.1:\d+\/declaration\.json$/);
});

test("a product that connects to the named address is heard", async () => {
  const http = (async (_url: string, init?: RequestInit) => {
    const named = JSON.parse(String(init?.body));
    const target = new URL(typeof named === "string" ? named : (named.declaration_url as string));
    await new Promise<void>((resolve) => {
      const socket = connect({ host: target.hostname, port: Number(target.port) });
      socket.on("error", () => resolve());
      socket.on("close", () => resolve());
      socket.on("connect", () => socket.destroy());
    });
    return new Response("{}", { status: 400 });
  }) as unknown as typeof fetch;
  const probe = await createDeclarationPointerProbe(config(http))();
  assert.equal(probe.fetches >= 1, true);
});
