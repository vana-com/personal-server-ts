// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaProviderNativeResource } from "../src/vana-ps-a5-decl-trust.ts";

const BASE = "https://assessed.example";
const ROUTE = `${BASE}/.well-known/oauth-protected-resource`;

/** A fetch whose response claims `url` as the final responder, as a real fetch does. */
function answering(status: number, url: string, body: unknown): typeof fetch {
  return (async () => {
    const response = new Response(JSON.stringify(body), { status });
    Object.defineProperty(response, "url", { value: url });
    return response;
  }) as typeof fetch;
}

async function read(http: typeof fetch): Promise<string | undefined> {
  const member = vanaProviderNativeResource(BASE, http);
  await member.capture();
  return (member.attach({}) as { providerNativeResourceId?: string }).providerNativeResourceId;
}

test("credits the identifier the assessed route itself returned", async () => {
  assert.equal(await read(answering(200, ROUTE, { resource: "https://assessed.example/" })), "https://assessed.example/");
});

test("does not follow redirects, so another service's identity is never attributed", async () => {
  let seen: RequestInit | undefined;
  const http = (async (_url: unknown, init?: RequestInit) => {
    seen = init;
    return new Response(JSON.stringify({ resource: "https://other.example" }), { status: 200 });
  }) as typeof fetch;
  await read(http);
  assert.equal(seen?.redirect, "manual");
});

test("a response whose final URL is not the assessed route is not credited", async () => {
  const other = "https://other.example/.well-known/oauth-protected-resource";
  assert.equal(await read(answering(200, other, { resource: "https://other.example" })), undefined);
});

test("a redirect or non-2xx answer gives no identity", async () => {
  assert.equal(await read(answering(302, ROUTE, { resource: "https://other.example" })), undefined);
  assert.equal(await read(answering(404, ROUTE, { resource: "https://assessed.example" })), undefined);
});

test("a later failed observation clears an identity read by an earlier setup", async () => {
  let answer: typeof fetch = answering(200, ROUTE, { resource: "https://assessed.example/" });
  const member = vanaProviderNativeResource(BASE, ((input: unknown, init?: RequestInit) => answer(input as string, init)) as typeof fetch);
  const target = member.attach({}) as { providerNativeResourceId?: string };
  await member.capture();
  assert.equal(target.providerNativeResourceId, "https://assessed.example/");
  answer = (async () => {
    throw new Error("down");
  }) as typeof fetch;
  await member.capture();
  assert.equal(target.providerNativeResourceId, undefined);
  answer = answering(200, ROUTE, { resource: "https://assessed.example/" });
  await member.capture();
  answer = answering(500, ROUTE, {});
  await member.capture();
  assert.equal(target.providerNativeResourceId, undefined);
});

test("a body without a string resource leaves the member absent", async () => {
  assert.equal(await read(answering(200, ROUTE, { resource: 7 })), undefined);
  assert.equal(await read(answering(200, ROUTE, { resource: "" })), undefined);
});
