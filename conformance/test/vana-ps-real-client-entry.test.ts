// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { vanaRealClientEntry } from "../src/vana-ps-real-client-entry.ts";

const metadataUrl = "https://source.example.test/.well-known/oauth-authorization-server";
const account = "https://account.example.test";
const endpoint = `${account}/pdpp/authorize`;
const entry = `${endpoint}?item=first&item=second`;
const location = "/sign-in?ref=opaque-fixture";
const hash = (value: string | Uint8Array) => createHash("sha256").update(typeof value === "string" ? Buffer.from(value, "utf8") : value).digest("hex");
const ordinary = (url = entry) => new Request(url, { redirect: "manual" });

function answer(url: string, body: ConstructorParameters<typeof Response>[0], init?: ResponseInit): Response {
  const response = new Response(body, init);
  Object.defineProperty(response, "url", { value: url });
  return response;
}

function fixture(configured = account) {
  const observer = vanaRealClientEntry(configured, metadataUrl);
  const sent: Request[] = [];
  const send = (request: Request, response: Response) => observer.request(request, async (outbound) => {
    sent.push(outbound);
    return response;
  });
  const discover = (advertised = endpoint) => send(
    new Request(metadataUrl),
    answer(metadataUrl, JSON.stringify({ authorization_endpoint: advertised }))
  );
  return { observer, sent, send, discover };
}

test("exact discovery and original signed-out GET produce a digest-only record, without a redirect request", async () => {
  const { observer, sent, send, discover } = fixture();
  const document = await discover();
  assert.equal(((await document.json()) as { authorization_endpoint: string }).authorization_endpoint, endpoint);
  const reply = answer(entry, "pré-auth body", { status: 302, headers: { location } });
  assert.equal(await send(ordinary(), reply), reply);
  assert.deepEqual(await observer.realClientEntry(reply), [{
    provenance: "independent-signed-out-client-entry",
    method: "GET",
    requestSha256: hash(entry),
    status: 302,
    responseSha256: hash("pré-auth body"),
    locationSha256: hash(location),
    surface: "unrecognized",
    dataExposure: "unobserved",
    parametersExposure: "unobserved",
    continuation: null,
  }]);
  assert.equal(await reply.text(), "pré-auth body");
  assert.deepEqual(sent.map((request) => [request.method, request.url]), [["GET", metadataUrl], ["GET", entry]]);
  assert.equal(sent[1]?.redirect, "manual");
  assert.equal(sent[1]?.credentials, "omit");
  assert.deepEqual([...sent[1]!.headers], []);
});

test("an exact returned 503 is error-page; empty body and absent Location have distinct encodings", async () => {
  const { observer, send, discover } = fixture();
  await discover();
  const reply = answer(entry, null, { status: 503 });
  await send(ordinary(), reply);
  const [row] = (await observer.realClientEntry(reply)) ?? [];
  assert.equal(row?.surface, "error-page");
  assert.equal(row?.responseSha256, hash(""));
  assert.equal(row?.locationSha256, null);
  assert.equal(row?.continuation, null);
});

test("unadvertised, unrelated, and later missing discovery do not bind", async () => {
  const { observer, send, discover } = fixture();
  const before = answer(entry, "before discovery");
  await send(ordinary(), before);
  assert.equal(await observer.realClientEntry(before), null);
  await discover("https://elsewhere.example.test/pdpp/authorize");
  const unadvertised = answer(entry, "unadvertised");
  await send(ordinary(), unadvertised);
  assert.equal(await observer.realClientEntry(unadvertised), null);

  await discover();
  const unrelated = "https://source.example.test/pdpp/v1/authorize?item=first";
  const other = answer(unrelated, "an unrelated or played result");
  assert.equal(await send(ordinary(unrelated), other), other);
  assert.equal(await observer.realClientEntry(other), null);
  assert.equal(await observer.realClientEntry(answer(entry, "same target, wrong object")), null);

  await send(new Request(metadataUrl), answer(metadataUrl, "not JSON"));
  const after = answer(entry, "after discovery was lost");
  await send(ordinary(), after);
  assert.equal(await observer.realClientEntry(after), null);
});

test("refuses ambiguous response-object reuse including reuse by unrelated calls", async () => {
  const { observer, send, discover } = fixture();
  await discover();
  const repeated = answer(entry, null);
  await send(ordinary(), repeated);
  assert.equal((await observer.realClientEntry(repeated))?.length, 1);
  await send(ordinary(`${account}/other?item=first`), repeated);
  assert.equal(await observer.realClientEntry(repeated), null);
  await send(ordinary(), repeated);
  assert.equal(await observer.realClientEntry(repeated), null);
});

test("credentialed, nonmanual, redirected, and unbound replies cannot be promoted", async () => {
  const { observer, send, discover } = fixture();
  await discover();
  const withHeaders = answer(entry, "explicit request headers");
  await send(new Request(entry, { redirect: "manual", headers: { "x-fixture": "header" } }), withHeaders);
  assert.equal(await observer.realClientEntry(withHeaders), null);
  const credentialed = answer(entry, "explicit ambient credentials");
  const ambientMode = "credentials";
  await send(new Request(entry, { redirect: "manual", [ambientMode]: "include" }), credentialed);
  assert.equal(await observer.realClientEntry(credentialed), null);
  const followed = answer(entry, "not manual");
  await send(new Request(entry), followed);
  assert.equal(await observer.realClientEntry(followed), null);
  const redirected = answer(entry, "already redirected");
  Object.defineProperty(redirected, "redirected", { value: true });
  await send(ordinary(), redirected);
  assert.equal(await observer.realClientEntry(redirected), null);
  const wrongWire = answer(`${account}/other?item=first`, "not the bound reply");
  await send(ordinary(), wrongWire);
  assert.equal(await observer.realClientEntry(wrongWire), null);
});

test("only bounded readable response bytes contribute a recording", async () => {
  const { observer, send, discover } = fixture();
  await discover();
  const raw = Uint8Array.from([0xc3, 0x28, 0, 0xff]);
  const binary = answer(entry, raw);
  await send(ordinary(), binary);
  assert.equal((await observer.realClientEntry(binary))?.[0]?.responseSha256, hash(raw));

  const oversized = answer(entry, "x".repeat(256 * 1024 + 1));
  await send(ordinary(), oversized);
  assert.equal(await observer.realClientEntry(oversized), null);
  assert.equal((await oversized.text()).length, 256 * 1024 + 1);
  const consumed = answer(entry, "already consumed");
  await send(ordinary(), consumed);
  await consumed.text();
  assert.equal(await observer.realClientEntry(consumed), null);
});
