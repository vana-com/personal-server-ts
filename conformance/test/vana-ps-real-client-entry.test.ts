// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { vanaRealClientEntry } from "../src/vana-ps-real-client-entry.ts";

const personalServerEndpoint = "https://source.example.test/pdpp/v1/authorize";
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
  const observer = vanaRealClientEntry(configured, personalServerEndpoint);
  const sent: Request[] = [];
  const send = (request: Request, response: Response) => observer.request(request, async (outbound) => {
    sent.push(outbound);
    return response;
  });
  // Legacy fixture setup is deliberately irrelevant to the reviewed Account binding.
  const discover = (advertised = endpoint) => send(
    new Request(metadataUrl),
    answer(metadataUrl, JSON.stringify({ authorization_endpoint: advertised }))
  );
  return { observer, sent, send, discover };
}

test("the reviewed Account endpoint binds the original signed-out GET, without discovery or a redirect request", async () => {
  const { observer, sent, send } = fixture();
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
  assert.deepEqual(sent.map((request) => [request.method, request.url]), [["GET", entry]]);
  assert.equal(sent[0]?.redirect, "manual");
  assert.equal(sent[0]?.credentials, "omit");
  assert.deepEqual([...sent[0]!.headers], []);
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

test("a discovery reply or unreviewed origin cannot bind a different route or response object", async () => {
  const f = fixture();
  const other = "https://elsewhere.example.test/pdpp/authorize?item=first";
  await f.discover(other);
  const unrelated = answer(other, "not the configured Account");
  await f.send(ordinary(other), unrelated);
  assert.equal(await f.observer.realClientEntry(unrelated), null);
  const played = `${personalServerEndpoint}?item=first`;
  const ownerFallback = answer(played, "an unrelated or played result");
  assert.equal(await f.send(ordinary(played), ownerFallback), ownerFallback);
  assert.equal(await f.observer.realClientEntry(ownerFallback), null);
  assert.equal(await f.observer.realClientEntry(answer(entry, "same target, wrong object")), null);
  for (const configured of [new URL(personalServerEndpoint).origin, `${account}/not-an-origin`]) {
    const wrong = fixture(configured);
    const reply = answer(entry, null);
    await wrong.send(ordinary(), reply);
    assert.equal(await wrong.observer.realClientEntry(reply), null);
  }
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

// A pushed request, then the follow Account's own sign-in answers: what the kit reads off the real exchange.
const pushUrl = `${account}/api/pdpp/par`;
const reference = "urn:ietf:params:oauth:request_uri:fixture-reference";
const pushedForm = new URLSearchParams({
  client_id: "fixture-client",
  redirect_uri: "https://client.example.test/callback-fixture",
  state: "fixture-state-value",
  code_challenge: "fixture-challenge-value",
  authorization_details: JSON.stringify([{ type: "https://pdpp.dev/data-access", source: { id: "fixture-source" }, streams: [{ name: "fixture_stream", fields: ["fixture_field_name"] }] }]),
});
const followUrl = `${endpoint}?${new URLSearchParams({ client_id: "fixture-client", request_uri: reference })}`;
const signIn = (next = `/pdpp/authorize?${new URLSearchParams({ request_uri: reference, client_id: "fixture-client" })}`) =>
  `/login?${new URLSearchParams({ next })}`;

async function pushed() {
  const f = fixture();
  await f.discover();
  const ambientMode = "credentials";
  const push = new Request(pushUrl, { method: "POST", body: pushedForm, redirect: "manual", [ambientMode]: "omit" });
  const reply = answer(pushUrl, JSON.stringify({ request_uri: reference }), { status: 201 });
  assert.equal(await f.send(push, reply), reply);
  assert.equal(await reply.text(), JSON.stringify({ request_uri: reference }), "the push answer is still readable");
  return f;
}

test("Account's own sign-in redirect that names the same request is recorded with its next-hop parameters", async () => {
  const { observer, send } = await pushed();
  const reply = answer(followUrl, null, { status: 307, headers: { location: signIn() } });
  await send(ordinary(followUrl), reply);
  const [row] = (await observer.realClientEntry(reply)) ?? [];
  assert.equal(row?.surface, "sign-in-redirect");
  assert.equal(row?.parametersExposure, "none");
  assert.equal(row?.dataExposure, "none");
  const same = new URLSearchParams({ client_id: "fixture-client", request_uri: reference });
  same.sort();
  assert.deepEqual(row?.continuation, { mode: "next-hop", parametersSha256: hash(same.toString()) });
});

test("a sign-in whose next hop carries other parameters is recorded as it is, for the suite to judge", async () => {
  const { observer, send } = await pushed();
  const reply = answer(followUrl, null, { status: 307, headers: { location: signIn(`/pdpp/authorize?client_id=fixture-client&request_uri=${encodeURIComponent("urn:other")}`) } });
  await send(ordinary(followUrl), reply);
  const [row] = (await observer.realClientEntry(reply)) ?? [];
  const same = new URLSearchParams({ client_id: "fixture-client", request_uri: reference });
  same.sort();
  assert.equal(row?.surface, "sign-in-redirect");
  assert.notEqual(row?.continuation?.parametersSha256, hash(same.toString()));
});

test("a reply that repeats the pushed request's values outside the continuation is marked present", async () => {
  for (const [name, body, field] of [
    ["callback", "<a href='https://client.example.test/callback-fixture'>back</a>", "parametersExposure"],
    ["state", "state=fixture-state-value", "parametersExposure"],
    ["encoded challenge", "x?c=fixture-challenge-value".replace("-", "%2D"), "parametersExposure"],
    ["stream", "<li>fixture_stream</li>", "dataExposure"],
    ["field", "fixture_field_name", "dataExposure"],
    ["source", "fixture-source", "dataExposure"],
  ] as const) {
    const { observer, send } = await pushed();
    const reply = answer(followUrl, body, { status: 307, headers: { location: signIn() } });
    await send(ordinary(followUrl), reply);
    const [row] = (await observer.realClientEntry(reply)) ?? [];
    assert.equal(row?.[field], "present", name);
  }
});

test("the continuation itself may repeat the reference, but the type URL and short values never count as data", async () => {
  const { observer, send } = await pushed();
  const reply = answer(followUrl, `<meta http-equiv="refresh" content="0;url=${signIn()}"> https://pdpp.dev/data-access`, { status: 307, headers: { location: signIn() } });
  await send(ordinary(followUrl), reply);
  const [row] = (await observer.realClientEntry(reply)) ?? [];
  assert.equal(row?.parametersExposure, "none");
  assert.equal(row?.dataExposure, "none");
});

test("without the push in view nothing is inferred; a foreign sign-in or extra parameter is not a recognised sign-in", async () => {
  const bare = fixture();
  await bare.discover();
  const unpushed = answer(followUrl, null, { status: 307, headers: { location: signIn() } });
  await bare.send(ordinary(followUrl), unpushed);
  const [first] = (await bare.observer.realClientEntry(unpushed)) ?? [];
  assert.equal(first?.surface, "sign-in-redirect");
  assert.equal(first?.parametersExposure, "unobserved");
  assert.equal(first?.dataExposure, "unobserved");
  for (const location of [
    `https://elsewhere.example.test${signIn()}`,
    `/sign-in?next=${encodeURIComponent("/pdpp/authorize?a=b")}`,
    `${signIn()}&extra=1`,
    `/login?next=${encodeURIComponent("/other?a=b")}`,
    `/login?next=${encodeURIComponent("/pdpp/authorize")}`,
    `/login?next=a&next=b`,
  ]) {
    const { observer, send } = await pushed();
    const reply = answer(followUrl, null, { status: 307, headers: { location } });
    await send(ordinary(followUrl), reply);
    const [row] = (await observer.realClientEntry(reply)) ?? [];
    assert.equal(row?.surface, "unrecognized", location);
    assert.equal(row?.continuation, null, location);
  }
  const page = answer(followUrl, "<main>This link is missing its request.</main>", { status: 200 });
  const { observer, send } = await pushed();
  await send(ordinary(followUrl), page);
  assert.equal(((await observer.realClientEntry(page)) ?? [])[0]?.surface, "unrecognized");
});

function suiteClientRequest(overrides?: (query: URLSearchParams) => void): Request {
  const query = new URLSearchParams(pushedForm);
  query.set("response_type", "code");
  query.set("code_challenge_method", "S256");
  overrides?.(query);
  return new Request(`${personalServerEndpoint}?${query}`, { redirect: "manual" });
}

test("the fake Account gets the exact public PAR then a signed-out manual GET, and returns the same objects", async () => {
  const { observer } = fixture();
  const sent: Request[] = [];
  const pushed = answer(pushUrl, JSON.stringify({ request_uri: reference }), { status: 201 });
  const reply = answer(followUrl, "signed out", { status: 307, headers: { location: signIn() } });
  const result = await observer.clientEntry(suiteClientRequest(), async (request) => {
    sent.push(request);
    if (request.url === pushUrl) return pushed;
    assert.equal(request.url, followUrl);
    return reply;
  });
  assert.ok(result);
  assert.equal(result.request, sent[1]);
  assert.equal(result.response, reply);
  assert.equal(sent.length, 2, "the sign-in redirect is never requested");
  const post = sent[0];
  assert.ok(post);
  assert.equal(post.method, "POST");
  assert.equal(post.redirect, "manual");
  assert.equal(post.credentials, "omit");
  assert.deepEqual([...post.headers], [["content-type", "application/json"]]);
  const details = pushedForm.get("authorization_details");
  assert.ok(details);
  assert.deepEqual(await post.json(), {
    client_id: "fixture-client",
    redirect_uri: pushedForm.get("redirect_uri"),
    state: pushedForm.get("state"),
    requests: [{
      source_id: "fixture-source",
      code_challenge: pushedForm.get("code_challenge"),
      code_challenge_method: "S256",
      authorization_details: JSON.parse(details),
    }],
  });
  assert.deepEqual([...new URL(result.request.url).searchParams], [["client_id", "fixture-client"], ["request_uri", reference]]);
  assert.equal(result.request.method, "GET");
  assert.equal(result.request.redirect, "manual");
  assert.equal(result.request.credentials, "omit");
  assert.deepEqual([...result.request.headers], []);
  const [row] = (await observer.realClientEntry(reply)) ?? [];
  const canonical = new URLSearchParams({ client_id: "fixture-client", request_uri: reference });
  canonical.sort();
  assert.equal(row?.surface, "sign-in-redirect");
  assert.equal(row?.dataExposure, "none");
  assert.equal(row?.parametersExposure, "none");
  assert.deepEqual(row?.continuation, { mode: "next-hop", parametersSha256: hash(canonical.toString()) });
  assert.equal(await reply.text(), "signed out", "the original response stays readable");
});

test("JSON push sentinels are recorded, not reproduced or silently assumed absent", async () => {
  const { observer } = fixture();
  const reply = answer(followUrl, "fixture-challenge-value and fixture_field_name", { status: 307, headers: { location: signIn() } });
  const result = await observer.clientEntry(suiteClientRequest(), async (request) =>
    request.url === pushUrl ? answer(pushUrl, JSON.stringify({ request_uri: reference }), { status: 201 }) : reply);
  assert.ok(result);
  const [row] = (await observer.realClientEntry(result.response)) ?? [];
  assert.equal(row?.parametersExposure, "present");
  assert.equal(row?.dataExposure, "present");
  assert.doesNotMatch(JSON.stringify(row), /fixture-challenge-value|fixture_field_name/);
});

test("failed and incomplete PAR, or missing client parameters, never make the follow request", async () => {
  for (const [status, body] of [[400, { request_uri: reference }], [201, {}]] as const) {
    const { observer } = fixture();
    const methods: string[] = [];
    assert.equal(await observer.clientEntry(suiteClientRequest(), async (request) => {
      methods.push(request.method);
      assert.equal(request.url, pushUrl);
      return answer(pushUrl, JSON.stringify(body), { status });
    }), null);
    assert.deepEqual(methods, ["POST"]);
  }
  const { observer } = fixture();
  for (const input of [
    suiteClientRequest((query) => query.delete("authorization_details")),
    suiteClientRequest((query) => query.set("authorization_details", "{invalid")),
    new Request(`${endpoint}?client_id=fixture-client`, { redirect: "manual" }),
  ]) {
    assert.equal(await observer.clientEntry(input, async () => assert.fail("no request may be sent")), null);
  }
});
