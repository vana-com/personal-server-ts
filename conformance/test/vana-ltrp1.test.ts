// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { AccountFlow, accountEntry, entryMode, parRefusal, pushedRequestBody } from "../src/vana-ltrp1.ts";
import { Flow } from "../src/vana-ps-privacy.ts";

const config = {
  baseUrl: "http://ps.test",
  clientId: "https://client.test/client.json",
  ownerBootstrapToken: "boot",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  redirectUri: "https://client.test/callback",
};

function fileWith(entry: unknown): URL {
  const dir = mkdtempSync(join(tmpdir(), "ltrp1-"));
  const file = join(dir, "vana-entry.json");
  writeFileSync(file, JSON.stringify({ entry }));
  return pathToFileURL(file);
}
const missing = pathToFileURL(join(tmpdir(), "ltrp1-no-such-file.json"));

test("the entry mode is the Personal Server's routes unless the environment or the config file says account", () => {
  assert.equal(entryMode({}, missing), "personal-server");
  assert.equal(entryMode({}, fileWith("personal-server")), "personal-server");
  assert.equal(entryMode({}, fileWith("account")), "account");
  assert.equal(entryMode({ PDPP_VANA_ENTRY: "account" }, fileWith("personal-server")), "account");
  assert.equal(entryMode({ PDPP_VANA_ENTRY: "personal-server" }, fileWith("account")), "personal-server");
  assert.equal(entryMode({ PDPP_VANA_ENTRY: "bogus" }, missing), "personal-server");
});

test("account entry yields Account's origin and session, nothing in the default mode, and refuses a run with no Account", () => {
  const env = { PDPP_VANA_ACCOUNT_URL: "http://acct.test", PDPP_VANA_ACCOUNT_SESSION: "sid" };
  assert.equal(accountEntry(env, missing), undefined);
  assert.deepEqual(accountEntry({ ...env, PDPP_VANA_ENTRY: "account" }, missing), {
    origin: "http://acct.test",
    sessionCookie: "sid",
  });
  assert.throws(() => accountEntry({ PDPP_VANA_ENTRY: "account" }, missing), /needs PDPP_VANA_ACCOUNT_URL/u);
});

test("a pushed request names one source and one detail with the client's challenge and state", () => {
  const body = pushedRequestBody(config, { challenge: "c".repeat(43), state: "s", stream: "top_artists", redirectUri: config.redirectUri });
  assert.equal(body.client_id, config.clientId);
  assert.equal(body.state, "s");
  const [request] = body.requests as { source_id: string; code_challenge: string; authorization_details: { source: { id: string } }[] }[];
  assert.equal(request?.code_challenge, "c".repeat(43));
  assert.equal(request?.authorization_details.length, 1);
  assert.equal(request?.authorization_details[0]?.source.id, request?.source_id);
});

test("an Account refusal of a pushed request is the client's answer: its status and error, not thrown", async () => {
  assert.deepEqual(parRefusal(400, { error: "invalid_request" }), { status: 400, errorCode: "invalid_request" });
  assert.deepEqual(parRefusal(415, {}), { status: 415 });
  assert.equal(parRefusal(201, { request_uri: "x" }), undefined);
  assert.equal(parRefusal(503, { error: "temporarily_unavailable" }), undefined);
  const http = (async () =>
    new Response(JSON.stringify({ error: "invalid_request", error_description: "bad" }), { status: 400 })) as typeof fetch;
  const flow = new AccountFlow(new Flow(config, http), config, http, { origin: "http://acct.test", sessionCookie: "sid" }, { state: "s" });
  const opened = await flow.open("top_artists");
  assert.equal(opened.response.status, 400);
  assert.equal(opened.body.error, "invalid_request");
  assert.equal(opened.sessionId, undefined);
});

test("account flow: push, claim, server session, Account review, approval and completion in order", async () => {
  const calls: string[] = [];
  const http = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push(`${method} ${url.replace(/\?.*/u, "")}`);
    if (url.endsWith("/api/pdpp/par")) return Response.json({ request_uri: "urn:x:1", expires_in: 600 }, { status: 201 });
    if (url.endsWith("/pdpp/v1/owner/token")) return Response.json({ access_token: "owner" });
    if (url.endsWith("/pdpp/v1/authorize")) return Response.json({ session_id: "sess" }, { status: 201 });
    if (url.endsWith("/approve")) return Response.json({ redirect_uri: "https://client.test/callback?code=abc&state=s", grant_id: "g" });
    if (url.endsWith("/par/complete")) {
      assert.equal(new Headers(init?.headers).get("origin"), "http://localhost");
      const sent = JSON.parse(String(init?.body)) as { results: unknown[]; resource: string };
      assert.equal(sent.resource, "http://ps.test");
      assert.equal(JSON.stringify(sent.results).includes('"code":"abc"'), true);
      return Response.json({ redirect_to: "https://client.test/callback?code=abc&state=s&iss=i&handoff=h" });
    }
    return Response.json({ review: { review_digest: "d" } });
  }) as typeof fetch;
  const flow = new AccountFlow(new Flow(config, http), config, http, { origin: "http://acct.test", sessionCookie: "sid" }, { state: "s" });
  const opened = await flow.open("top_artists");
  assert.equal(opened.sessionId, "sess");
  assert.equal(opened.response.status, 201);
  const reviewed = await flow.review("sess");
  assert.equal(reviewed.status, 200);
  const callback = await flow.approve("sess", "d");
  assert.equal(new URL(callback ?? "").searchParams.get("handoff"), "h");
  const path = (call: string) => call.replace(/^(\w+) https?:\/\/[^/]+/u, "$1 ");
  assert.deepEqual(calls.map(path), [
    "POST /api/pdpp/par",
    "GET /pdpp/authorize",
    "POST /pdpp/v1/owner/token",
    "POST /pdpp/v1/authorize",
    "GET /api/pdpp-consent/sess/review",
    "POST /api/pdpp-consent/sess/approve",
    "POST /api/pdpp/par/complete",
  ]);
});
