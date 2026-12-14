// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { AccountFlow, accountEntry, entryMode, parRefusal, pushedRequestBody } from "../src/vana-ltrp1.ts";
import { registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import { stoppedWith } from "./stops.ts";
import type { OwnerPage } from "../src/vana-ps-page.ts";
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

/** A stand-in for Account's owner page: what the page was given and did is what the test sets; it is not evidence about Account. */
function fakePage(outcome: unknown, decided: string[] = []): OwnerPage {
  const reviewOutcome = outcome as { kind: string; review?: Record<string, unknown> };
  if (reviewOutcome.kind === "review" && reviewOutcome.review) {
    reviewOutcome.review.decide = async (decision: string) => {
      decided.push(decision);
      return { kind: "redirect", location: `https://client.test/callback?${decision === "approve" ? "code=abc" : "error=access_denied"}&state=s&handoff=h` };
    };
  }
  return { personalServerOrigin: "http://ps.test", openPushed: async () => outcome } as unknown as OwnerPage;
}

function accountHttp(calls: string[]) {
  return (async (input: string | URL, init?: RequestInit) => {
    calls.push(`${init?.method ?? "GET"} ${String(input).replace(/^https?:\/\/[^/]+/u, "").replace(/\?.*/u, "")}`);
    return Response.json({ request_uri: "urn:x:1", expires_in: 600 }, { status: 201 });
  }) as typeof fetch;
}

const accountOrigin = { origin: "http://acct.test", sessionCookie: "sid" };

test("account flow: the client pushes, the owner's page opens the session, shows the review and ends the request", async () => {
  const calls: string[] = [];
  const decided: string[] = [];
  const http = accountHttp(calls);
  registerOwnerPage(fakePage({ kind: "review", review: { session: "sess", envelope: { review: { review_digest: "d" } } } }, decided));
  try {
    const flow = new AccountFlow(new Flow(config, http), config, http, accountOrigin, { state: "s" });
    const opened = await flow.open("top_artists");
    assert.equal(opened.sessionId, "sess");
    assert.equal(opened.response.status, 201);
    assert.deepEqual(await flow.review("sess"), { status: 200, body: { review: { review_digest: "d" } } });
    const callback = await flow.approve("sess", "d");
    assert.equal(new URL(callback ?? "").searchParams.get("handoff"), "h");
    assert.deepEqual(decided, ["approve"]);
    // The only call the kit makes is the client's push: no owner session at the server, no consent route, no completion.
    assert.deepEqual(calls, ["POST /api/pdpp/par"]);
  } finally {
    unregisterOwnerPage("http://ps.test");
  }
});

test("account flow: a review the server refuses is the answer, and the page's return to the app is the owner's denial", async () => {
  const http = accountHttp([]);
  const refusal = {
    body: JSON.stringify({ error: "access_denied", error_description: "stream not declared" }),
    member: "authorization.review",
    method: "GET",
    status: 400,
    url: "http://acct.test/api/pdpp-consent/sess9/review",
  };
  registerOwnerPage(fakePage({ kind: "unreachable", reason: "the page showed no review", refusal, returned: "https://client.test/callback?error=access_denied&state=s" }));
  try {
    const flow = new AccountFlow(new Flow(config, http), config, http, accountOrigin, { state: "s" });
    const opened = await flow.open("fixture_undeclared_stream");
    assert.equal(opened.sessionId, "sess9");
    assert.deepEqual(await flow.review("sess9"), { status: 400, body: { error: "access_denied", error_description: "stream not declared" } });
    assert.equal(await flow.deny("sess9"), "https://client.test/callback?error=access_denied&state=s");
  } finally {
    unregisterOwnerPage("http://ps.test");
  }
});

test("account flow: a server that refused to open any session is the owner side's answer, with no session", async () => {
  const http = accountHttp([]);
  const refusal = { body: JSON.stringify({ error: "invalid_request" }), member: "authorization.submit", method: "POST", status: 400, url: "http://ps.test/pdpp/v1/authorize" };
  registerOwnerPage(fakePage({ kind: "unreachable", reason: "the page showed no review", refusal }));
  try {
    const flow = new AccountFlow(new Flow(config, http), config, http, accountOrigin, { state: "s" });
    const opened = await flow.open("top_artists");
    assert.equal(opened.sessionId, undefined);
    assert.deepEqual(opened.ownerSide, { status: 400, body: { error: "invalid_request" } });
  } finally {
    unregisterOwnerPage("http://ps.test");
  }
});

test("account flow: with no owner page, or a page that shows nothing, the case is not run and says why", async () => {
  const http = accountHttp([]);
  const flow = new AccountFlow(new Flow(config, http), config, http, accountOrigin, { state: "s" });
  await assert.rejects(flow.open("top_artists"), stoppedWith("control:account-entry.owner-page"));
  registerOwnerPage(fakePage({ kind: "unreachable", reason: "the page showed no review (it showed: sign in)" }));
  try {
    await assert.rejects(flow.open("top_artists"), (error: unknown) => stoppedWith("control:account-entry.owner-review")(error) && /sign in/u.test(JSON.stringify((error as { outcome: unknown }).outcome)));
  } finally {
    unregisterOwnerPage("http://ps.test");
  }
});
