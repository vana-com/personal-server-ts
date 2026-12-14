// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// In Account entry a selection request the run makes itself is pushed to Account and opened on Account's page; the run opens
// no session with the owner's token. The answer to the request is the product's: Account's answer to the push, or the
// refusal the page received. A refusal of the page is passed on as the product's answer, never read as a missing control.

import assert from "node:assert/strict";
import { after, afterEach, describe, it } from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import { grantThroughAccount, isFanInRefusal, registerOwnerPage, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import { entryThroughAccount, SessionSources, type VanaFamilyConfig } from "../src/vana-ps-families.ts";
import type { OwnerPage, PageOutcome } from "../src/vana-ps-page.ts";

const SERVER = "http://127.0.0.1:7777";
const ACCOUNT = "http://127.0.0.1:3000";
const config = { sourceId: "fixture", account: { origin: ACCOUNT } } as unknown as VanaFamilyConfig;
const request = { client_id: "app", redirect_uri: "http://127.0.0.1/cb", authorization_details: [{ source: { id: "fixture" } }] };

const pageAnswering = (outcome: PageOutcome): OwnerPage =>
  ({ open: async () => outcome, personalServerOrigin: SERVER, accountOrigin: ACCOUNT }) as unknown as OwnerPage;

const pushed = { requestUri: "urn:request:1", status: 201, body: { request_uri: "urn:request:1", expires_in: 60 } };
const refusalOf = (member: "authorization.review" | "authorization.submit", status: number, error: string) => ({
  body: JSON.stringify({ error }),
  member,
  method: "POST",
  status,
  url: `${SERVER}/pdpp/v1/authorize`,
});

describe("a selection request in Account entry", () => {
  const sent: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = ((input: Parameters<typeof fetch>[0]) => {
    sent.push(String(input instanceof Request ? input.url : input));
    return Promise.reject(new Error("the run must not call the server"));
  }) as typeof fetch;
  after(() => {
    globalThis.fetch = realFetch;
  });
  afterEach(() => {
    unregisterOwnerPage(SERVER);
    sent.length = 0;
  });
  it("is Account's 201 when the page showed the review, and registers the entry for the owner's page", async () => {
    const sessions = new SessionSources();
    const review = { kind: "review", requested: pushed, review: {} } as unknown as PageOutcome;
    const entry = await entryThroughAccount(config, ACCOUNT, pageAnswering(review), sessions, request);
    assert.equal(entry.refused, undefined);
    assert.equal(entry.outcome.status, 201);
    assert.equal(entry.outcome.request?.url, `${ACCOUNT}/api/pdpp/par`);
    const [registered] = [...sessions.accountEntries.values()];
    assert.equal(registered?.requestUri, undefined);
    assert.equal(registered?.source, "fixture");
    assert.deepEqual(sent, []);
  });
  it("is Account's own refusal when Account refused the push", async () => {
    const outcome = { kind: "unreachable", reason: "refused", pushRefusal: { status: 400, errorCode: "invalid_request", body: { error: "invalid_request" } } } as PageOutcome;
    const entry = await entryThroughAccount(config, ACCOUNT, pageAnswering(outcome), new SessionSources(), request);
    assert.equal(entry.refused, true);
    assert.equal(entry.outcome.status, 400);
    assert.equal(entry.outcome.errorCode, "invalid_request");
  });
  it("is the Personal Server's refusal when it would not open the session for the page", async () => {
    const outcome = { kind: "unreachable", reason: "refused", requested: pushed, refusal: refusalOf("authorization.submit", 400, "invalid_request") } as PageOutcome;
    const entry = await entryThroughAccount(config, ACCOUNT, pageAnswering(outcome), new SessionSources(), request);
    assert.equal(entry.refused, true);
    assert.equal(entry.outcome.status, 400);
    assert.equal(entry.outcome.errorCode, "invalid_request");
  });
  it("is accepted when only the review of the opened session was refused; the refusal comes with the review", async () => {
    const outcome = { kind: "unreachable", reason: "refused", requested: pushed, refusal: refusalOf("authorization.review", 409, "unsupported_instance_fan_in") } as PageOutcome;
    const entry = await entryThroughAccount(config, ACCOUNT, pageAnswering(outcome), new SessionSources(), request);
    assert.equal(entry.refused, undefined);
    assert.equal(entry.outcome.status, 201);
  });
  it("stops as not run, with the reason, when the page could not carry the request", async () => {
    const outcome = { kind: "unreachable", reason: "Account's PAR takes exactly one authorization detail per source" } as PageOutcome;
    await assert.rejects(entryThroughAccount(config, ACCOUNT, pageAnswering(outcome), new SessionSources(), request), /exactly one authorization detail/u);
  });
  it("Account's answer to a fan-in request is read as the fan-in refusal only with the server's own message", async () => {
    const entryBefore = process.env.PDPP_VANA_ENTRY;
    process.env.PDPP_VANA_ENTRY = "account";
    try {
      const refused = (description: string): PageOutcome =>
        ({
          kind: "unreachable",
          reason: "no review",
          requested: pushed,
          refusal: { ...refusalOf("authorization.review", 400, "invalid_request"), body: JSON.stringify({ error: "invalid_request", error_description: description }) },
        }) as PageOutcome;
      const fanIn = await grantThroughAccount(SERVER, realFetch, request, "v", "fan-in", { onRefusal: async () => undefined }).catch((error: unknown) => error);
      assert.ok(fanIn instanceof Error, "no page is registered: the case stops");
      registerOwnerPage(pageAnswering(refused("Select one connection per stream")));
      assert.equal(isFanInRefusal(await grantThroughAccount(SERVER, realFetch, request, "v", "fan-in", { onRefusal: async () => undefined }).catch((error: unknown) => error)), true);
      unregisterOwnerPage(SERVER);
      registerOwnerPage(pageAnswering(refused("something else")));
      assert.equal(isFanInRefusal(await grantThroughAccount(SERVER, realFetch, request, "v", "fan-in", { onRefusal: async () => undefined }).catch((error: unknown) => error)), false);
    } finally {
      if (entryBefore === undefined) delete process.env.PDPP_VANA_ENTRY;
      else process.env.PDPP_VANA_ENTRY = entryBefore;
    }
  });
  it("grantThroughAccount passes the server's refusal on as its answer, with its code", async () => {
    const outcome = { kind: "unreachable", reason: "no review", requested: pushed, refusal: refusalOf("authorization.review", 409, "unsupported_instance_fan_in") } as PageOutcome;
    registerOwnerPage(pageAnswering(outcome));
    await assert.rejects(
      grantThroughAccount(SERVER, realFetch, request, "verifier", "seed fixture grant", { onRefusal: async () => undefined }),
      (error: unknown) => error instanceof ProductAnswer && error.errorCode === "unsupported_instance_fan_in" && error.status === 409
    );
  });
});
