// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The suite's stale approval (Core 7.2-15, AS-15b) asks the owner's step to approve with a review digest the owner's page
// did not show. Through Account there is no server JSON route to make that exchange on, so the owner's click on Account's
// page is made and the browser sends that digest in place of the one the page held. The page's own digest and every other
// member of its approve request stay as the page sent them, and the page does not approve again on the refusal.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies } from "../src/vana-ps-families.ts";
import type { OwnerPage, PageOutcome } from "../src/vana-ps-page.ts";
import { APPROVE_PATH, approvalBodyWithDigest, shouldApproveAgain } from "../src/vana-ps-page.ts";
import type { PageObservation } from "../src/vana-ps-page-read.ts";

const REVIEW = {
  requester: { client_id: "music_recommendations", display_name: "Music" },
  data: {
    access_mode: "continuous",
    streams: [{ name: "fixture_items", instance_ids: ["selection:0xowner"], fields: ["id", "title"] }],
    expires_at: "2027-01-01T00:00:00Z",
  },
  policy: { purpose_code: "https://pdpp.dev/purpose/personalization" },
  review_digest: "digest-1",
};

const OBSERVED: PageObservation = {
  accessMode: null,
  accessEnds: null,
  firstViewHeldDataLine: null,
  heldDataStatements: [],
  language: "en",
  onwardDisclosure: null,
  purpose: { code: null, text: null },
  requesterName: null,
  sourceName: null,
  timeExplanations: {},
  trust: { state: null, text: null },
};

test("the approve request the page sends keeps every member but its digest", () => {
  const sent = JSON.stringify({ review_digest: "digest-1", owner_choices: { streams: { a: null } }, explicit_ai_training_consent: true });
  assert.deepEqual(JSON.parse(approvalBodyWithDigest(sent, "stale-digest-1") as string), {
    review_digest: "stale-digest-1",
    owner_choices: { streams: { a: null } },
    explicit_ai_training_consent: true,
  });
});

test("a body that carries no digest, or is not a JSON object, is left as the page sent it", () => {
  for (const raw of [undefined, null, "", "not json", "[1]", "null", JSON.stringify({ owner_choices: {} }), JSON.stringify({ review_digest: 3 })]) {
    assert.equal(approvalBodyWithDigest(raw, "stale"), undefined, String(raw));
  }
});

test("the digest is replaced on the owner's approve routes only", () => {
  assert.ok(APPROVE_PATH.test("/api/pdpp-consent/as_1/approve"));
  assert.ok(APPROVE_PATH.test("/pdpp/v1/authorize/as_1/approve"));
  for (const other of ["/api/pdpp-consent/as_1/review", "/api/pdpp-consent/as_1/deny", "/pdpp/v1/authorize", "/api/pdpp-consent/a/b/approve"]) {
    assert.equal(APPROVE_PATH.test(other), false, other);
  }
});

test("a stale approval sent on purpose is not approved again on the page's stale notice", () => {
  const state = { decision: "approve", errorCode: "stale_review", approveSent: false, retried: false };
  assert.equal(shouldApproveAgain(state), true);
  assert.equal(shouldApproveAgain({ ...state, staleOnPurpose: true }), false);
});

const config = (decisions: unknown[], unreachable?: PageOutcome): VanaFamilyConfig => {
  const page = {
    open: () => Promise.resolve({ kind: "unreachable", reason: "not used" }),
    openPushed: (...args: unknown[]): Promise<PageOutcome> =>
      unreachable !== undefined
        ? (opened.push(args), Promise.resolve(unreachable))
        : Promise.resolve({
        kind: "review",
        review: {
          decide: (decision: string, options?: unknown) => {
            decisions.push([decision, options]);
            return Promise.resolve({ kind: "answered", status: 409, body: JSON.stringify({ error: "stale_review" }) });
          },
          envelope: { review: REVIEW },
          html: "<main></main>",
          observed: OBSERVED,
          render: {} as never,
          record: { alert: null, controls: [], path: "page", seq: 1, session: "as_1" },
          session: "as_1",
        },
      } as unknown as PageOutcome),
    note: () => undefined,
    counts: () => ({ page: 0, fallback: 0 }),
  } as unknown as OwnerPage;
  return {
    baseUrl: "http://ps.test",
    clientId: "music_recommendations",
    redirectUri: "https://app.example.com/callback",
    ownerBootstrapToken: "boot-secret",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    sourceId: "https://registry.pdpp.dev/connectors/spotify",
    stream: { name: "top_artists", fields: ["id", "name"] },
    account: { origin: "http://account.test", sessionCookie: "account-session" },
    page,
  };
};

const opened: unknown[][] = [];
const calls: string[] = [];
const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
  const request = new Request(input, init);
  calls.push(`${request.method} ${request.url} ${request.headers.get("cookie") ?? ""}`);
  if (request.url.endsWith("/pdpp/v1/owner/token")) return Promise.resolve(Response.json({ access_token: "owner-bearer" }));
  if (request.url.startsWith("http://account.test/api/pdpp-consent/as_1/review")) return Promise.resolve(Response.json({ review: REVIEW }));
  if (request.method === "POST" && request.url === "http://account.test/api/pdpp-consent/as_1/approve") {
    return request.text().then((body) => Response.json({ redirect_uri: `https://app.example.com/callback?code=c&seen=${encodeURIComponent(body)}` }));
  }
  if (request.method === "POST" && request.url === "http://account.test/api/pdpp/par") {
    return Promise.resolve(Response.json({ request_uri: "urn:ietf:params:oauth:request_uri:1", expires_in: 60 }, { status: 201 }));
  }
  if (request.method === "GET" && request.url.startsWith("http://account.test/pdpp/authorize?")) {
    return Promise.resolve(new Response(null, { status: 307, headers: { location: "/login?next=%2Fpdpp%2Fauthorize" } }));
  }
  return Promise.resolve(Response.json({ error: "not_found" }, { status: 404 }));
}) as typeof fetch;

/** The client's push and its signed-out entry, then the owner's review of that entry. */
async function reviewed(decisions: unknown[], unreachable?: PageOutcome, choice?: Parameters<NonNullable<ReturnType<typeof vanaFamilies>["authorization"]>["review"] & {}>[1]) {
  const authorization = vanaFamilies(config(decisions, unreachable), http).authorization;
  assert.ok(authorization?.request && authorization.review);
  await authorization.request(
    new Request("http://account.test/api/pdpp/par", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: "music_recommendations", redirect_uri: "https://app.example.com/callback", state: "s" }).toString(),
    })
  );
  const entry = await authorization.request(
    new Request(`http://account.test/pdpp/authorize?${new URLSearchParams({ client_id: "music_recommendations", request_uri: "urn:ietf:params:oauth:request_uri:1" })}`)
  );
  return await authorization.review(entry.headers.get("location") as string, choice);
}

test("through Account, an approval with a digest the page did not show is the owner's click with that digest", async () => {
  const decisions: unknown[] = [];
  const review = await reviewed(decisions);
  assert.ok(review);
  const answer = await review.finish("approve", "stale-digest-1");
  assert.deepEqual(decisions, [["approve", { digest: "stale-digest-1" }]]);
  assert.equal(answer.status, 409);
  assert.deepEqual(await answer.json(), { error: "stale_review" });
});

test("through Account, an approval with the page's own digest sends no other digest", async () => {
  const decisions: unknown[] = [];
  const review = await reviewed(decisions);
  assert.ok(review);
  await review.finish("approve", review.revision);
  assert.deepEqual(decisions, [["approve", undefined]]);
});

const narrowing = { streams: { fixture_items: { fields: ["id"] } } };

test("through Account, a choice the page has no control for is made on Account's consent route for the page's session", async () => {
  opened.length = 0;
  calls.length = 0;
  const decisions: unknown[] = [];
  const review = await reviewed(decisions, { kind: "unreachable", reason: "the page does not offer this choice", session: "as_1" }, narrowing);
  assert.ok(review);
  assert.equal(opened.length, 1);
  assert.equal(opened[0]?.[5], true, "the page is told the choice may be made on the route when its control is missing");
  assert.ok(calls.some((call) => call.startsWith("GET http://account.test/api/pdpp-consent/as_1/review") && call.endsWith("vana_account_session=account-session")), "the review is read on Account's route with the owner's session");
  const answer = await review.finish("approve", review.revision);
  assert.equal(answer.status, 302);
  assert.deepEqual(decisions, [], "the page made no decision");
  assert.match(decodeURIComponent(answer.headers.get("location") ?? ""), /"owner_choices"/u);
});

test("through Account, a page that showed no review and gave no session leaves the choice not run", async () => {
  await assert.rejects(() => reviewed([], { kind: "unreachable", reason: "the page showed no review" }, narrowing), /owner's step on Account's page/u);
});
