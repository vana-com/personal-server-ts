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
import { ACCOUNT_ENDPOINT_NOTE, vanaFamilies } from "../src/vana-ps-families.ts";
import type { OwnerPage, PageOutcome } from "../src/vana-ps-page.ts";
import { APPROVE_PATH, approvalBodyWithDigest, shouldApproveAgain } from "../src/vana-ps-page.ts";
import type { PageObservation } from "../src/vana-ps-page-read.ts";
import { throughAccountCompletion } from "../src/vana-ps-account-completion.ts";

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

const LOCATION = "/login?next=%2Fpdpp%2Fauthorize";
const opened: unknown[][] = [];
const completions: Record<string, unknown>[] = [];
const calls: string[] = [];
const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
  const request = new Request(input, init);
  calls.push(`${request.method} ${request.url} ${request.headers.get("cookie") ?? ""}`);
  if (request.url.endsWith("/pdpp/v1/owner/token")) return Promise.resolve(Response.json({ access_token: "owner-bearer" }));
  if (request.url.startsWith("http://account.test/api/pdpp-consent/as_1/review")) return Promise.resolve(Response.json({ review: REVIEW }));
  if (request.method === "POST" && request.url === "http://account.test/api/pdpp-consent/as_1/approve") {
    return request.text().then((body) => Response.json({ redirect_uri: `https://app.example.com/callback?code=x&owner=${encodeURIComponent(body.length > 0 ? "sent" : "empty")}` }));
  }
  if (request.method === "POST" && request.url === "http://localhost/api/pdpp/par/complete") {
    return request.text().then((body) => {
      completions.push(JSON.parse(body) as Record<string, unknown>);
      return Response.json({ redirect_to: "https://app.example.com/callback?code=c&state=s&iss=https%3A%2F%2Fps.test" });
    });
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
let lastAuthorization: ReturnType<typeof vanaFamilies>["authorization"];
async function reviewed(decisions: unknown[], unreachable?: PageOutcome, choice?: Parameters<NonNullable<ReturnType<typeof vanaFamilies>["authorization"]>["review"] & {}>[1]) {
  const authorization = vanaFamilies(config(decisions, unreachable), http).authorization;
  lastAuthorization = authorization;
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
  completions.length = 0;
  const decisions: unknown[] = [];
  const review = await reviewed(decisions, { kind: "unreachable", reason: "the page does not offer this choice", session: "as_1", notOffered: "a control for the field title" }, narrowing);
  assert.ok(review);
  assert.equal(opened.length, 1);
  assert.equal(opened[0]?.[5], true, "the page is told the choice may be made on the route when its control is missing");
  assert.ok(calls.some((call) => call.startsWith("GET http://account.test/api/pdpp-consent/as_1/review") && call.endsWith("vana_account_session=account-session")), "the review is read on Account's route with the owner's session");
  const answer = await review.finish("approve", review.revision);
  assert.equal(answer.status, 302);
  // The report is told, per review location, that the choice reached the product on Account's own endpoint.
  assert.equal(lastAuthorization?.ownerStepNote?.(LOCATION), ACCOUNT_ENDPOINT_NOTE);
  assert.deepEqual(decisions, [], "the page made no decision");
  // The route ends only the server's session: the client's redirect is Account's completion of its pushed request.
  assert.equal(answer.headers.get("location"), "https://app.example.com/callback?code=c&state=s&iss=https%3A%2F%2Fps.test");
  assert.deepEqual(completions, [
    {
      client_id: "music_recommendations",
      request_uri: "urn:ietf:params:oauth:request_uri:1",
      resource: "http://ps.test",
      results: [{ source_id: "https://registry.pdpp.dev/connectors/spotify", code: "x" }],
    },
  ]);
});

test("through Account, a page that has the control is the owner's step: no Account endpoint is used and no note is made", async () => {
  calls.length = 0;
  const decisions: unknown[] = [];
  const review = await reviewed(decisions, undefined, narrowing);
  assert.ok(review);
  await review.finish("approve", review.revision);
  assert.deepEqual(decisions, [["approve", undefined]], "the page made the decision");
  assert.equal(calls.some((call) => call.includes("/api/pdpp-consent/")), false, "Account's endpoint was not used");
  assert.equal(lastAuthorization?.ownerStepNote?.(LOCATION), undefined);
});

test("through Account, a page that names no missing control cannot send the choice to Account's endpoint", async () => {
  await assert.rejects(
    () => reviewed([], { kind: "unreachable", reason: "the page could not be read", session: "as_1" }, narrowing),
    /owner's step on Account's page/u
  );
});

test("through Account, a page that showed no review and gave no session leaves the choice not run", async () => {
  await assert.rejects(() => reviewed([], { kind: "unreachable", reason: "the page showed no review" }, narrowing), /owner's step on Account's page/u);
});

const completionOf = { accountOrigin: "http://127.0.0.1:3184", sessionCookie: "s", resource: "http://ps.test", clientId: "c", requestUri: "urn:r", sourceId: "src" };

test("an owner refusal on Account's route is the client's answer unchanged, with no completion asked", async () => {
  const asked: string[] = [];
  const http = ((input: Parameters<typeof fetch>[0]) => (asked.push(String(input)), Promise.resolve(Response.json({})))) as typeof fetch;
  const refusal = Response.json({ error: "access_denied" }, { status: 400 });
  assert.equal(await throughAccountCompletion(http, completionOf, "approve", refusal), refusal);
  assert.deepEqual(asked, []);
});

test("an owner denial on Account's route is completed as access_denied at the host Account names itself by", async () => {
  const sent: { url: string; body: unknown; origin: string | null }[] = [];
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    sent.push({ url: String(input), body: JSON.parse(String(init?.body)), origin: new Headers(init?.headers).get("origin") });
    return Response.json({ redirect_to: "https://app.example.com/callback?error=access_denied&state=s" });
  }) as typeof fetch;
  const denied = new Response(null, { status: 302, headers: { location: "https://app.example.com/callback?error=access_denied" } });
  const answer = await throughAccountCompletion(http, completionOf, "deny", denied);
  assert.equal(answer.headers.get("location"), "https://app.example.com/callback?error=access_denied&state=s");
  assert.equal(sent[0]?.url, "http://localhost:3184/api/pdpp/par/complete");
  assert.equal(sent[0]?.origin, "http://localhost:3184");
  assert.deepEqual((sent[0]?.body as { results: unknown }).results, [{ source_id: "src", error: "access_denied" }]);
});
