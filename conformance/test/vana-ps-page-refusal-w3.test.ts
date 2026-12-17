// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// When the owner page Vana serves will not let the owner approve and says why, that refusal is Vana's answer to the
// request: the fixture reports it, with the page's own reason and URL, as neither a grant nor a denial.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaSelectionFixture } from "../src/vana-ps-families.ts";
import type { OwnerPage, PageDecision, PageOutcome } from "../src/vana-ps-page.ts";
import type { PageObservation } from "../src/vana-ps-page-read.ts";

// The text and address recorded from Account's page for a date-time window shorter than a millisecond
// (conformance run fan-1, apps/account review-model.ts invalid-window).
const REASON = "Choose valid dates: the start must be before the end.";
const PAGE_URL = "http://account.test/pdpp/authorize?client_id=music_recommendations&request_uri=urn%3Aexample%3A1";

const REVIEW = {
  requester: { client_id: "music_recommendations", display_name: "Music" },
  data: {
    access_mode: "continuous",
    streams: [{ name: "fixture_events", instance_ids: ["selection:0xowner"], fields: ["id"] }],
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

const config = (decision: PageDecision, notes: unknown[]): VanaFamilyConfig => {
  const page = {
    open: (): Promise<PageOutcome> =>
      Promise.resolve({
        kind: "review",
        // Account's answer to the pushed request, which the page keeps with its outcome.
        requested: { body: { request_uri: "urn:request:1" }, requestUri: "urn:request:1", status: 201 },
        review: {
          decide: () => Promise.resolve(decision),
          envelope: { review: REVIEW },
          html: "<main></main>",
          observed: OBSERVED,
          render: {} as never,
          record: { alert: null, controls: [], path: "page", seq: 1, session: "as_1" },
          session: "as_1",
        },
      }),
    note: (entry: unknown) => notes.push(entry),
    counts: () => ({ page: 0, fallback: 0 }),
  } as unknown as OwnerPage;
  return {
    baseUrl: "http://ps.test",
    clientId: "music_recommendations",
    otherClientId: "music_recommendations_other",
    redirectUri: "https://app.example.com/callback",
    ownerBootstrapToken: "boot-secret",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    sourceId: "https://registry.pdpp.dev/connectors/spotify",
    stream: { name: "top_artists", fields: ["id", "name"] },
    account: { origin: "http://account.test", sessionCookie: "account-session" },
    page,
  };
};

const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
  const request = new Request(input, init);
  if (request.url.endsWith("/pdpp/v1/owner/token")) {
    return Promise.resolve(Response.json({ access_token: "owner-bearer" }));
  }
  if (request.url === "http://ps.test/pdpp/v1/authorize") {
    return Promise.resolve(Response.json({ session_id: "as_1", expires_at: "x" }, { status: 201 }));
  }
  if (request.url === "http://account.test/api/pdpp-consent/as_1/review") {
    return Promise.resolve(Response.json({ review: REVIEW }));
  }
  return Promise.resolve(Response.json({ error: "not_found" }, { status: 404 }));
}) as typeof fetch;

async function approveOn(decision: PageDecision) {
  const fixture = await vanaSelectionFixture(config(decision, []), http, () => "selection:0xowner")();
  assert.ok(fixture);
  const staged = await fixture.submit([{ type: "https://pdpp.dev/data-access" }]);
  assert.ok(staged?.choose);
  const chosen = await staged.choose({ streams: [{ name: "fixture_events" }] });
  assert.ok(chosen && "review" in chosen);
  return await chosen.review.approve();
}

test("a page that disables Approve and shows its reason is reported as the page's refusal, not a grant or a denial", async () => {
  const decision = await approveOn({ kind: "owner-page-refused-approval", reason: REASON, url: PAGE_URL });
  assert.equal(decision?.outcome.status, 0);
  assert.deepEqual(decision?.outcome.ownerPageRefusal, { reason: REASON, url: PAGE_URL });
  assert.equal(decision?.outcome.errorCode, undefined);
  assert.equal(decision?.outcome.body, undefined);
});

test("a block with no reason from the page is not reported as the page's refusal", async () => {
  // Through Account there is no JSON owner route to take the decision instead, so the case is not run; it never reads as a refusal.
  await assert.rejects(approveOn({ kind: "blocked", reason: "the page's approve button was absent" }), /An owner decision the page carried to the app/u);
});
