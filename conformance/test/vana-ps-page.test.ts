// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import type { AuthorizationReviewTerms } from "@pdpp/conformance-suite";
import { inputValue, pushedRequestFrom, ReviewAnswers } from "../src/vana-ps-page.ts";
import {
  accessEndsAt,
  accessModeOf,
  disclosureStatements,
  facetOf,
  type PageObservation,
  termsFromPage,
} from "../src/vana-ps-page-read.ts";

// The held-data statements Account's consent page rendered for a request with no retention limit, copied from the
// page (conformance run of 2026-12-09, Account 5da5d7af86).
const UNLIMITED = [
  "After this access ends, the app may keep using the data it received for the approved purpose, unless you ask for deletion.",
  "The app states no retention limit, so it may keep the data until it receives a deletion request.",
  "You can decline a grant that states no retention limit.",
  "You can ask for deletion at any time while the app may hold the data.",
  "The app learns of a deletion request you make here only when it next gets an answer from your server. It tries at least once a day while it runs, retries hourly after a failed try, and at least daily during a long outage.",
  "A try is not an answer, and there is no maximum delivery delay.",
  "An app that is not running does not check, and learns of a deletion request only when it next runs and checks.",
  "If your server stops answering for good, the app may keep using the data for the approved purpose with no time limit, because it states no retention limit.",
  "A deletion covers all data the app received under this grant, everything derived from it, and copies held by parties acting for the app and in backups, except learned model parameters, data made non-identifiable before the request, copies the app acquired independently under another grant, and copies the law requires it to keep.",
  "The app's stated retention limit, if any, bounds all of this.",
  "If the app offers deletion, choosing it inside the app binds the app at once as an instruction, but it is not instant physical deletion.",
];
const ONWARD =
  "This access does not allow the app to give your data to an independent recipient, such as a lender, adviser or another company that would use it for itself. Parties that only process the data for the app, bound by the same duties, are not independent recipients. This is a duty of the app; your server cannot technically prevent onward disclosure of a copy the app already holds.";

const observed = (overrides: Partial<PageObservation> = {}): PageObservation => ({
  accessMode: "Ongoing access until it ends on the date shown, unless you revoke it sooner",
  accessEnds: "2027-12-09T03:39:14.693Z",
  firstViewHeldDataLine: "The app may keep copies after access ends. See the details for its retention and sharing terms.",
  heldDataStatements: UNLIMITED,
  language: "en",
  onwardDisclosure: ONWARD,
  purpose: { code: "https://pdpp.dev/purpose/personalization", text: "Tailoring the application experience to the user." },
  requesterName: "Music Recommendations",
  sourceName: null,
  timeExplanations: {},
  trust: { state: "unverified", text: "Unverified app" },
  ...overrides,
});

it("reads the facet each rendered statement states, and none for a sentence that states no duty", () => {
  const facets = disclosureStatements(observed()).map(({ facet }) => facet);
  assert.deepEqual(facets, [
    "keep-use-for-purpose",
    "no-retention-limit",
    "owner-can-decline-unlimited",
    "deletion-any-time",
    "learns-on-answer",
    "attempt-not-answer",
    "not-running-does-not-check",
    "outage-keeps-indefinitely",
    "erasure-scope",
    undefined,
    "offered-deletion-instruction",
    "independent-recipient-restriction",
    "processor-acting-for-client",
    undefined,
  ]);
  assert.equal(facetOf("The app may keep each record for at most 30 days after it first received it, then must delete it."), "retention-limit-bounds");
});

it("a page with the held-data section removed states no held-data facet", () => {
  const stripped = disclosureStatements(observed({ heldDataStatements: [], onwardDisclosure: null }));
  assert.deepEqual(stripped, []);
});

it("reads the access mode and the end of access from the page's own words", () => {
  assert.equal(accessModeOf("Ongoing access until it ends on the date shown, unless you revoke it sooner"), "continuous");
  assert.equal(accessModeOf("One-time access"), "single_use");
  assert.equal(accessModeOf("Access of some other kind"), null);
  assert.equal(accessModeOf(null), null);
  assert.equal(accessEndsAt("2027-12-09T03:39:14.693Z"), "2027-12-09T03:39:14.693Z");
  assert.equal(accessEndsAt(null), null);
});

const model = (overrides: Partial<AuthorizationReviewTerms> = {}): AuthorizationReviewTerms => ({
  accessMode: "continuous",
  earlierDeclarationLabels: [],
  expiresAt: "2027-12-09T03:39:14.693Z",
  purposeDescription: "Tailoring the application experience to the user.",
  requesterLabel: "Music Recommendations",
  streams: [],
  ...overrides,
});

it("lays what the page shows over the review model and names every difference", () => {
  const same = termsFromPage(model(), observed());
  assert.deepEqual(same.differences, []);
  assert.equal(same.terms.positiveTrustIndicator, null);
  assert.equal(same.terms.purposeCode, "https://pdpp.dev/purpose/personalization");
  assert.equal(same.terms.timeExplanation, null);
  assert.equal(same.terms.timeExplanationLanguage, "en");
  assert.equal(same.terms.disclosureStatements?.length, 14);

  const differs = termsFromPage(
    model({ accessMode: "single_use", requesterLabel: "Other" }),
    observed({ accessEnds: "2027-01-01T00:00:00.000Z" })
  );
  assert.equal(differs.differences.length, 3);
  assert.equal(differs.terms.accessMode, "continuous");
  assert.equal(differs.terms.requesterLabel, "Music Recommendations");
});

it("a verified trust badge is a positive indicator and an unverified one is not", () => {
  assert.equal(
    termsFromPage(model(), observed({ trust: { state: "verified-domain", text: "Verified domain example.com" } })).terms
      .positiveTrustIndicator,
    "Verified domain example.com"
  );
  assert.equal(termsFromPage(model(), observed()).terms.positiveTrustIndicator, null);
});

it("reports the declaration label the page shows, with language null when the name has no lang", () => {
  const marked = termsFromPage(
    model(),
    observed({ sourceName: { direction: "auto", language: "fr", text: "Bibliothèque de test" } })
  );
  assert.deepEqual(marked.terms.declarationLabel, {
    member: "display.name",
    language: "fr",
    text: "Bibliothèque de test",
  });
  // A name the page shows without a `lang` is still the label shown; the language is not claimed.
  assert.deepEqual(
    termsFromPage(model(), observed({ sourceName: { direction: "auto", language: null, text: "Library" } })).terms
      .declarationLabel,
    { member: "display.name", language: null, text: "Library" }
  );
  assert.equal(termsFromPage(model(), observed()).terms.declarationLabel, undefined);
});

const request = {
  client_id: "music_recommendations",
  redirect_uri: "https://app.example.com/callback",
  state: "s1",
  code_challenge: "c".repeat(43),
  code_challenge_method: "S256",
  client_display: { name: "Music" },
  ui_locales: "es-MX fr",
  authorization_details: [{ type: "https://pdpp.dev/data-access", source: { id: "https://source.example" } }],
};

it("pushes a request Account takes, one source with its own PKCE challenge, and keeps the client's display and locales", () => {
  const pushed = pushedRequestFrom(request);
  assert.ok(pushed.ok);
  assert.deepEqual(pushed.body, {
    client_id: "music_recommendations",
    redirect_uri: "https://app.example.com/callback",
    state: "s1",
    client_display: { name: "Music" },
    ui_locales: "es-MX fr",
    requests: [
      {
        source_id: "https://source.example",
        code_challenge: "c".repeat(43),
        code_challenge_method: "S256",
        authorization_details: request.authorization_details,
      },
    ],
  });
});

it("names why a request cannot be pushed to Account, so it takes the JSON route", () => {
  const refusal = (parameters: Record<string, unknown>) => {
    const pushed = pushedRequestFrom(parameters);
    assert.equal(pushed.ok, false);
    return pushed.ok ? "" : pushed.reason;
  };
  assert.match(refusal({ ...request, code_challenge: undefined }), /PKCE challenge/u);
  assert.match(refusal({ ...request, redirect_uri: undefined }), /redirect_uri/u);
  assert.match(
    refusal({ ...request, authorization_details: [...request.authorization_details, ...request.authorization_details] }),
    /exactly one authorization detail/u
  );
  assert.match(refusal({ ...request, authorization_details: [{ type: "x" }] }), /names no source/u);
});

it("sets the page's date and date-time inputs in UTC", () => {
  assert.equal(inputValue("2024-01-01T00:00:00.000Z", "date"), "2024-01-01");
  assert.equal(inputValue("2024-01-01T10:20:30.456Z", "datetime-local"), "2024-01-01T10:20:30.456");
  assert.equal(inputValue("not a date", "date"), null);
});

const answer = (status: number, body = "{}") => ({
  body,
  status,
  method: "GET",
  url: "https://account.example/api/pdpp-consent/s1/review",
});

it("credits no refusal when no review was fetched after the owner's choice", () => {
  const reviews = new ReviewAnswers();
  reviews.settle(reviews.sent(), answer(403));
  // The earlier 403 is stale: the choice sent no review fetch after it.
  assert.equal(reviews.refusal(reviews.fetches), undefined);
});

it("credits no earlier refusal when the latest review fetch succeeded", () => {
  const reviews = new ReviewAnswers();
  reviews.settle(reviews.sent(), answer(403));
  reviews.settle(reviews.sent(), answer(200));
  assert.equal(reviews.refusal(), undefined);
});

it("keeps the highest-sequence answer when bodies settle out of order", () => {
  const reviews = new ReviewAnswers();
  const first = reviews.sent();
  const second = reviews.sent();
  reviews.settle(second, answer(200));
  assert.equal(reviews.settled, false, "the first body is still unread");
  assert.equal(reviews.refusal(), undefined);
  reviews.settle(first, answer(403));
  assert.equal(reviews.settled, true);
  assert.equal(reviews.refusal(), undefined, "the later 200 is the latest answer, the late 403 is not");
});

it("credits the refusal of a review fetched after the choice", () => {
  const reviews = new ReviewAnswers();
  reviews.settle(reviews.sent(), answer(200));
  const before = reviews.fetches;
  reviews.settle(reviews.sent(), answer(422, '{"error":"x"}'));
  assert.equal(reviews.refusal(before)?.status, 422);
});

it("treats a 5xx review answer as no refusal", () => {
  const reviews = new ReviewAnswers();
  reviews.settle(reviews.sent(), answer(503));
  assert.equal(reviews.refusal(), undefined);
});
