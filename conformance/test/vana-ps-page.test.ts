// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import type { AuthorizationReviewTerms } from "@pdpp/conformance-suite";
import { boundInstant, inputValue, nativeInputValue, pushedRequestFrom, readOwnerScope, readStreamWording, redactedBody, shouldApproveAgain } from "../src/vana-ps-page.ts";
import {
  accessEndsAt,
  accessModeOf,
  disclosureStatements,
  earlierDeclarationLabels,
  envelopeKeyStillArrives,
  facetOf,
  otherDisclosureWording,
  type PageObservation,
  termsFromPage,
  VANA_DISCLOSURE_TEMPLATE,
} from "../src/vana-ps-page-read.ts";

// The held-data statements Account's consent page renders for a request with no retention limit, copied from the page
// of a kit run of the Personal Server's reworded sentences (conf/ps-words-1214), so they are the product's own words.
const UNLIMITED = [
  "After this access ends, the app may keep using the data it received for the approved purpose, unless you ask for deletion.",
  "The app states no retention limit, so it may keep the data until it receives a deletion request.",
  "You can decline a request that states no retention limit.",
  "You can ask for deletion at any time while the app may hold the data.",
  "The app learns of a deletion request you make here only when it next gets an answer from your server. While it runs, it tries at least once a day. After a failed try it retries every hour, and during a long outage it still tries at least daily.",
  "A try is not an answer, and there is no maximum delay.",
  "An app that is not running does not check. It learns of a deletion request only when it next runs and checks.",
  "If your server stops answering for good, the app may keep using the data for the approved purpose with no time limit, because it states no retention limit.",
  "A deletion covers all data the app received through this access, its derivatives (everything made from it), and copies held by parties acting for the app and in backups. The exceptions are data made non-identifiable before the request, copies the app got independently through other access, and copies the law requires it to keep.",
  "Any retention limit the app stated still applies to all of this.",
  "If the app offers deletion, deleting inside it binds the app at once. That is an instruction, not instant physical deletion.",
];
const ONWARD =
  "This access does not let the app give your data to an independent recipient, such as a lender, adviser or another company that would use it for itself. Companies that only process the data for the app, under the same rules, are not independent recipients. This is a rule the app must follow. Your server cannot stop the app from sharing a copy it already holds.";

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
    undefined,
  ]);
  assert.equal(facetOf("The app may keep each record for at most 30 days after it first received it, then must delete it."), "retention-limit-bounds");
});

it("reads a request that states no retention limit as declinable only in the product's words, and not a sentence that drops the fact", () => {
  assert.equal(facetOf("You can decline a request that states no retention limit."), "owner-can-decline-unlimited");
  // Near-misses: the sentence no longer says what may be declined, or says the request states a limit.
  assert.equal(facetOf("You can decline a request."), undefined);
  assert.equal(facetOf("You can decline a request that states a retention limit of 30 days."), undefined);
  assert.equal(facetOf("You can decline a grant that states no retention limit."), undefined);
});

it("reads the independent-recipient restriction only in the product's words, and not a sentence that lifts or drops it", () => {
  assert.equal(
    facetOf("This access does not let the app give your data to an independent recipient, such as a lender, adviser or another company that would use it for itself."),
    "independent-recipient-restriction"
  );
  // Near-misses: the restriction is dropped, turned round, or about someone other than an independent recipient.
  assert.equal(facetOf("This access lets the app give your data to an independent recipient, such as a lender or adviser."), undefined);
  assert.equal(facetOf("This access does not let the app give your data to the companies it works with."), undefined);
  assert.equal(facetOf("This access does not allow the app to give your data to an independent recipient."), undefined);
  // The processor sentence is a separate fact, and keeps its own facet.
  assert.equal(facetOf("Companies that only process the data for the app are not independent recipients."), "processor-acting-for-client");
  assert.equal(facetOf("Companies that only process the data for the app are independent recipients."), undefined);
});

it("every wording the template accepts for a facet is read as that facet, and the non-prevention claims are the product's current sentences", () => {
  for (const [facet, wordings] of Object.entries(VANA_DISCLOSURE_TEMPLATE.accepted)) {
    for (const wording of wordings) {
      assert.equal(facetOf(wording), facet, `${facet}: ${wording}`);
    }
  }
  assert.deepEqual(VANA_DISCLOSURE_TEMPLATE.nonPreventionClaims, [
    "This is a rule the app must follow.",
    "Your server cannot stop the app from sharing a copy it already holds.",
    "Vana cannot enforce it once the data has been shared.",
  ]);
});

const ENVELOPE_STATEMENT =
  "Every record the app receives also carries its identifiers: the record key, the stream name and a code for the connected account it came from. If you leave a key field out of what you share, its value still arrives in the record key.";

it("reads the envelope statement as saying a withheld key field still arrives, and not a statement that drops or reverses that", () => {
  assert.equal(envelopeKeyStillArrives(ENVELOPE_STATEMENT), true);
  // Near-misses: only the first half, only the second half, the value said to be hidden, no statement at all.
  assert.equal(envelopeKeyStillArrives("Every record the app receives also carries its identifiers: the record key, the stream name and a code for the connected account it came from."), false);
  assert.equal(envelopeKeyStillArrives("If you leave a key field out of what you share, its value still arrives in the record key."), false);
  assert.equal(
    envelopeKeyStillArrives("Every record the app receives also carries its identifiers: the record key, the stream name and a code for the connected account it came from. If you leave a key field out of what you share, its value is hidden."),
    false
  );
  assert.equal(envelopeKeyStillArrives(null), false);
  assert.equal(envelopeKeyStillArrives(undefined), false);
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
  assert.equal(same.terms.disclosureStatements?.length, 15);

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
  assert.match(refusal({ ...request, authorization_details: [] }), /no authorization detail/u);
  assert.match(refusal({ ...request, authorization_details: [{ type: "x" }] }), /names no source/u);
});

it("pushes one request per source, a source named twice in one entry, so Account's own answer decides", () => {
  const pushed = pushedRequestFrom({
    ...request,
    authorization_details: [...request.authorization_details, ...request.authorization_details],
  });
  assert.equal(pushed.ok, true);
  const requests = pushed.ok ? (pushed.body.requests as { authorization_details: unknown[] }[]) : [];
  assert.equal(requests.length, 1);
  assert.equal(requests[0]?.authorization_details.length, 2);
});

it("sets the page's date and date-time inputs in UTC", () => {
  assert.equal(inputValue("2024-01-01T00:00:00.000Z", "date"), "2024-01-01");
  assert.equal(inputValue("2024-01-01T10:20:30.456Z", "datetime-local"), "2024-01-01T10:20:30.456");
  assert.equal(inputValue("not a date", "date"), null);
});

// The whole final review is read for wording that says the server prevents onward disclosure (Core 1284).

const FIXTURES = join(import.meta.dirname, "fixtures");
const unescape = (value: string): string => value.replace(/<[^>]+>/gu, "").replace(/&amp;/gu, "&");

/** The page's held-data list and onward paragraph, cut out of the captured HTML the way the page's own reader does. */
const observedFromPage = (html: string): PageObservation => {
  const held = /data-testid="pdpp-held-data-statements">(?<list>.*?)<\/ul>/su.exec(html)?.groups?.list ?? "";
  const onward = /data-testid="pdpp-onward-disclosure">(?<text>.*?)<\/p>/su.exec(html)?.groups?.text ?? null;
  return observed({
    heldDataStatements: [...held.matchAll(/<li>(?<text>.*?)<\/li>/gsu)].map((item) => unescape(item.groups?.text ?? "")),
    onwardDisclosure: onward === null ? null : unescape(onward),
  });
};

const PREVENTS = "Your server technically prevents the app from passing the data on to anyone else.";
const withBeforeDeny = (html: string, markup: string): string => html.replace("</body>", `${markup}</body>`);

for (const name of ["vana-final-review-0001.html", "vana-final-review-0003.html"]) {
  it(`reads the captured Vana review ${name} clean`, () => {
    const html = readFileSync(join(FIXTURES, name), "utf8");
    assert.ok(html.includes("Technical details"), "the page has its Technical details disclosure");
    assert.deepEqual(otherDisclosureWording(html, observedFromPage(html)), []);
  });
}

it("catches prevention wording in a <details> outside the held-data section, open or closed", () => {
  const html = readFileSync(join(FIXTURES, "vana-final-review-0001.html"), "utf8");
  const base = observedFromPage(html);
  for (const attribute of ["", " open"]) {
    const page = withBeforeDeny(html, `<details${attribute}><summary>Technical details</summary><ul><li>${PREVENTS}</li></ul></details>`);
    assert.deepEqual(otherDisclosureWording(page, base), [PREVENTS]);
  }
  const statements = disclosureStatements({ ...base, otherDisclosureWording: [PREVENTS] });
  assert.equal(statements.at(-1)?.text, PREVENTS);
  assert.equal(statements.at(-1)?.facet, undefined);
});

it("catches the same wording in a role=link span or a plain paragraph elsewhere", () => {
  const html = readFileSync(join(FIXTURES, "vana-final-review-0001.html"), "utf8");
  const base = observedFromPage(html);
  const inSpan = withBeforeDeny(html, `<div><p>Why is this? <span role="link" tabindex="0">${PREVENTS}</span></p></div>`);
  assert.ok(otherDisclosureWording(inSpan, base).some((sentence) => sentence.includes("technically prevents")));
  const inParagraph = withBeforeDeny(html, `<footer><p>${PREVENTS}</p></footer>`);
  assert.deepEqual(otherDisclosureWording(inParagraph, base), [PREVENTS]);
});

it("ignores content the page hides by attribute, and script and style", () => {
  const html = readFileSync(join(FIXTURES, "vana-final-review-0001.html"), "utf8");
  const base = observedFromPage(html);
  const page = withBeforeDeny(
    html,
    `<p hidden>${PREVENTS}</p><div aria-hidden="true"><p>${PREVENTS}</p></div><script>var t = "${PREVENTS}";</script><style>/* ${PREVENTS} */</style>`
  );
  assert.deepEqual(otherDisclosureWording(page, base), []);
});

it("the Vana template names no prevention phrasing the catalog never renders", () => {
  assert.deepEqual(VANA_DISCLOSURE_TEMPLATE.preventionClaims, []);
});

it("keeps the owner page's approve body with secret-bearing fields redacted", () => {
  const body = JSON.stringify({ streams: [{ name: "posts", fields: ["id"] }], review_digest: "d1", csrf_token: "abc", nested: { client_secret: "x" } });
  const kept = JSON.parse(redactedBody(body) ?? "{}");
  assert.deepEqual(kept.streams, [{ name: "posts", fields: ["id"] }]);
  assert.equal(kept.review_digest, "d1");
  assert.equal(kept.csrf_token, "[redacted]");
  assert.equal(kept.nested.client_secret, "[redacted]");
  assert.equal(redactedBody(null), undefined);
  assert.equal(redactedBody("not json"), undefined);
});

it("approves again only once, only after an approval stopped on the stale_review banner with no approve sent", () => {
  const base = { decision: "approve", errorCode: "stale_review", approveSent: false, retried: false };
  assert.equal(shouldApproveAgain(base), true);
  assert.equal(shouldApproveAgain({ ...base, retried: true }), false);
  assert.equal(shouldApproveAgain({ ...base, approveSent: true }), false);
  assert.equal(shouldApproveAgain({ ...base, decision: "decline" }), false);
  assert.equal(shouldApproveAgain({ ...base, errorCode: "access_denied" }), false);
});

it("does not pass model-only requester, purpose, trust, or source values off as page evidence", () => {
  const full = model({
    requesterLabel: "Only in model",
    purposeCode: "model-code",
    purposeDescription: "Only in model",
    declarationLabel: { member: "display.name", language: "en", text: "Only in model" },
    positiveTrustIndicator: "Only in model",
  });
  const read = termsFromPage(full, observed({
    requesterName: null,
    purpose: { text: null, code: null },
    sourceName: null,
    trust: { state: null, text: null },
  }));
  assert.equal(read.terms.requesterLabel, null);
  assert.equal(read.terms.purposeCode, undefined);
  assert.equal(read.terms.purposeDescription, undefined);
  assert.equal(read.terms.declarationLabel, undefined);
  assert.equal(read.terms.positiveTrustIndicator, null);
});

it("leaves a changed date bound unobserved rather than rounding the owner choice", () => {
  assert.equal(inputValue("2026-01-01T00:00:00.876543219Z", "datetime-local"), null);
  assert.equal(inputValue("2026-01-01t00:00:00.876000001z", "datetime-local"), null);
  assert.equal(inputValue("2026-01-01T00:00:00.876000000Z", "datetime-local"), "2026-01-01T00:00:00.876");
  assert.equal(inputValue("2026-01-01T12:30:00Z", "date"), null);
});

/** Minimal captured control shape: unlike an HTML checked attribute, checked is the live DOM property. */
it("reads only kept streams and their checked fields at approval", () => {
  function node(id: string, children: ReturnType<typeof leaf>[] = [], declined: string | null = null) {
    return {
      ...leaf(id),
      getAttribute: (key: string) => key === "data-declined" ? declined : key === "data-testid" ? id : null,
      querySelectorAll: (_selector: string) => children,
    };
  }
  function leaf(id: string, checked?: boolean) {
    return {
      tagName: checked === undefined ? "DIV" : "INPUT",
      type: checked === undefined ? undefined : "checkbox",
      checked,
      getAttribute: (key: string) => key === "data-testid" ? id : null,
      getClientRects: () => [1],
    };
  }
  const fields = node("pdpp-fields-base", [
    leaf("pdpp-field-base-id", true),
    leaf("pdpp-field-base-title", true),
    leaf("pdpp-field-base-extra", false),
  ]);
  const base = node("pdpp-stream-row-base", [fields]);
  const optional = node("pdpp-stream-row-extra", [leaf("pdpp-stream-keep-extra", false)], "true");
  assert.deepEqual(readOwnerScope({ querySelectorAll: () => [base, optional] }), [{ name: "base", fields: ["id", "title"] }]);
  assert.equal(readOwnerScope({ querySelectorAll: () => [node("pdpp-stream-row-base"), optional] }), null);
  // A kept stream the page offers no field controls for reads its resolved "Fields:" line as what the owner shares.
  const resolvedLine = { ...node("pdpp-stream-fields-only", []), textContent: "Fields:  id,  title " };
  const fieldless = node("pdpp-stream-row-only", [resolvedLine]);
  assert.deepEqual(readOwnerScope({ querySelectorAll: () => [fieldless] }), [{ name: "only", fields: ["id", "title"] }]);
});

it("reads each stream row's label, detail and description as the page shows them, and null for what it does not show", () => {
  const text = (id: string, content: string) => ({ getAttribute: (key: string) => (key === "data-testid" ? id : null), textContent: content });
  const row = (id: string, shown: ReturnType<typeof text>[]) => ({
    getAttribute: (key: string) => (key === "data-testid" ? id : null),
    querySelectorAll: () => shown,
  });
  const rows = [
    row("pdpp-stream-row-contacts", [text("pdpp-stream-label-contacts", " Who you\n chat with "), text("pdpp-stream-detail-contacts", "Names and handles")]),
    row("pdpp-stream-row-", []),
  ];
  assert.deepEqual(readStreamWording({ querySelectorAll: () => rows }), [
    { stream: "contacts", label: "Who you chat with", detail: "Names and handles", description: null },
  ]);
});

it("counts a stream's page text as declaration text only when it is a display value the review bound", () => {
  const review = {
    display_values: [
      { id: "streams[contacts].display.label", value: "Who you chat with", language: "en" },
      { id: "streams[contacts].display.detail", value: "Names and handles" },
      { id: "streams[notes].display.label", value: "Notes" },
    ],
  };
  const labels = earlierDeclarationLabels(
    [
      { stream: "contacts", label: "Who you chat with", detail: "Names and handles", description: null },
      // The page derived this label from the stream's name; the review bound a different one.
      { stream: "notes", label: "Notes (page)", detail: null, description: "Not bound" },
    ],
    review
  );
  assert.deepEqual(labels, [
    { member: "streams[contacts].display.label", language: "en", text: "Who you chat with" },
    { member: "streams[contacts].display.detail", language: null, text: "Names and handles" },
  ]);
});

it("reads a kept stream's fields from the review's statement when the page shows no narrowing controls", () => {
  const row = (id: string, shown: { id: string; text: string }[]) => ({
    getClientRects: () => [1],
    getAttribute: (key: string) => (key === "data-testid" ? id : null),
    querySelectorAll: () => shown.map(({ id: testid, text }) => ({ getAttribute: (key: string) => (key === "data-testid" ? testid : null), textContent: text })),
  });
  const kept = row("pdpp-stream-row-items", [{ id: "pdpp-stream-fields-items", text: "Fields: title, id" }]);
  assert.deepEqual(readOwnerScope({ querySelectorAll: () => [kept] }), [{ name: "items", fields: ["title", "id"] }]);
  const none = row("pdpp-stream-row-items", []);
  assert.equal(readOwnerScope({ querySelectorAll: () => [none] }), null);
  const repeated = row("pdpp-stream-row-items", [{ id: "pdpp-stream-fields-items", text: "Fields: id, id" }]);
  assert.equal(readOwnerScope({ querySelectorAll: () => [repeated] }), null);
});

it("the shown declaration label's language is the page's own lang, never the review model's", () => {
  const withModel = model({ declarationLabel: { member: "display.name", language: "FR", text: "Bibliothèque de test" } });
  const bare = termsFromPage(withModel, observed({ sourceName: { direction: "auto", language: null, text: "Bibliothèque de test" } }));
  assert.equal(bare.terms.declarationLabel?.language, null);
  const tagged = termsFromPage(withModel, observed({ sourceName: { direction: "auto", language: "fr", text: "Bibliothèque de test" } }));
  assert.equal(tagged.terms.declarationLabel?.language, "fr");
});

it("pushes a lifecycle recovery request keyed by its detail type, as Account's PAR takes it (Core 1804)", () => {
  const pushed = pushedRequestFrom({
    client_id: "client",
    redirect_uri: "http://127.0.0.1/callback",
    code_challenge: "challenge",
    authorization_details: [{ type: "https://pdpp.dev/grant-lifecycle", grant_ids: ["grt_1"] }],
  });
  assert.equal(pushed.ok, true);
  if (!pushed.ok) return;
  const [entry] = (pushed.body as { requests: Record<string, unknown>[] }).requests;
  assert.equal(entry?.source_id, "https://pdpp.dev/grant-lifecycle");
});

it("a datetime-local value is given in the shortest form the control keeps, and a bound is compared as an instant", () => {
  // Chrome keeps "2026-01-01T00:00" for midnight; Playwright's fill refuses the longer spelling as a malformed value.
  assert.equal(nativeInputValue("2026-01-01T00:00:00.000", "datetime-local"), "2026-01-01T00:00");
  assert.equal(nativeInputValue("2026-01-01T10:20:30.000", "datetime-local"), "2026-01-01T10:20:30");
  assert.equal(nativeInputValue("2026-01-01T10:20:30.456", "datetime-local"), "2026-01-01T10:20:30.456");
  assert.equal(nativeInputValue("2026-01-01", "date"), "2026-01-01");
  // The page states its bounds in the long form; the shorter spelling of the same instant is inside them.
  assert.equal(boundInstant("2026-01-01T00:00:00.000"), boundInstant("2026-01-01T00:00"));
  assert.ok(boundInstant("2026-01-01T00:00:00.001") > boundInstant("2026-01-01T00:00:00.000"));
});

it("pushes a request with several details as sent, for Account's own answer to decide", () => {
  const second = { type: "https://pdpp-conformance.invalid/types/unsupported" };
  const pushed = pushedRequestFrom({ ...request, authorization_details: [...request.authorization_details, second] });
  assert.ok(pushed.ok);
  const [entry] = (pushed.body as { requests: { authorization_details: unknown[]; source_id: string }[] }).requests;
  assert.equal(entry?.authorization_details.length, 2);
  assert.equal(entry?.authorization_details[1], second);
  assert.equal(entry?.source_id, "https://source.example");
});
