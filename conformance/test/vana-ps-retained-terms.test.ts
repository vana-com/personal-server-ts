// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { retainedFromRecord, retainedTermsOf, servedApprovedTerms, vanaReviewTerms, withServedMembers } from "../src/vana-ps-families.ts";

const review = {
  review_digest: "digest-1",
  requester: { client_id: "app" },
  policy: { purpose_code: "https://pdpp.dev/purpose/personalization", purpose_description: "why", retention: { days: 30 } },
  data: {
    streams: [
      { name: "notes", fields: ["id", "title"], instance_ids: ["i1"], required_fields: ["id"] },
      { name: "moments", fields: ["id", "at"], instance_ids: ["i1"], required_fields: ["id"], time_constraint: { field: "at", type: "date", since: "2030-01-02" } },
    ],
  },
};

test("the served approved review is read only for the digest the approval carried", () => {
  assert.equal(servedApprovedTerms(review, "digest-2"), undefined);
  const terms = servedApprovedTerms(review, "digest-1");
  assert.equal(terms?.clientId, "app");
  assert.equal(terms?.purposeDescription, "why");
});

test("retained terms take the floor and window from the stored record and are admitted only for the approved digest", () => {
  const approved = servedApprovedTerms(review, "digest-1");
  assert.ok(approved);
  const stored = {
    review_digest: "digest-1",
    streams: [
      { name: "notes", required_fields: ["id", "stored-floor"] },
      { name: "moments", required_fields: ["id"], time_window: { type: "date", since: "2031-05-06" } },
    ],
  };
  const kept = retainedTermsOf(stored, "digest-1", approved) as { streams: Record<string, unknown>[]; clientId?: string };
  assert.deepEqual(kept.streams[0]?.required_fields, ["id", "stored-floor"]);
  assert.deepEqual(kept.streams[1]?.time_constraint, { field: "at", type: "date", since: "2031-05-06" });
  assert.equal(kept.clientId, "app");
  const other = retainedTermsOf({ ...stored, review_digest: "digest-9" }, "digest-1", approved) as { streams: unknown[]; clientId?: string };
  assert.deepEqual(other.streams, []);
  assert.equal(other.clientId, undefined);
});

test("retained terms carry the claims, requester display and display labels the record itself keeps, and never the review's copy", () => {
  const withClaims = {
    ...review,
    client_claims: { attributed_to: "Review Name", commitments: ["from the review"] },
    requester: { client_id: "app", display_name: "Review Name", display: { name: "Review Name" } },
  };
  const approved = servedApprovedTerms(withClaims, "digest-1");
  assert.ok(approved);
  const record = {
    review_digest: "digest-1",
    client_claims: { attributed_to: "Stored Name", commitments: ["stored promise"] },
    recipient_terms: { id: "urn:terms", version: "v1" },
    displayed: {
      client: { client_id: "app", display_name: "Stored Name", display: { name: "Stored Name", policy_uri: "https://a.example/p" } },
      display_values: [
        { id: "display.name", value: "Bibliotheque", language: "FR" },
        { id: "streams[notes].display.label", value: "Notes" },
      ],
    },
  };
  const kept = retainedTermsOf(record, "digest-1", approved) as Record<string, unknown>;
  assert.deepEqual(kept.clientClaims, ["stored promise"]);
  assert.equal(kept.claimAttribution, "Stored Name");
  assert.deepEqual(kept.clientDisplay, { name: "Stored Name", policy_uri: "https://a.example/p" });
  assert.deepEqual(kept.declarationLabel, { member: "display.name", language: "FR", text: "Bibliotheque" });
  assert.deepEqual(kept.recipientTerms, { id: "urn:terms", version: "v1" });
  // AS item 34: every display value the record kept, read from the record, not the review.
  assert.deepEqual(kept.declarationDisplayValues, [
    { member: "display.name", language: "FR", text: "Bibliotheque" },
    { member: "streams[notes].display.label", language: null, text: "Notes" },
  ]);
  // A record that keeps no claims and no display leaves them unobserved instead of reusing the review's.
  const bare = retainedTermsOf({ review_digest: "digest-1" }, "digest-1", approved) as Record<string, unknown>;
  assert.equal(bare.clientClaims, undefined);
  assert.equal(bare.clientDisplay, undefined);
  assert.equal(bare.declarationLabel, undefined);
  assert.equal(bare.declarationDisplayValues, undefined);
});

test("a stream the stored record keeps no floor for states none, never an empty one", () => {
  const approved = servedApprovedTerms(review, "digest-1");
  assert.ok(approved);
  const stored = { review_digest: "digest-1", streams: [{ name: "notes" }, { name: "moments", required_fields: [] }] };
  const kept = retainedTermsOf(stored, "digest-1", approved) as { streams: Record<string, unknown>[] };
  assert.equal(Object.hasOwn(kept.streams[0] ?? {}, "required_fields"), false);
  assert.deepEqual(kept.streams[1]?.required_fields, []);
});

test("an artifact takes the label and floor the served review states, and leaves out what that review does not state", () => {
  const fromPage = {
    accessMode: "continuous",
    earlierDeclarationLabels: [],
    declarationLabel: { member: "display.name", language: null, text: "page text" },
    streams: [{ name: "notes", fields: ["id"], instance_ids: [], required_fields: ["page-floor"] }],
  } as never;
  const served = {
    accessMode: "continuous",
    earlierDeclarationLabels: [],
    declarationLabel: { member: "display.name", language: "fr", text: "served text" },
    streams: [{ name: "notes", fields: ["id"], instance_ids: [], required_fields: ["served-floor"] }],
  } as never;
  const artifact = withServedMembers(fromPage, served) as unknown as { declarationLabel?: { language: string | null }; streams: { required_fields?: string[] }[] };
  assert.equal(artifact.declarationLabel?.language, "fr");
  const values = withServedMembers(
    { ...(fromPage as object), declarationDisplayValues: [{ member: "display.name", language: null, text: "page text" }] } as never,
    { ...(served as object), declarationDisplayValues: [{ member: "streams[notes].display.label", language: "fr", text: "Notes servies" }] } as never
  ) as unknown as { declarationDisplayValues?: unknown };
  assert.deepEqual(values.declarationDisplayValues, [{ member: "streams[notes].display.label", language: "fr", text: "Notes servies" }]);
  assert.equal((withServedMembers({ ...(fromPage as object), declarationDisplayValues: [] } as never, served) as unknown as { declarationDisplayValues?: unknown }).declarationDisplayValues, undefined);
  assert.deepEqual(artifact.streams[0]?.required_fields, ["served-floor"]);
  const bare = withServedMembers(fromPage, { ...(served as object), declarationLabel: undefined, streams: [{ name: "notes", fields: ["id"], instance_ids: [] }] } as never) as unknown as typeof artifact;
  assert.equal(bare.declarationLabel, undefined);
  assert.equal(Object.hasOwn(bare.streams[0] ?? {}, "required_fields"), false);
});

test("the review's terms carry every display value it chose, with its language (AS item 34)", () => {
  const terms = vanaReviewTerms({
    ...review,
    display_values: [
      { id: "display.name", value: "Biblioteca", language: "es" },
      { id: "streams[notes].display.label", value: "Notas", language: "es" },
    ],
  }) as unknown as { declarationDisplayValues?: unknown };
  assert.deepEqual(terms.declarationDisplayValues, [
    { member: "display.name", language: "es", text: "Biblioteca" },
    { member: "streams[notes].display.label", language: "es", text: "Notas" },
  ]);
});

test("a served plain-string display name binds which value and the exact string, with no language (Core 858, 1411)", () => {
  const plain = vanaReviewTerms({ ...review, display_values: [{ id: "display.name", value: "Spotify" }] });
  assert.deepEqual(plain.declarationLabel, { member: "display.name", language: null, text: "Spotify" });
  const mapped = vanaReviewTerms({ ...review, display_values: [{ id: "display.name", value: "Bibliotheque", language: "FR" }] });
  assert.deepEqual(mapped.declarationLabel, { member: "display.name", language: "FR", text: "Bibliotheque" });
  assert.equal(vanaReviewTerms({ ...review, display_values: [{ id: "display.name", value: "" }] }).declarationLabel, undefined);
});

test("the retained read is the consent record's alone: no record, or another digest's, is no read", async () => {
  const record = {
    review_digest: "digest-1",
    displayed: { display_values: [{ id: "display.name", language: "fr", value: "Nom stocké" }] },
    streams: [{ name: "notes" }],
  };
  const kept = await retainedFromRecord(() => Promise.resolve(record), review, "digest-1");
  assert.equal(kept?.declarationLabel?.text, "Nom stocké");
  assert.equal(Object.hasOwn(kept?.streams[0] ?? {}, "required_fields"), false);
  assert.equal(await retainedFromRecord(() => Promise.resolve(null), review, "digest-1"), null);
  assert.equal(await retainedFromRecord(() => Promise.resolve({ ...record, review_digest: "digest-9" }), review, "digest-1"), null);
});
