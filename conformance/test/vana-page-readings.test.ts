// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { type PageReading, readingDigest, readingSubject, recordedReading, semanticReviewOf } from "../src/vana-page-readings.ts";

const page = (name: string, handle: string, claim: string) =>
  `<section data-category="requester"><b>${name}</b></section>` +
  `<section data-category="data"><h2>Data requested</h2><p>Accounts: ${handle}</p><p>until 2027-12-11T22:01:53.855Z</p></section>` +
  `<section data-category="client-claims"><h2>${name} says:</h2><ul><li>${claim}</li></ul><p>Not enforced.</p></section>`;

const entry = (kind: PageReading["kind"], subject: string, reading: PageReading["reading"]): PageReading => ({
  kind,
  textSha256: readingDigest(kind, subject),
  reading,
  reader: "separate reader",
  readAt: "2026-12-11T23:00:00Z",
  quoted: [],
  reasoning: "test",
});

test("a section's subject masks the values that change between runs, and nothing else", () => {
  const a = readingSubject("data-container", page("Fixture Reader", "selection:0xabcdef0123456789", "A promise."), "Fixture Reader");
  const b = readingSubject("data-container", page("music_recommendations", "selection:0x1111111111111111", "A promise."), "music_recommendations");
  assert.equal(a, b);
  assert.notEqual(a, readingSubject("data-container", page("Fixture Reader", "selection:0xabcdef0123456789", "A promise.").replace("Data requested", "Everything"), "Fixture Reader"));
  assert.equal(readingSubject("claim-register", "<section data-category=\"data\">x</section>"), undefined);
});

test("a recorded reading is found only for the exact section text, and a self-disagreeing record finds none", () => {
  const html = page("Fixture Reader", "selection:0xabcdef0123456789", "A promise.");
  const subject = readingSubject("claim-register", html, "Fixture Reader") as string;
  const readings = [entry("claim-register", subject, "separate")];
  assert.equal(recordedReading("claim-register", subject, readings), "separate");
  assert.equal(recordedReading("claim-register", `${subject}!`, readings), null);
  assert.equal(recordedReading("claim-register", subject, [...readings, entry("claim-register", subject, "enforcement")]), null);
  assert.equal(recordedReading("data-container", subject, readings), null);
  assert.deepEqual(semanticReviewOf(html, "Fixture Reader", readings), { claimRegister: "separate" });
  assert.equal(semanticReviewOf(html.replace("A promise.", "Another."), "Fixture Reader", readings), undefined);
});

test("a policy-register reading is looked up on the policy section alone (Core 1069)", () => {
  const html = `${page("Fixture Reader", "selection:0xabcdef0123456789", "A promise.")}<section data-category="policy"><h2>Policy</h2><p>Purpose: personalization</p></section>`;
  const subject = readingSubject("policy-register", html, "Fixture Reader") as string;
  assert.match(subject, /\npolicy: Policy Purpose: personalization$/u);
  const readings = [entry("policy-register", subject, "separate")];
  assert.deepEqual(semanticReviewOf(html, "Fixture Reader", readings), { policyRegister: "separate" });
  assert.equal(semanticReviewOf(html.replace("personalization", "analytics"), "Fixture Reader", readings), undefined);
  assert.equal(readingSubject("policy-register", page("Fixture Reader", "0x1", "A promise.")), undefined);
});
