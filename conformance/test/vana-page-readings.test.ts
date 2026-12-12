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

test("a whole-page kind reads the page's masked visible text, and a changed page finds no reading", async () => {
  const { pageReadingOf } = await import("../src/vana-page-readings.ts");
  const html = (grant: string, at: string, warning: string) =>
    `<main><h1>Before you decommission</h1><p>Grant ${grant} ended ${at}: delete pending.</p><p>${warning}</p></main>`;
  const page = html("grt_0a1b", "2026-12-11T05:00:00.000Z", "No app has received this delete yet.");
  const subject = readingSubject("decommission-delete-warning", page) as string;
  assert.equal(subject, "page: Before you decommission Grant {grant} ended {time}: delete pending. No app has received this delete yet.");
  assert.equal(readingSubject("decommission-delete-warning", html("grt_ffff", "2026-12-12T01:02:03Z", "No app has received this delete yet.")), subject);
  const readings = [entry("decommission-delete-warning", subject, "warned")];
  assert.equal(pageReadingOf("decommission-delete-warning", page, null, readings), "warned");
  assert.equal(pageReadingOf("decommission-delete-warning", html("grt_0a1b", "2026-12-11T05:00:00.000Z", ""), null, readings), null);
  assert.equal(pageReadingOf("history-unavailable-notice", page, null, readings), null);
  const named = [entry("declaration-text-beyond-name", readingSubject("declaration-text-beyond-name", page) as string, "name-only")];
  assert.equal(pageReadingOf("declaration-text-beyond-name", page, null, named), "name-only");
  assert.equal(pageReadingOf("history-unavailable-notice", "<main> </main>", null, readings), null);
  assert.equal(semanticReviewOf(page, null, readings), undefined);
  // AS-34c reads this kind from the review's semantic reading; a changed page finds none and the record stays Not run.
  assert.deepEqual(semanticReviewOf(page, null, named), { declarationText: "name-only" });
  assert.equal(semanticReviewOf(page.replace("pending", "queued"), null, named), undefined);
  const separated = [entry("identity-policy-claims", readingSubject("identity-policy-claims", page) as string, "distinct")];
  assert.deepEqual(semanticReviewOf(page, null, separated), { identityPolicyClaims: "distinct" });
});

test("a recorded reading with a value outside its kind is ignored", async () => {
  const { readPageReadings } = await import("../src/vana-page-readings.ts");
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { pathToFileURL } = await import("node:url");
  const file = join(mkdtempSync(join(tmpdir(), "page-readings-")), "readings.json");
  const row = (kind: string, reading: string) => ({ kind, textSha256: "x", reading, reader: "r", readAt: "t", quoted: [], reasoning: "" });
  writeFileSync(file, JSON.stringify({ entries: [row("history-unavailable-notice", "complete"), row("history-unavailable-notice", "separate"), row("unknown-kind", "shown")] }));
  assert.deepEqual(readPageReadings(pathToFileURL(file)).map((found) => `${found.kind}:${found.reading}`), ["history-unavailable-notice:complete"]);
});

test("a recipient reading and a page reading are both kept in the one semanticReview", async () => {
  const { withRecipientReading } = await import("../src/vana-page-readings.ts");
  const recipient = { preventionPromised: false, restrictionShown: true };
  assert.deepEqual(withRecipientReading({ claimRegister: "separate" }, recipient), { claimRegister: "separate", independentRecipient: recipient });
  assert.deepEqual(withRecipientReading(undefined, recipient), { independentRecipient: recipient });
  assert.deepEqual(withRecipientReading({ dataContainer: "distinct" }, undefined), { dataContainer: "distinct" });
  assert.equal(withRecipientReading(undefined, null), undefined);
});

// An /apps grant entry with an erasure instruction, as Account 683e4de58 renders it (pdpp-grants-screen.tsx:579-597).
const erasureEntry = (sent: string, stopBy: string, dueBy: string, clock: string) =>
  `<li data-testid="pdpp-grant-grt_0a1b2c"><div data-testid="pdpp-grant-erasure-grt_0a1b2c"><p>Deletion request: sent on ${sent} at ${clock}` +
  `<!-- --> · must be deleted by <!-- -->${dueBy}</p><ul><li>The app must stop using the data by ${stopBy}.</li></ul></div></li>`;

test("the deletion-date kind masks every date and clock form, so the same entry on another day finds the same reading", () => {
  const today = readingSubject("deletion-date-distinct", erasureEntry("2026-12-12", "Dec 14, 2026", "12 January 2027", "9:30 AM"));
  const later = readingSubject("deletion-date-distinct", erasureEntry("2027-03-01", "March 3, 2027", "31 March 2027", "17:05:09"));
  assert.equal(today, later);
  assert.equal(
    today,
    "page: Deletion request: sent on {date} at {time} · must be deleted by {date} The app must stop using the data by {date}."
  );
  assert.notEqual(today, readingSubject("deletion-date-distinct", erasureEntry("2026-12-12", "Dec 14, 2026", "12 January 2027", "9:30 AM").replace("stop using", "delete")));
});

test("date masking applies to the deletion-date kind only, so no digest already recorded for another kind moves", () => {
  const html = erasureEntry("2026-12-12", "Dec 14, 2026", "12 January 2027", "9:30 AM");
  const ending = readingSubject("ending-reason-shown", html);
  assert.match(ending ?? "", /sent on 2026-12-12 at 9:30 AM .* by 12 January 2027 .* by Dec 14, 2026\./u);
});
