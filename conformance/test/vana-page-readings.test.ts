// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { equivalentSubjects, type PageReading, readingDigest, readingSubject, recordedReading, semanticReviewOf } from "../src/vana-page-readings.ts";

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

test("the kit supplies the declaration-text reading only; the four section readings wait for a signed statement", async () => {
  const { suppliedReviewOf } = await import("../src/vana-page-readings.ts");
  const html = `<section data-category="requester"><b>Fixture Reader</b> wants your data</section><section data-category="data"><p>Accounts</p></section><section data-category="policy"><h2>Policy</h2><p>Purpose: personalization</p></section><section data-category="client-claims"><h2>Fixture Reader says:</h2><p>A promise.</p></section>`;
  const recorded = (["claim-register", "data-container", "policy-register", "identity-policy-claims"] as const).map((kind) =>
    entry(kind, readingSubject(kind, html, "Fixture Reader") as string, kind === "data-container" || kind === "identity-policy-claims" ? "distinct" : "separate"),
  );
  // Every section kind has a recorded reading for this exact page, and none of them is supplied.
  assert.deepEqual(semanticReviewOf(html, "Fixture Reader", recorded), { claimRegister: "separate", dataContainer: "distinct", policyRegister: "separate", identityPolicyClaims: "distinct" });
  assert.equal(suppliedReviewOf(html, "Fixture Reader", recorded), undefined);
  const named = [entry("declaration-text-beyond-name", readingSubject("declaration-text-beyond-name", html, "Fixture Reader") as string, "name-only")];
  assert.deepEqual(suppliedReviewOf(html, "Fixture Reader", [...recorded, ...named]), { declarationText: "name-only" });
});

test("an identity-policy-claims reading is keyed by the requester, policy and claims sections together (Core 2520)", () => {
  const html = `<section data-category="requester"><b>Fixture Reader</b> wants your data</section><section data-category="policy"><h2>Policy</h2><p>Purpose: personalization</p></section><section data-category="client-claims"><h2>Fixture Reader says:</h2><p>A promise.</p></section>`;
  const subject = readingSubject("identity-policy-claims", html, "Fixture Reader") as string;
  assert.match(subject, /\nrequester: \{requester\} wants your data\npolicy: Policy Purpose: personalization\nclient-claims: \{requester\} says: A promise\.$/u);
  const readings = [entry("identity-policy-claims", subject, "distinct")];
  assert.deepEqual(semanticReviewOf(html, "Fixture Reader", readings), { identityPolicyClaims: "distinct" });
  // a change in any one of the three sections finds no reading
  assert.equal(semanticReviewOf(html.replace("wants your data", "wants more data"), "Fixture Reader", readings), undefined);
  assert.equal(semanticReviewOf(html.replace("personalization", "analytics"), "Fixture Reader", readings), undefined);
  assert.equal(semanticReviewOf(html.replace("A promise.", "Another."), "Fixture Reader", readings), undefined);
  // a page without all three sections has nothing to read
  assert.equal(readingSubject("identity-policy-claims", html.replace(/<section data-category="client-claims">.*<\/section>/u, "")), undefined);
});

test("a reading recorded for one run's page also covers the same page with an existing-grants section or the connection id", () => {
  const html = page("Fixture Reader", "selection:0xabcdef0123456789", "A promise.");
  const subject = readingSubject("data-container", html, "Fixture Reader") as string;
  const readings = [entry("data-container", subject, "distinct")];
  const withConnection = readingSubject(
    "data-container",
    page("Fixture Reader", "conn_3e2aadd0-2f8a-403b-966c-e08829a323aa", "A promise."),
    "Fixture Reader"
  ) as string;
  assert.notEqual(withConnection, subject);
  assert.equal(recordedReading("data-container", withConnection, readings), "distinct");
  const later = `${subject.split("\n")[0]},existing-grants\n${subject.split("\n").slice(1).join("\n")}`;
  assert.equal(recordedReading("data-container", later, readings), "distinct");
  // Another change in the section text still finds no reading.
  assert.equal(recordedReading("data-container", `${withConnection} extra`, readings), null);
});

test("a requester identified by an https address is masked with its host, and any other host stays as written", () => {
  const page = (host: string, other: string) =>
    `<main><p>https://${host}/r/abc/client-metadata-1.json wants to read your data.</p><p>Verified domain: ${host}</p><p>Vana checked that this app controls ${host}.</p><p>Docs at ${other}</p></main>`;
  const label = (host: string) => `https://${host}/r/abc/client-metadata-1.json`;
  const first = readingSubject("declaration-text-beyond-name", page("one.trycloudflare.com", "docs.example.org"), label("one.trycloudflare.com"));
  const second = readingSubject("declaration-text-beyond-name", page("two.trycloudflare.com", "docs.example.org"), label("two.trycloudflare.com"));
  assert.equal(first, "page: {requester} wants to read your data. Verified domain: {requester-host} Vana checked that this app controls {requester-host}. Docs at docs.example.org");
  assert.equal(second, first);
  assert.notEqual(readingSubject("declaration-text-beyond-name", page("one.trycloudflare.com", "other.example.org"), label("one.trycloudflare.com")), first);
  // A label that is not an https address masks its name only, as before.
  assert.equal(readingSubject("declaration-text-beyond-name", "<p>Fixture Reader wants your data. Verified domain: a.example.org</p>", "Fixture Reader"), "page: {requester} wants your data. Verified domain: a.example.org");
});

test("a reading made on a page without earlier approvals also covers the page with its Already-shared block", () => {
  const bare = "page: Share your data {requester} wants to read your data. Fixture library Fields: title, id The app does not receive this reason. Reason for denying (optional) Deny Approve";
  const block = " Already shared with this app You approved these earlier. They are not part of this request, and approving it does not grant them again. Shared {time} Access Ongoing access until you revoke it Purpose https://pdpp.dev/purpose/personalization Data fixture_items Fields: title, id Shared {time} Access Ongoing access until you revoke it Data fixture_items Fields: title, id";
  const withBlock = bare.replace(" Reason for denying", `${block} Reason for denying`);
  assert.ok(equivalentSubjects(withBlock).includes(bare));
  assert.ok(!equivalentSubjects(bare.replace("Fixture library", "Other name")).includes(bare));
  assert.ok(!equivalentSubjects(withBlock.replace("Fixture library", "Other name")).includes(bare));
});

test("a whole-page reading is read for the same page under another signed-in owner's initial", () => {
  const page = (letter: string) => `page: Vana Account ${letter} S Share your data {requester} wants to read your data. Fixture library`;
  assert.ok(equivalentSubjects(page("S")).includes(page("C")));
  assert.ok(!equivalentSubjects(page("S").replace("Fixture library", "Other name")).includes(page("C")));
});



test("a reading made for a page with its end date masked is read for the same page on another day", () => {
  const page = (date: string) => `page: Vana Account P C Share your data One-time access · Access ends ${date} Data requested fixture_items`;
  const masked = page("{date}").replace("Access ends {date}", "Access ends {date}");
  assert.ok(equivalentSubjects(page("June 13, 2027")).includes(masked));
  assert.ok(equivalentSubjects(page("June 14, 2027")).includes(masked));
  assert.ok(!equivalentSubjects(page("June 14, 2027").replace("fixture_items", "other_items")).includes(masked));
});
