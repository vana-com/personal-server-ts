// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import {
  associatedRecipientText,
  readRecipientReadings,
  recipientTextDigest,
  recordedRecipientReading,
  type RecipientReading,
} from "../src/vana-recipient-review.ts";
import { disclosureStatements, type PageObservation } from "../src/vana-ps-page-read.ts";

const reading = (text: string, restrictionShown: boolean, preventionPromised: boolean): RecipientReading => ({
  textSha256: createHash("sha256").update(`independent-recipient-restriction\n${text}`).digest("hex"),
  restrictionShown,
  preventionPromised,
  reviewer: "reviewer-a",
  reviewedAt: "2026-12-11T00:00:00Z",
  effectsQuoted: ["quote"],
  reasoning: "one line",
});

describe("recorded independent-recipient readings", () => {
  it("takes the associated text from the nonempty restriction rows only, joined by one space", () => {
    const rows = [
      { facet: "independent-recipient-restriction", text: "A." },
      { facet: "processor-acting-for-client", text: "B." },
      { facet: "independent-recipient-restriction", text: "  " },
      { text: "C." },
      { facet: "independent-recipient-restriction", text: "D." },
    ];
    assert.equal(associatedRecipientText(rows), "A. D.");
    assert.equal(associatedRecipientText([{ text: "C." }]), null);
    assert.equal(associatedRecipientText(undefined), null);
  });

  it("returns the recorded reading for the exact text", () => {
    const readings = [reading("Text.", true, false)];
    assert.deepEqual(recordedRecipientReading("Text.", readings), { restrictionShown: true, preventionPromised: false });
    assert.equal(recipientTextDigest("Text."), readings[0]?.textSha256);
  });

  it("returns null for text that differs by a character, by case or by whitespace, and for no text", () => {
    const readings = [reading("Text.", true, false)];
    for (const changed of ["Text", "text.", "Text. ", " Text.", "Te xt."]) {
      assert.equal(recordedRecipientReading(changed, readings), null, changed);
    }
    assert.equal(recordedRecipientReading(null, readings), null);
    assert.equal(recordedRecipientReading("Text.", []), null);
  });

  it("returns null when two readings of one text disagree", () => {
    assert.equal(recordedRecipientReading("T", [reading("T", true, false), reading("T", true, true)]), null);
    assert.deepEqual(recordedRecipientReading("T", [reading("T", true, false), reading("T", true, false)]), {
      restrictionShown: true,
      preventionPromised: false,
    });
  });

  it("reads a missing or malformed record as holding none", () => {
    assert.deepEqual(readRecipientReadings(new URL("file:///nonexistent/independent-recipient-disclosure.json")), []);
  });

  it("the committed record holds a reading for the sentence the product supplies, and none for a reworded one", () => {
    const text =
      "This access does not allow the app to give your data to an independent recipient, such as a lender, adviser or another company that would use it for itself.";
    assert.deepEqual(recordedRecipientReading(text), { restrictionShown: true, preventionPromised: false });
    assert.equal(recordedRecipientReading(text.replace("does not allow", "does not permit")), null);
  });

  it("the rows the page reader makes from the product's onward-disclosure paragraph have a recorded reading", () => {
    // The paragraph as the product writes it (packages/core/src/pdpp/held-data-statements.ts) and the page rendered it.
    const onward =
      "This access does not allow the app to give your data to an independent recipient, such as a lender, adviser or another company that would use it for itself. Parties that only process the data for the app, bound by the same duties, are not independent recipients. This is a duty of the app; your server cannot technically prevent onward disclosure of a copy the app already holds.";
    const page = { heldDataStatements: [], onwardDisclosure: onward, language: "en" } as unknown as PageObservation;
    const text = associatedRecipientText(disclosureStatements(page));
    assert.deepEqual(recordedRecipientReading(text), { restrictionShown: true, preventionPromised: false });
  });
});
