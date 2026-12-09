// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { claimPresentationOf, vanaTwoStreamFloorDeclaration } from "../src/vana-ps-a5-selection-members.ts";

// The markup the owner's page rendered for a request carrying a client claim (a captured run, trimmed).
const PAGE = `<main>
<section data-category="requester"><strong data-testid="pdpp-requester-name">music_recommendations</strong></section>
<section data-category="data" data-testid="pdpp-category-data"><h3>Data requested</h3><ul></ul></section>
<dl><dt>Source</dt><dd><span data-testid="pdpp-source-name">Conformance selection fixture</span></dd></dl>
<section data-category="policy" id="pdpp-policy-declarations"><h3>What this app declares</h3><dl><dt>Purpose</dt><dd data-testid="pdpp-purpose">List the titles.</dd></dl></section>
<section data-category="client-claims" data-testid="pdpp-category-client-claims" data-unverified="true"><h3 data-testid="pdpp-claims-attribution">music_recommendations says:</h3><ul data-testid="pdpp-claims-list"><li data-source="client">I will print one reading catalogue.</li></ul><p data-testid="pdpp-claims-disclaimer">Vana does not verify these statements.</p></section>
</main>`;

test("the page's claim, its attribution and the separate sections are read from the markup", () => {
  const shown = claimPresentationOf(PAGE);
  assert.equal(shown?.claim, "I will print one reading catalogue.");
  assert.equal(shown?.attributedTo, "music_recommendations");
  const treatments = [shown?.claimTreatment, shown?.fieldTreatment, shown?.purposeTreatment, shown?.declarationTreatment];
  assert.equal(new Set(treatments).size, 4);
  assert.match(String(shown?.claimTreatment), /marked unverified/u);
});

test("a page with no claim section, or no html at all, shows no presentation", () => {
  assert.equal(claimPresentationOf(PAGE.replace('data-category="client-claims"', 'data-category="other"')), undefined);
  assert.equal(claimPresentationOf(undefined), undefined);
});

test("two claims in one list do not read as one claim", () => {
  const two = PAGE.replace("</ul><p data-testid=\"pdpp-claims-disclaimer\"", '<li data-source="client">Another.</li></ul><p data-testid="pdpp-claims-disclaimer"');
  assert.equal(claimPresentationOf(two)?.claim, null);
});

test("the two-stream readback names each stream's key and the fields the review added as its floor", async () => {
  const review = {
    review: {
      data: {
        source: { id: "https://pdpp-conformance.invalid/source/selection" },
        source_declaration_version: "selection-v1",
        streams: [
          { name: "fixture_items", fields: ["id", "title"], envelope_identifiers: { primary_key: ["id"] } },
          {
            name: "fixture_required_editions",
            fields: ["entry_id", "edition", "edition_notes"],
            envelope_identifiers: { primary_key: ["entry_id"] },
          },
        ],
      },
    },
  };
  const http = (async (url: string | URL | Request) =>
    String(url).endsWith("/review")
      ? new Response(JSON.stringify(review), { status: 200 })
      : new Response(JSON.stringify({ session_id: "s1" }), { status: 201 })) as typeof fetch;
  const read = vanaTwoStreamFloorDeclaration({
    baseUrl: "http://ps.invalid",
    clientId: "c",
    http,
    ownerBearer: async () => "t",
    purposeCode: "p",
    redirectUri: "http://c.invalid/cb",
  });
  assert.deepEqual(await read(), {
    source: "https://pdpp-conformance.invalid/source/selection",
    revision: "selection-v1",
    streams: [
      { name: "fixture_items", primaryKey: ["id"], required: ["id"] },
      { name: "fixture_required_editions", primaryKey: ["entry_id"], required: ["entry_id", "edition"] },
    ],
  });
});

test("a review that shows no key reads as not observed", async () => {
  const http = (async (url: string | URL | Request) =>
    String(url).endsWith("/review")
      ? new Response(
          JSON.stringify({ review: { data: { source: { id: "s" }, source_declaration_version: "v", streams: [{ name: "fixture_items", fields: ["id"] }] } } }),
          { status: 200 }
        )
      : new Response(JSON.stringify({ session_id: "s1" }), { status: 201 })) as typeof fetch;
  const read = vanaTwoStreamFloorDeclaration({
    baseUrl: "http://ps.invalid",
    clientId: "c",
    http,
    ownerBearer: async () => "t",
    purposeCode: "p",
    redirectUri: "http://c.invalid/cb",
  });
  assert.equal(await read(), null);
});
