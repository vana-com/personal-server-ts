// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { presentationFromPage } from "../src/vana-ps-page-read.ts";

// The sections and test ids are the ones Vana's final review renders (read from a recorded review page).
const PAGE = `
<section data-category="requester" data-testid="pdpp-category-requester"><strong data-testid="pdpp-requester-name">Fixture Reader</strong></section>
<section data-category="data" data-testid="pdpp-category-data"><span data-testid="pdpp-source-name">Selection fixture</span><ul data-testid="pdpp-fields-items"></ul></section>
<section data-category="policy" data-testid="pdpp-category-policy"><p data-testid="pdpp-purpose-code">code</p><p data-testid="pdpp-purpose">Personalization</p></section>
<section data-category="client-claims" data-testid="pdpp-category-client-claims" data-unverified="true"><h3 data-testid="pdpp-claims-attribution">Fixture Reader says:</h3><ul data-testid="pdpp-claims-list"><li data-source="client">A client promise &amp; café.</li><li data-source="client">Another.</li></ul><p data-testid="pdpp-claims-disclaimer">Not verified.</p></section>`;

test("the page's claims, their attribution and the containers the page keeps apart are read", () => {
  const read = presentationFromPage(PAGE);
  assert.deepEqual(read.clientClaims, ["A client promise & café.", "Another."]);
  assert.deepEqual(read.clientDisplay, { name: "Fixture Reader" });
  assert.equal(read.claimPresentation?.attributedTo, "Fixture Reader");
  assert.equal(read.claimPresentation?.declarationTreatment, "data/pdpp-source-name");
  assert.equal(read.claimPresentation?.fieldTreatment, "data/pdpp-fields-");
  assert.equal(read.claimPresentation?.purposeTreatment, "policy/pdpp-purpose");
  assert.match(read.claimPresentation?.claimTreatment ?? "", /client-claims section; unverified=true/u);
});

test("a page with no claims section shows no claims, and reads no presentation", () => {
  const read = presentationFromPage(PAGE.replace(/<section data-category="client-claims"[\s\S]*$/u, ""));
  assert.deepEqual(read.clientClaims, []);
  assert.equal(read.claimPresentation, undefined);
});

// The requester tile as Vana's final review renders it (read from a recorded review page): a monogram, no image.
const TILE_MONOGRAM = `<div data-slot="request-pairing-tile"><div aria-hidden="true" data-testid="pdpp-requester-monogram">F</div></div><div><strong data-testid="pdpp-requester-name">Fixture Reader</strong></div>`;

test("a page that shows a monogram for the requester presents no logo", () => {
  const read = presentationFromPage(TILE_MONOGRAM + PAGE.slice(PAGE.indexOf("<section data-category=\"client-claims\"")));
  assert.deepEqual(read.clientDisplay, { name: "Fixture Reader" });
});

test("a page that shows a logo image for the requester presents that logo, and the name is still read", () => {
  const logo = TILE_MONOGRAM.replace(
    /<div aria-hidden="true" data-testid="pdpp-requester-monogram">F<\/div>/u,
    '<img src="https://logo.conformance.invalid/uncached.png?a=1&amp;b=2" alt="">'
  );
  assert.deepEqual(presentationFromPage(logo).clientDisplay, {
    name: "Fixture Reader",
    logo_uri: "https://logo.conformance.invalid/uncached.png?a=1&b=2",
  });
});

// The page isolates each client-supplied value directionally: the value sits inside a <bdi> in its own element.
test("a <bdi> around the requester name and the attributed name does not change what is read", () => {
  const isolated = PAGE.replace(">Fixture Reader</strong>", "><bdi>Fixture Reader</bdi></strong>")
    .replace(">Fixture Reader says:</h3>", "><bdi>Fixture Reader</bdi> says:</h3>");
  const read = presentationFromPage(isolated);
  assert.deepEqual(read.clientDisplay, { name: "Fixture Reader" });
  assert.equal(read.claimPresentation?.attributedTo, "Fixture Reader");
  assert.deepEqual(presentationFromPage(PAGE).claimPresentation?.attributedTo, read.claimPresentation?.attributedTo);
});

test("a name that holds nested markup of the same tag is read whole", () => {
  const nested = PAGE.replace(">Fixture Reader</strong>", "><strong>Fixture</strong> Reader</strong>");
  assert.deepEqual(presentationFromPage(nested).clientDisplay, { name: "Fixture Reader" });
});
