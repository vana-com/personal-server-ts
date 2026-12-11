// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { it } from "node:test";
import { answeredBy, stoppedWith } from "./stops.ts";
import { servedSelectionRevision, vanaFamilies, vanaReviewTerms, vanaSelectionFixture } from "../src/vana-ps-families.ts";

const config = {
  baseUrl: "https://ps.example",
  clientId: "client",
  operatorToken: "operator-token",
  ownerBootstrapToken: "bootstrap",
  purposeCode: "https://pdpp.dev/purpose/test",
  redirectUri: "https://client.example/callback",
  sourceId: "https://source.example",
  stream: { name: "items", fields: ["id"] },
};

function admit(response: Response, document: Record<string, unknown> = { version: "1" }) {
  const families = vanaFamilies(config, (() => Promise.resolve(response)) as typeof fetch);
  const declarations = families.authorization?.declarations;
  assert.ok(declarations);
  return declarations.admit(document);
}
const digest = (document: Record<string, unknown>) =>
  createHash("sha256").update(JSON.stringify(document)).digest("hex");

it("does not treat an empty 2xx or a non-decision status mentioning validation as a declaration decision", async () => {
  await assert.rejects(() => admit(new Response(null, { status: 204 })), answeredBy("declarations.admit", 204));
  await assert.rejects(
    () => admit(Response.json({ error: "invalid_document" }, { status: 401 })),
    answeredBy("declarations.admit", 401)
  );
  await assert.rejects(
    () => admit(Response.json({ error: "invalid_document" }, { status: 404 })),
    answeredBy("declarations.admit", 404)
  );
  assert.equal(
    await admit(Response.json({ error: "invalid_document", error_description: "invalid" }, { status: 400 })),
    "rejected"
  );
  await assert.rejects(
    () =>
      admit(
        Response.json({ title: "Invalid declaration", detail: "The declaration schema is invalid." }, { status: 400 })
      ),
    answeredBy("declarations.admit", 400)
  );
  // Acceptance needs the snapshot to name the submitted document's own source and version (470039449).
  const submitted = { version: "1", declaration_version: "r1", source: { id: "https://source.example" } };
  assert.equal(
    await admit(
      Response.json({
        source_id: "https://source.example",
        source_kind: "connector",
        version: "r1",
        digest: digest(submitted),
        streams: ["items"],
      }),
      submitted
    ),
    "accepted"
  );
});

it("does not take an invented acknowledgment shape for the route's retained snapshot", async () => {
  await assert.rejects(() => admit(Response.json({ accepted: true })), stoppedWith("control:declarations.ack"));
  await assert.rejects(() => admit(Response.json({ version: "r1" })), stoppedWith("control:declarations.ack"));
});

it("requires a retained 200 snapshot and rejects a decoded snapshot bound to another source", async () => {
  const snapshot = {
    source_id: config.sourceId,
    source_kind: "connector",
    version: "r1",
    digest: digest({ source_id: config.sourceId }),
    streams: ["items"],
  };
  await assert.rejects(() => admit(Response.json(snapshot, { status: 202 })), answeredBy("declarations.admit", 202));
  assert.equal(
    await admit(Response.json({ ...snapshot, source_id: "https://other.example" }), { source_id: config.sourceId }),
    "violation"
  );
});

it("requires the route's structured 400 declaration refusal", async () => {
  await assert.rejects(
    () => admit(Response.json({ error: "invalid_document", error_description: "bad" }, { status: 422 })),
    answeredBy("declarations.admit", 422)
  );
});

it("does not count a 415 media-type rejection as a declaration judgment", async () => {
  await assert.rejects(
    () => admit(Response.json({ error: "unsupported_media_type" }, { status: 415 })),
    answeredBy("declarations.admit", 415)
  );
});

it("says declaration acceptance is per owner on the authorization family and the selection fixture, naming where the server checks it", async () => {
  const families = vanaFamilies(config, (() => Promise.resolve(new Response(null, { status: 204 }))) as typeof fetch);
  const fixture = await vanaSelectionFixture(config, fetch, () => "instance")();
  for (const acceptance of [families.authorization?.declarationAcceptance, fixture?.declarationAcceptance]) {
    assert.equal(acceptance?.scope, "owner");
    // Commit 12c146348 replaced the server's file and line citations with the behavior they showed.
    assert.match(acceptance?.source ?? "", /declaration registry is per-owner state/);
    assert.match(acceptance?.source ?? "", /declaration acceptance in authenticated review, not on the authorization endpoint/);
  }
});

it("reads time bounds from the same served revision without reconstructing them", () => {
  const time = {
    field: "observed_at",
    type: "date-time",
    since: "2026-04-03T12:00:00.000000123Z",
    until: "2026-04-03T12:00:00.000000124Z",
  };
  const review = (time_constraint: Record<string, unknown>) => ({
    review_digest: "served-digest",
    data: { streams: [{ name: "events", time_constraint }] },
  });
  assert.deepEqual(servedSelectionRevision(review(time), "served-digest"), {
    streams: [{ name: "events", time_constraint: time }],
  });
  assert.equal(servedSelectionRevision(review(time), "different-digest"), undefined);
  assert.equal(servedSelectionRevision(review({ ...time, type: undefined }), "served-digest"), undefined);
  assert.equal(servedSelectionRevision(review({ ...time, until: 123 }), "served-digest"), undefined);
});

it("names the review model's positive trust signal, and its absence, for the owner review", () => {
  const review = (requester: Record<string, unknown>) => ({
    data: { access_mode: "continuous", streams: [] },
    policy: { purpose_code: "https://pdpp.dev/purpose/test", purpose_description: "Custom purpose" },
    requester: { client_id: "client", display_name: "Registered Requester", ...requester },
  });
  // On this base vanaReviewTerms dropped requester.app_approved/verified_domain,
  // so positiveTrustIndicator was undefined and the trust case did not run.
  assert.equal(vanaReviewTerms(review({ app_approved: true })).positiveTrustIndicator, "Approved app");
  assert.equal(
    vanaReviewTerms(review({ app_approved: false, verified_domain: "app.example" })).positiveTrustIndicator,
    "Verified domain: app.example"
  );
  assert.equal(
    vanaReviewTerms(review({ app_approved: true, verified_domain: "app.example" })).positiveTrustIndicator,
    "Approved app; Verified domain: app.example"
  );
  assert.equal(vanaReviewTerms(review({ app_approved: false })).positiveTrustIndicator, null);
  const terms = vanaReviewTerms(review({ app_approved: true }));
  assert.equal(terms.requesterLabel, "Registered Requester");
  assert.equal(terms.purposeDescription, "Custom purpose");
});
