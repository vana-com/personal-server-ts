// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { it } from "node:test";
import { answeredBy, stoppedWith } from "./stops.ts";
import { vanaFamilies, vanaSelectionFixture } from "../src/vana-ps-families.ts";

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

it("reads the accepted protected resource from the metadata and admits a declaration only for that resource", async () => {
  const declaration = { version: "1", declaration_version: "r1", source: { id: "https://ps.example/", kind: "provider_native" } };
  const snapshot = {
    source_id: declaration.source.id,
    source_kind: "provider_native",
    version: "r1",
    digest: digest(declaration),
    streams: [],
  };
  const served = (url: string) =>
    url.endsWith("/.well-known/oauth-protected-resource")
      ? Response.json({ resource: "https://ps.example/" })
      : Response.json(snapshot);
  const http = ((input: string | URL | Request) => Promise.resolve(served(String(input)))) as typeof fetch;
  const declarations = vanaFamilies(config, http).authorization?.declarations;
  assert.ok(declarations?.acceptedProtectedResource);
  assert.equal(await declarations.acceptedProtectedResource(), "https://ps.example/");
  // The matched resource reaches the ordinary admission route and its answer is the verdict.
  assert.equal(await declarations.admit(declaration, "https://ps.example/"), "accepted");
  // Any other resource is not a value this deployment is asked to bind: the case stops, nothing is admitted.
  await assert.rejects(
    () => declarations.admit(declaration, "https://other.example/"),
    stoppedWith("control:declarations.protected-resource")
  );
});
