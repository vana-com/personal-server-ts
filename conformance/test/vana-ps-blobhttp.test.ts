// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The blob, projection, window and field-refusal fixtures come from the launcher's own seed and the product's
// ordinary routes; a missing launcher id leaves the member out rather than inventing one.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  VANA_BLOB_PAIR_STREAM,
  VANA_WINDOW_OUTSIDE_BLOB_ENV,
  refusalDeclaration,
  vanaBlobHttpDeclaration,
  vanaBlobHttpScopes,
  withExcludedBlobs,
} from "../src/vana-ps-blobhttp.ts";

const base = () => Promise.resolve({ blobId: "sha256:in", mimeType: "image/jpeg", grantRequest: { streams: [] } });

test("the excluded blobs come from the launcher's exported ids and each has its own grant shape", async () => {
  const fixture = await withExcludedBlobs(base, { [VANA_WINDOW_OUTSIDE_BLOB_ENV]: "sha256:out" })();
  assert.equal(fixture?.projectionExcluded?.blobId, "sha256:out");
  assert.equal(fixture?.windowExcluded?.blobId, "sha256:out");
  assert.equal(fixture?.projectionExcluded?.grantRequest.timeConstraint, undefined);
  assert.equal(fixture?.windowExcluded?.grantRequest.timeConstraint?.field, "source_updated_at");
  // The projection grant omits the referencing field `blob_ref` on media_pairs, and no grant lists the alt blob field.
  const projectionPairs = fixture?.projectionExcluded?.grantRequest.streams.find((s) => s.name === VANA_BLOB_PAIR_STREAM);
  assert.deepEqual(projectionPairs?.fields, ["id", "source_updated_at"]);
  for (const excluded of [fixture?.projectionExcluded, fixture?.windowExcluded]) {
    assert.ok(!excluded?.grantRequest.streams.some((s) => s.fields.includes("blob_ref_alt")));
  }
});

test("an id the launcher did not export leaves its member out", async () => {
  const fixture = await withExcludedBlobs(base, {})();
  assert.equal(fixture?.projectionExcluded, undefined);
  assert.equal(fixture?.windowExcluded, undefined);
  assert.equal(await withExcludedBlobs(() => Promise.resolve(null), {})(), null);
});

test("the field-refusal source declares three pdpp_fixture_ fields and a scope row for its one stream", () => {
  const declaration = vanaBlobHttpDeclaration() as { streams: { schema: { properties: Record<string, unknown> } }[] };
  const fields = Object.keys(declaration.streams[0]?.schema.properties ?? {}).filter((name) => name.startsWith("pdpp_fixture_"));
  assert.equal(fields.length, 3);
  assert.deepEqual(vanaBlobHttpScopes(), ["blobhttp.field_refusal"]);
});

test("the staged declaration lists neither denied field when absent and exactly the first when present", () => {
  const names = (declaration: unknown) =>
    Object.keys((declaration as { streams: { schema: { properties: object } }[] }).streams[0]!.schema.properties).filter((n) =>
      n.startsWith("pdpp_fixture_")
    );
  assert.deepEqual(names(refusalDeclaration("v", false, false)), ["pdpp_fixture_granted_field"]);
  assert.deepEqual(names(refusalDeclaration("v", true, false)), ["pdpp_fixture_granted_field", "pdpp_fixture_denied_alpha"]);
  assert.equal(names(refusalDeclaration("v", true)).length, 3);
});
