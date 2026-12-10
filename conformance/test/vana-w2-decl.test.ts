// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PINNED_DECLARATION, pinnedDeclarationFile, withPinnedPublishedDeclaration, type FetchBlob } from "../src/vana-w2-decl.ts";
import { PUBLISHED_DECLARATION_PATH, PUBLISHED_DECLARATION_SHA256 } from "../src/vana-fan-f17.ts";

const bytes = Buffer.from(JSON.stringify({ source: { id: "example" }, streams: [] }));
const pin = { ...PINNED_DECLARATION, blobSha256: createHash("sha256").update(bytes).digest("hex") } as typeof PINNED_DECLARATION;
const cache = () => mkdtempSync(join(tmpdir(), "vana-w2-decl-"));

test("a download whose bytes match the pinned digest is cached and reused without a second download", () => {
  const dir = cache();
  let calls = 0;
  const fetchBlob: FetchBlob = (_p, to) => (calls++, writeFileSync(to, bytes), true);
  const first = pinnedDeclarationFile(dir, fetchBlob, pin);
  const second = pinnedDeclarationFile(dir, fetchBlob, pin);
  assert.ok(first);
  assert.equal(second, first);
  assert.equal(calls, 1);
});

test("a download whose bytes differ from the pinned digest is refused and not cached", () => {
  const dir = cache();
  const fetchBlob: FetchBlob = (_p, to) => (writeFileSync(to, "other"), true);
  assert.equal(pinnedDeclarationFile(dir, fetchBlob, pin), undefined);
  assert.equal(pinnedDeclarationFile(dir, () => false, pin), undefined);
});

test("without a named file and without the registry the families stay as they were", () => {
  const families = {};
  const out = withPinnedPublishedDeclaration(families, { PDPP_VANA_PUBLISHED_DECLARATION_CACHE: cache() }, () => false);
  assert.equal(out, families);
});

test("the operator's named file wins over the pin and the registry is not asked", () => {
  let asked = false;
  const out = withPinnedPublishedDeclaration(
    {},
    { [PUBLISHED_DECLARATION_PATH]: "/x/y.json", [PUBLISHED_DECLARATION_SHA256]: "0".repeat(64) },
    () => ((asked = true), false),
  );
  assert.equal(asked, false);
  assert.ok((out as { sourceArtifacts?: unknown }).sourceArtifacts);
});

test("the pin names the signed referrer and the bytes' digest", () => {
  assert.match(PINNED_DECLARATION.referrerManifest, /@sha256:[0-9a-f]{64}$/);
  assert.match(PINNED_DECLARATION.blobSha256, /^[0-9a-f]{64}$/);
});
