// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PUBLISHED_DECLARATION_PATH, PUBLISHED_DECLARATION_SHA256, vanaPublishedDeclarationFamily } from "../src/vana-fan-f17.ts";
import { stoppedWith } from "./stops.ts";

const text = JSON.stringify({ source: { id: "example" }, streams: [] });
const dir = mkdtempSync(join(tmpdir(), "vana-fan-f17-"));
const file = join(dir, "published.json");
writeFileSync(file, text);
const sha = createHash("sha256").update(text).digest("hex");

test("without a named publisher file the declaration read stops on the named input", () => {
  const family = vanaPublishedDeclarationFamily({});
  assert.throws(() => family.declaration, stoppedWith("input:source-declaration"));
});

test("a file whose bytes do not match the pinned digest stops on the named input", () => {
  const family = vanaPublishedDeclarationFamily({ [PUBLISHED_DECLARATION_PATH]: file, [PUBLISHED_DECLARATION_SHA256]: "0".repeat(64) });
  assert.throws(() => family.declaration, stoppedWith("input:source-declaration"));
});

test("a file in the launcher's boot directory is refused", () => {
  const family = vanaPublishedDeclarationFamily({
    [PUBLISHED_DECLARATION_PATH]: file,
    [PUBLISHED_DECLARATION_SHA256]: sha,
    PDPP_VANA_DECLARATION_PATH: join(dir, "spotify.json"),
  });
  assert.throws(() => family.declaration, stoppedWith("input:source-declaration"));
});

test("a pinned file is supplied as the parsed declaration and its exact text", () => {
  const family = vanaPublishedDeclarationFamily({ [PUBLISHED_DECLARATION_PATH]: file, [PUBLISHED_DECLARATION_SHA256]: sha });
  assert.deepEqual(family.declaration, JSON.parse(text));
  assert.equal(family.declarationText, text);
});
