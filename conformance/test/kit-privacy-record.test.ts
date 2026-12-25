// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's copy of the product's privacy record (v3/parts/privacy.json) says what the product's own record says.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
// @ts-expect-error a plain module of the kit
import { privacyRecordPart } from "../scripts/privacy-record.mjs";

const record = readFileSync(new URL("../../packages/server/src/routes/pdpp-auth-privacy.md", import.meta.url), "utf8");
const part = JSON.parse(readFileSync(new URL("../v3/parts/privacy.json", import.meta.url), "utf8"));

test("the part matches the product's record as it stands", () => {
  assert.deepEqual(part, privacyRecordPart(record));
});

test("a record that no longer says the consent broker is not observed is not copied as unverified", () => {
  assert.throws(() => privacyRecordPart(record.replace(/consent broker is not observed/giu, "consent broker is observed")), /not observed/u);
});

test("a record without the pushed row is not copied", () => {
  assert.throws(() => privacyRecordPart(record.replaceAll("Pushed authorization requests", "Other requests")), /pushed authorization requests/u);
});
