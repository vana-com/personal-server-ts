// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaFanF03Members, withBoundsSentenceWording } from "../src/vana-fan-f03.ts";

const SENTENCE = "Any retention limit the app stated still applies to all of this.";

test("the provider-native control submits the deployment's own source id", () => {
  assert.equal(vanaFanF03Members({ sourceId: "https://registry.pdpp.dev/connectors/spotify" }).providerNativeResourceId, "https://registry.pdpp.dev/connectors/spotify");
});

test("the bounds sentence is known wording that conveys no retention duration, and the rest of the template is kept", async () => {
  const base = { disclosureTemplate: { language: "en", accepted: {}, contradicting: {}, preventionClaims: [] } };
  const wrapped = await withBoundsSentenceWording(async () => base as never)();
  const template = wrapped?.disclosureTemplate;
  assert.deepEqual(template?.omissionSafe?.["retention-limit-bounds"], [SENTENCE]);
  assert.equal(template?.language, "en");
  assert.equal(template?.accepted["keep-use-for-purpose"], undefined);
});

test("a fixture without a template passes through unchanged", async () => {
  assert.equal(await withBoundsSentenceWording(async () => null)(), null);
});
