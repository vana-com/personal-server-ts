// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaSelectionDeclarationHooks } from "../src/vana-ps-selection-declarations.ts";
import { vanaSelectionDeclaration } from "../src/vana-ps-selection.ts";

test("an accepted next selection revision is restored once before later cases", async () => {
  const sent: Array<Record<string, unknown>> = [];
  const hooks = vanaSelectionDeclarationHooks({
    baseUrl: "https://fixture.invalid",
    operatorToken: "unit-test",
    http: async (_input, init) => {
      const document = JSON.parse(String(init?.body)) as Record<string, unknown>;
      sent.push(document);
      const streams = (document.streams as Array<{ name: string }>).map((row) => row.name);
      return Response.json({ version: document.declaration_version, digest: "unit-observation", streams });
    },
  });
  await hooks.restore();
  assert.equal(sent.length, 0);
  assert.equal((await hooks.hooks.publishNextDeclaration?.())?.version, "selection-v2");
  await hooks.restore();
  await hooks.restore();
  assert.equal(sent.length, 2);
  const { declaration_version, ...restored } = sent[1]!;
  const { declaration_version: _bootVersion, ...boot } = vanaSelectionDeclaration();
  assert.notEqual(declaration_version, "selection-v2");
  assert.deepEqual(restored, boot);
});
