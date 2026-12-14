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

test("holding the boot content publishes it once under a version the product acknowledged, and names that revision", async () => {
  const sent: Array<Record<string, unknown>> = [];
  const hooks = vanaSelectionDeclarationHooks({
    baseUrl: "https://hold.invalid",
    operatorToken: "unit-test",
    http: async (_input, init) => {
      const document = JSON.parse(String(init?.body)) as Record<string, unknown>;
      sent.push(document);
      const streams = (document.streams as Array<{ name: string }>).map((row) => row.name);
      return Response.json({ version: document.declaration_version, digest: "unit-observation", streams });
    },
  });
  assert.equal(hooks.restoredRevision(), undefined, "the boot revision is current until something is published");
  await hooks.holdBootContent();
  await hooks.holdBootContent();
  assert.equal(sent.length, 1, "a second hold sends nothing");
  assert.equal(hooks.restoredRevision(), sent[0]?.declaration_version);
  assert.notEqual(sent[0]?.declaration_version, vanaSelectionDeclaration().declaration_version);
  const { declaration_version: _sent, ...held } = sent[0]!;
  const { declaration_version: _boot, ...boot } = vanaSelectionDeclaration();
  assert.deepEqual(held, boot);
});
