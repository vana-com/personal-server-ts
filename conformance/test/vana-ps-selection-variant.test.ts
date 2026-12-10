// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaSelectionDeclarationHooks } from "../src/vana-ps-selection-declarations.ts";

type Doc = { declaration_version: string; streams: Record<string, unknown>[]; selection_presets?: unknown };

function server(status = 200) {
  const posted: Doc[] = [];
  const http = (async (_url: string, init: { body: string }) => {
    const doc = JSON.parse(init.body) as Doc;
    posted.push(doc);
    return new Response(
      JSON.stringify({ version: doc.declaration_version, digest: "d", streams: doc.streams.map((s) => s.name) }),
      { status }
    );
  }) as unknown as typeof fetch;
  return { posted, http };
}

test("temporal-capability publishes the declaration without any consent-time field, and restore brings it back", async () => {
  const { posted, http } = server();
  const hooks = vanaSelectionDeclarationHooks({ baseUrl: "http://x", http, operatorToken: "t" });
  await hooks.setDeclarationVariant("temporal-capability");
  assert.ok(posted[0]?.streams.length);
  assert.ok(posted[0]?.streams.every((s) => !("consent_time_field" in s)));
  await hooks.restore();
  assert.ok(posted[1]?.streams.some((s) => "consent_time_field" in s));
});

test("view-availability publishes the declaration without views or presets", async () => {
  const { posted, http } = server();
  const hooks = vanaSelectionDeclarationHooks({ baseUrl: "http://x", http, operatorToken: "t" });
  await hooks.setDeclarationVariant("view-availability");
  assert.ok(posted[0]?.streams.every((s) => !("views" in s)));
  assert.equal(posted[0]?.selection_presets, undefined);
});

test("a refused publication stops on the control", async () => {
  const { http } = server(400);
  const hooks = vanaSelectionDeclarationHooks({ baseUrl: "http://x", http, operatorToken: "t" });
  await assert.rejects(hooks.setDeclarationVariant("temporal-capability"), /temporal-capability/);
});
