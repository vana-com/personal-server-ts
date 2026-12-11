// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaTimeRevision } from "../src/vana-ps-decl-ops.ts";

test("publishes two preset revisions through the operator route and restores the boot declaration", async () => {
  const sent: Array<Record<string, unknown>> = [];
  const boot = () => ({ declaration_version: "fixture-v1", source: { id: "fixture" }, streams: [] });
  const revision = vanaTimeRevision({
    baseUrl: "https://fixture.invalid",
    operatorToken: "test-only",
    http: async (input, init) => {
      assert.equal(String(input), "https://fixture.invalid/pdpp/declarations");
      assert.equal(init?.method, "POST");
      const document = JSON.parse(String(init?.body)) as Record<string, unknown>;
      sent.push(document);
      return Response.json({ version: document.declaration_version, digest: "fixture-digest" });
    },
  }, boot);
  const select = (fields: string[]) => [{ name: "notes", fields, instanceIds: ["first"] }];
  await revision.publishPreset("reader", select(["id", "title"]));
  await revision.publishPreset("reader", select(["id", "body"]));
  assert.notEqual(sent[0]?.declaration_version, sent[1]?.declaration_version);
  for (const [index, field] of ["title", "body"].entries()) {
    assert.deepEqual(sent[index]?.selection_presets, [{
      id: "reader",
      label: "reader",
      streams: [{ name: "notes", fields: ["id", field], instance_ids: ["first"] }],
    }]);
  }
  await revision.restore();
  await revision.restore();
  assert.equal(sent.length, 3);
  assert.ok(sent[2]);
  assert.equal(Object.hasOwn(sent[2], "selection_presets"), false);
  assert.deepEqual(sent[2].source, boot().source);
});
