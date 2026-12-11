// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaStreamWithdrawal, withoutStream } from "../src/vana-ps-decl-ops.ts";

const boot = () => ({
  declaration_version: "boot",
  streams: [
    { name: "notes", schema: { properties: { id: {}, title: {}, body: {} } } },
    { name: "folders", schema: { properties: { id: {}, label: {} } } },
  ],
  views: [
    { name: "title", fields: ["title"] },
    { name: "titles", fields: ["id", "title"] },
    { name: "labels", fields: ["label"] },
  ],
});

test("a withdrawn stream takes with it the view fields only it declared, and a view left empty", () => {
  const document = withoutStream(boot(), "notes") as { streams: { name: string }[]; views: { name: string; fields: string[] }[] };
  assert.deepEqual(document.streams.map(({ name }) => name), ["folders"]);
  assert.deepEqual(document.views, [
    { name: "titles", fields: ["id"] },
    { name: "labels", fields: ["label"] },
  ]);
});

test("withdraw publishes the pruned declaration and returns the streams the product reports; restore republishes the boot one", async () => {
  const posted: { streams: { name: string }[]; declaration_version: string }[] = [];
  const http = (async (_url: string, init: { body: string }) => {
    const body = JSON.parse(init.body);
    posted.push(body);
    return new Response(JSON.stringify({ version: body.declaration_version, streams: body.streams.map((s: { name: string }) => s.name) }), { status: 200 });
  }) as unknown as typeof fetch;
  const withdrawal = vanaStreamWithdrawal({ baseUrl: "http://x", http, operatorToken: "t" }, boot);
  assert.deepEqual(await withdrawal.withdraw("notes", true), ["folders"]);
  await withdrawal.restore();
  assert.equal(posted.length, 2);
  assert.deepEqual(posted[1]?.streams.map(({ name }) => name), ["notes", "folders"]);
});
