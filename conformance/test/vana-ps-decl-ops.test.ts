// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_NAMES } from "@pdpp/conformance-suite";
import { vanaStreamWithdrawal, vanaTimeRevision, withoutStream } from "../src/vana-ps-decl-ops.ts";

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

test("a restore makes the boot content current even after another hook restored once", async () => {
  // The route's own rule: a new version becomes current; a version it already holds answers 200 and changes nothing.
  const held = new Map<string, Record<string, unknown>>();
  let current: Record<string, unknown> | undefined;
  const http = (async (_url: string, init: { body: string }) => {
    const body = JSON.parse(init.body) as Record<string, unknown> & { declaration_version: string; streams: { name: string }[] };
    if (!held.has(body.declaration_version)) {
      held.set(body.declaration_version, body);
      current = body;
    }
    const kept = held.get(body.declaration_version) as typeof body;
    return Response.json({ version: kept.declaration_version, digest: "d", streams: kept.streams.map(({ name }) => name) });
  }) as unknown as typeof fetch;
  const config = { baseUrl: "http://x", http, operatorToken: "t" };
  const primary = DEFAULT_NAMES.streams.primary;
  const named = () => ({ ...boot(), streams: boot().streams.map((s, i) => ({ ...s, name: i === 0 ? primary : DEFAULT_NAMES.streams.related })) });
  const withdrawal = vanaStreamWithdrawal(config, named);
  const revision = vanaTimeRevision(config, named);

  await withdrawal.withdraw(DEFAULT_NAMES.streams.related, true);
  await withdrawal.withdraw(DEFAULT_NAMES.streams.related, false);
  assert.ok(await revision.declareExpansion());
  await revision.restore();

  const { declaration_version: version, ...content } = current as { declaration_version: string };
  const { declaration_version: bootVersion, ...bootContent } = named();
  assert.notEqual(version, bootVersion);
  assert.deepEqual(content, bootContent);
});
