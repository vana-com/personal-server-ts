// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { publishedDeclaration } from "../src/vana-ps-published-declarations.ts";
import { declarationPublisher } from "../src/vana-ps-render.ts";
import { vanaSelectionDeclaration } from "../src/vana-ps-selection.ts";

test("a revision the product acknowledged is kept as the operator's copy; a refused one is not", async () => {
  let accept = true;
  const http = (async (_url: string, init: { body: string }) => {
    const body = JSON.parse(init.body) as { declaration_version: string };
    return accept ? Response.json({ version: body.declaration_version, digest: "d" }) : new Response("{}", { status: 400 });
  }) as unknown as typeof fetch;
  const sent: string[] = [];
  const recording = (async (url: string, init: { body: string }) => {
    sent.push((JSON.parse(init.body) as { declaration_version: string }).declaration_version);
    return http(url, init as RequestInit);
  }) as unknown as typeof fetch;
  const publisher = declarationPublisher({ baseUrl: "http://x", http: recording, operatorToken: "t" });
  const boot = vanaSelectionDeclaration() as { source: { id: string }; declaration_version: string };
  assert.equal(await publisher.restore(), true);
  const restored = publishedDeclaration(boot.source.id, sent[0] as string);
  assert.deepEqual({ ...restored, declaration_version: boot.declaration_version }, boot);
  accept = false;
  assert.equal(await publisher.restore(), false);
  assert.equal(publishedDeclaration(boot.source.id, sent[1] as string), undefined);
});
