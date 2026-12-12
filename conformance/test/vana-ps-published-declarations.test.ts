// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { publishedDeclaration } from "../src/vana-ps-published-declarations.ts";
import { vanaSelectionDeclarationHooks } from "../src/vana-ps-selection-declarations.ts";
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

/** A server that accepts every declaration, makes a version current only the first time it sees it, and logs what it got. */
function acceptingServer() {
  const sent: string[] = [];
  const http = ((_url: string, init: { body: string }) => {
    const document = JSON.parse(init.body) as { declaration_version: string; streams: Array<{ name: string }> };
    sent.push(document.declaration_version);
    return Promise.resolve(
      Response.json({ version: document.declaration_version, digest: "d", streams: document.streams.map((row) => row.name) })
    );
  }) as unknown as typeof fetch;
  return { http, sent };
}

test("after the page render hooks restore the boot content, the authorization family names the restored version", async () => {
  const { http, sent } = acceptingServer();
  const baseUrl = "http://render-then-authorize.invalid";
  const selection = vanaSelectionDeclarationHooks({ baseUrl, http, operatorToken: "t" });
  const render = declarationPublisher({ baseUrl, http, operatorToken: "t" });
  assert.equal(await render.publish((boot) => ({ ...boot, display: { name: "Relabelled" } })), true);
  // A revised declaration is current, not the boot content: no restored version, and the family puts it back.
  assert.equal(selection.restoredRevision(), undefined);
  assert.equal(await render.restore(), true);
  const restored = sent.at(-1);
  // The product now stamps grants with the render hooks' restored version; the family must name that one.
  assert.equal(selection.restoredRevision(), restored);
  // The boot content is current, so the family's restore before the next case publishes nothing.
  await selection.restore();
  assert.equal(sent.at(-1), restored);
});

test("a render revision left in place is put back by the family's restore", async () => {
  const { http, sent } = acceptingServer();
  const baseUrl = "http://render-left-revised.invalid";
  const selection = vanaSelectionDeclarationHooks({ baseUrl, http, operatorToken: "t" });
  const render = declarationPublisher({ baseUrl, http, operatorToken: "t" });
  assert.equal(await render.publish((boot) => ({ ...boot, display: { name: "Relabelled" } })), true);
  const revised = sent.at(-1);
  await selection.restore();
  assert.notEqual(sent.at(-1), revised);
  assert.equal(selection.restoredRevision(), sent.at(-1));
});

test("submitting the held boot version again does not change the reported revision", async () => {
  const { http, sent } = acceptingServer();
  const baseUrl = "http://boot-resubmitted.invalid";
  const selection = vanaSelectionDeclarationHooks({ baseUrl, http, operatorToken: "t" });
  const render = declarationPublisher({ baseUrl, http, operatorToken: "t" });
  assert.equal(await render.restore(), true);
  const restored = sent.at(-1);
  // The source-kind probe posts the boot document under its own version, which the server already holds.
  await selection.hooks.declaredSourceKind?.();
  assert.equal(sent.at(-1), (vanaSelectionDeclaration() as { declaration_version: string }).declaration_version);
  assert.equal(selection.restoredRevision(), restored);
});
