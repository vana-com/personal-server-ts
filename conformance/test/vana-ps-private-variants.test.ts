// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import { vanaSelectionDeclarationHooks } from "../src/vana-ps-selection-declarations.ts";

type Doc = {
  declaration_version: string;
  views?: { name: string; fields: string[] }[];
  selection_presets?: unknown;
  streams: { name: string; views?: unknown; consent_time_field?: string }[];
};

async function published(state: Parameters<ReturnType<typeof vanaSelectionDeclarationHooks>["arrangeVariant"]>[0]) {
  const posts: Doc[] = [];
  const http = (async (_url: string, init: RequestInit) => {
    const doc = JSON.parse(String(init.body)) as Doc;
    posts.push(doc);
    return Response.json({
      version: doc.declaration_version,
      digest: "d",
      streams: doc.streams.map((stream) => stream.name),
    });
  }) as unknown as typeof fetch;
  const { arrangeVariant } = vanaSelectionDeclarationHooks({ baseUrl: "http://ps.test", http, operatorToken: "op" });
  await arrangeVariant(state);
  return posts[0] as Doc;
}

const main = (doc: Doc) => doc.streams.find((stream) => stream.name === FIXTURE.stream);

test("base declares the view at source level and keeps the time field", async () => {
  const doc = await published("base");
  assert.deepEqual(doc.views?.map((view) => view.name), ["summary"]);
  assert.equal(main(doc)?.views, undefined);
  assert.ok(main(doc)?.consent_time_field);
});

test("each variant lacks exactly one thing", async () => {
  const time = await published("temporal-capability");
  assert.equal(main(time)?.consent_time_field, undefined);
  assert.deepEqual(time.views?.map((view) => view.name), ["summary"]);
  const view = await published("view-availability");
  assert.equal(view.views, undefined);
  assert.ok(main(view)?.consent_time_field);
  const accepted = await published("declaration-acceptance");
  assert.equal(main(accepted), undefined);
});

test("a declaration the product refuses stops the control", async () => {
  const http = (async () => new Response("{}", { status: 400 })) as unknown as typeof fetch;
  const { arrangeVariant } = vanaSelectionDeclarationHooks({ baseUrl: "http://ps.test", http, operatorToken: "op" });
  await assert.rejects(arrangeVariant("base"));
});
