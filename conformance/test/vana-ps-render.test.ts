// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { type PageRender, renderedDisplayValues, renderedFieldsOf } from "@pdpp/conformance-suite";
import { declarationPublisher } from "../src/vana-ps-render.ts";
import { vanaSelectionDeclaration } from "../src/vana-ps-selection.ts";

const sink = (name: string, text: string, structure = `<strong>${text}</strong>`) => ({
  elements: ["strong"],
  name,
  raw: `<strong>${text}</strong>`,
  structure,
  visibleText: text,
});

const render = (sinks: PageRender["sinks"], attributes: PageRender["attributes"] = []): PageRender => ({
  attributes,
  images: [],
  language: "en",
  monogram: null,
  sinks,
});

it("reports each sink that shows a client display name, masking the value in its structure", () => {
  const entries = renderedFieldsOf("client-display-name", "A & B < 3", render([sink("requester-name", "A & B < 3")]));
  assert.deepEqual(entries, [
    {
      context: "html-text:requester-name",
      elements: ["strong"],
      raw: "<strong>A & B < 3</strong>",
      structure: "<strong>{value}</strong>",
      value: "A & B < 3",
      visibleText: "A & B < 3",
    },
  ]);
});

it("reports what the page showed, not the submitted value, when the page changed the text", () => {
  const [entry] = renderedFieldsOf("client-display-name", "Fish &amp; Chips", render([sink("requester-name", "Fish & Chips")]));
  assert.equal(entry?.visibleText, "Fish & Chips");
  assert.equal(entry?.value, "Fish &amp; Chips");
});

it("reports nothing for a field the page shows in no sink", () => {
  assert.deepEqual(renderedFieldsOf("client-claim", "x", render([sink("requester-name", "x")])), []);
});

it("reports an attribute whose whole value is the submitted value", () => {
  const entries = renderedFieldsOf(
    "purpose-description",
    "x",
    render([], [{ element: "span", name: "title", raw: '<span title="x">', value: "x" }])
  );
  assert.equal(entries[0]?.context, "html-attribute:span.title");
});

it("reads a display value's language from the review only when the page rendered that text", () => {
  const review = {
    envelope: {
      review: {
        display_values: [
          { id: "streams[fixture_items].display.label", language: "es", value: "Entradas del cuaderno" },
          { id: "display.name", language: "FR", value: "Not on the page" },
        ],
      },
    },
    render: render([sink("stream-label:fixture_items", "Entradas del cuaderno"), sink("source-name", "Something else")]),
  };
  assert.deepEqual(renderedDisplayValues(review), [
    { language: "es", member: "streams.items.display.label", text: "Entradas del cuaderno" },
  ]);
});

it("restores the boot declaration as the current one, though the route never re-points to an earlier version", async () => {
  // As the product's registry: a new version becomes current; a version it already holds answers 200 and changes nothing.
  const held = new Map<string, Record<string, unknown>>();
  let current: Record<string, unknown> | undefined;
  const boot = vanaSelectionDeclaration() as Record<string, unknown>;
  held.set(String(boot.declaration_version), boot);
  current = boot;
  const http = (async (_url: string, init?: RequestInit) => {
    const document = JSON.parse(String(init?.body)) as Record<string, unknown>;
    const version = String(document.declaration_version);
    if (!held.has(version)) {
      held.set(version, document);
      current = document;
    }
    return new Response(JSON.stringify({ version, digest: "d" }), { status: 200 });
  }) as typeof fetch;
  const declarations = declarationPublisher({ baseUrl: "http://ps.invalid", http, operatorToken: "op" });
  assert.equal(await declarations.publish((doc) => ({ ...doc, display: { default_language: "FR" } })), true);
  assert.deepEqual((current?.display as Record<string, unknown>).default_language, "FR");
  assert.equal(await declarations.restore(), true);
  const { declaration_version: restoredVersion, ...restored } = current ?? {};
  const { declaration_version: bootVersion, ...bootContent } = boot;
  assert.notEqual(restoredVersion, bootVersion);
  assert.deepEqual(restored, bootContent);
});
