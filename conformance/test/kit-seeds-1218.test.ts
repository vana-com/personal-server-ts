// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's `disclosureTemplate` is the wording the suite compares the final review with. Each sentence it lists for a facet
// must be one the kit's own `disclosure` patterns tag with that facet, so the two statements of the same wording agree; the
// kit also names the operator source and where the producer's decision is in its ingest reply.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const { disclosureTemplate: template } = read("../v3/parts/disclosure-template.json") as {
  disclosureTemplate: { language: string; accepted: Record<string, string[]>; preventionClaims: string[]; retention: { terms: { max_duration: string }; wording: string[] }[] };
};
const { disclosure } = read("../v3/parts/pages.json") as { disclosure: { language: string; facets: Record<string, string[]> } };

test("the template and the page declaration use one language", () => {
  assert.equal(template.language, disclosure.language);
});

test("each accepted sentence is tagged, by the kit's own patterns, with the facet it is listed under", () => {
  for (const [facet, sentences] of Object.entries(template.accepted)) {
    for (const sentence of sentences) {
      const patterns = disclosure.facets[facet] ?? [];
      assert.ok(patterns.some((source) => new RegExp(source, "iu").test(sentence)), `${facet}: ${sentence}`);
    }
  }
});

test("each retention sentence is tagged retention-limit-bounds, and the product has no prevention claim", () => {
  assert.equal(template.retention.length, 8);
  for (const { wording } of template.retention) {
    assert.ok(wording.every((text) => disclosure.facets["retention-limit-bounds"]?.some((source) => new RegExp(source, "iu").test(text))), wording.join());
  }
  assert.deepEqual(template.preventionClaims, []);
});

test("the kit names the operator source and where the producer's decision is in the ingest reply", () => {
  const res = read("../v3/parts/res.json") as { sourceAliases: Record<string, string> };
  const { producerReceipt } = read("../v3/parts/operator.json") as { producerReceipt: Record<string, string> };
  assert.equal(res.sourceAliases["https://pdpp-conformance.invalid/source/operator"], "https://pdpp-conformance.invalid/source/operator");
  assert.deepEqual(Object.keys(producerReceipt).sort(), ["accepted", "conflict", "duplicate", "flag", "outcome"]);
  const operator = read("../v3/server-declarations/conformance-operator.json") as { streams: { name: string; semantics: string }[] };
  assert.deepEqual(operator.streams.map(({ name, semantics }) => [name, semantics]), [["operator_append", "append_only"], ["operator_mutable", "mutable_state"]]);
});
