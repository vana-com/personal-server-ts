// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

test("the display capture requests the fixture declaration that is being revised", async () => {
  // Evaluate only the request construction; no declaration, request, or page is
  // sent. A source accepted by this unit test is not proof of a rendered sink.
  const code = readFileSync(
    new URL("../_suite/src/harness/families/flip-auth-pushed-selection.ts", import.meta.url),
    "utf8"
  );
  const start = code.indexOf("  const renderDetail =");
  const end = code.indexOf("  /** Push one synthetic request", start);
  assert.ok(start >= 0 && end > start);

  const suiteSource = "local-selection-source";
  const generalSource = "other-general-seed";
  const productAliases = new Map([[suiteSource, "fixture:selection"], [generalSource, "fixture:general"]]);
  const renderDetail = runInNewContext(stripTypeScriptTypes(code.slice(start, end)) + "\nrenderDetail", {
    run: { productAliases },
    SELECTION_FIXTURE: { source: suiteSource, stream: "fixture-notes", minimum: "fixture-title" },
    parts: { sourceId: async () => generalSource },
    productSourceId: (run: { productAliases: Map<string, string> }, name: string) => run.productAliases.get(name),
    selectionDetail: (request: unknown, source: string) => ({ request, source }),
  });
  const detail = await renderDetail({ purpose_description: "Ordinary consent text" });
  assert.equal(detail.source, "fixture:selection");
  assert.equal(detail.request.streams[0].name, "fixture-notes");
  assert.equal(detail.request.streams[0].fields[0], "fixture-title");
  assert.equal(detail.purpose_description, "Ordinary consent text");
});
