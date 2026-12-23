// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-30: the kit declares the private identifiers only it knows that a refused minimum must not name — another source
// the deployment holds and a seeded record key — so the suite can bind `selectionFixture.minimumRefusal` on the kit
// path. The suite adds the fixture instance and undeclared field it seeded itself.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const readJson = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("the kit declares the minimum-refusal source and record the request does not name", () => {
  const base = readJson("../v3/parameters.base.json") as { minimumRefusal?: { source?: string; record?: string } };
  assert.deepEqual(base.minimumRefusal, { source: "https://registry.pdpp.dev/connectors/spotify", record: "r1" });
});
