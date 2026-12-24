// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk: the kit asks for a longer start than the pinned suite allows. The suite then refuses the kit before
// anything starts, and every part of a full run ends with no result.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("the kit's start limit is one the pinned suite accepts", () => {
  const schema = read("../node_modules/@pdpp/conformance-suite/schema/adapter-parameters-3.schema.json");
  const { startSeconds } = read("../v3/parameters.base.json").timings;
  assert.ok(startSeconds <= schema.properties.timings.properties.startSeconds.maximum);
});
