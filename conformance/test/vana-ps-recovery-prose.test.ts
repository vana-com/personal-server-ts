// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_RECOVERY_STATEMENT_CHARS, recoveryProse } from "../src/vana-ps-recovery-prose.ts";

test("recovery prose preserves the actual wording and whitespace", () => {
  const statement = "  Recovery wording.\nOne more sentence.  ";
  assert.deepEqual(recoveryProse(statement), { prose: [statement] });
});

test("a statement at the limit is retained whole and an oversized one is omitted", () => {
  const statement = "a".repeat(MAX_RECOVERY_STATEMENT_CHARS);
  assert.deepEqual(recoveryProse(statement), { prose: [statement] });
  assert.deepEqual(recoveryProse(statement + "b"), {});
});

test("an absent, empty or non-string statement is not evidence", () => {
  for (const invalid of [undefined, null, "", [], { statement: "not the field" }]) {
    assert.deepEqual(recoveryProse(invalid), {});
  }
});
