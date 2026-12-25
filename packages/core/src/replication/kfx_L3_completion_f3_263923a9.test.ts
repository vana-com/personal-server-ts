import assert from "node:assert/strict";
import { test } from "vitest";
import { selectStreamCompletion } from "./completion.js";
import { binding, identity } from "./fixtures.js";

test("rejects mixed stream identity even when a conflicting variant is seen first", () => {
  const first = {
    ...identity,
    connectionId: "c-a",
    kind: "stream-invalidate" as const,
    declaration: binding,
    revision: { counter: 11, writerId: "w", operationId: "invalidate" },
  };
  const variant = { ...first, revision: { ...first.revision, counter: 12 } };
  const foreign = {
    ...first,
    connectionId: "c-b",
    revision: { ...first.revision, operationId: "other" },
  };

  for (const ordered of [
    [first, variant, foreign],
    [first, foreign, variant],
    [variant, first, foreign],
    [variant, foreign, first],
    [foreign, first, variant],
    [foreign, variant, first],
  ]) {
    assert.throws(
      () => selectStreamCompletion(ordered),
      /mixed completion identities/,
    );
  }
  assert.equal(selectStreamCompletion([first, variant]), null);
});
