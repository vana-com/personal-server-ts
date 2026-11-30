import { expect, it } from "vitest";

import { streamReadScope } from "./routing.js";

it("rejects Unicode control characters in a logical stream read name", () => {
  expect(streamReadScope("pdpp.fixture.items")).toBe("pdpp.fixture.items");
  expect(streamReadScope("pdpp.fixture.items\u0085suffix")).toBeNull();
  expect(streamReadScope("pdpp.fixture.items\u009fsuffix")).toBeNull();
});
