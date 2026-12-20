import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("the kit selects the Personal Server health endpoint, not authorization metadata", () => {
  const { addresses } = JSON.parse(readFileSync(new URL("../v3/parameters.base.json", import.meta.url), "utf8"));
  assert.equal(addresses.health, "{rs}/health");
});
