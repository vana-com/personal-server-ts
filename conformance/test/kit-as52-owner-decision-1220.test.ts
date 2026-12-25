import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("the kit declares the owner-decision base on the authorization server, with no case values", () => {
  const { addresses } = JSON.parse(readFileSync(new URL("../v3/parts/auth.json", import.meta.url), "utf8"));
  assert.equal(addresses.ownerDecision, "{as}/authorize");
});
