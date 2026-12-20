import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("the kit launcher records the actual launched Personal Server commit", () => {
  const launcher = readFileSync(new URL("../v3/launch", import.meta.url), "utf8");
  assert.match(launcher, /PRODUCT_BUILD_COMMIT="\$\{PDPP_VANA_TARGET_COMMIT:-\}"/u);
});
