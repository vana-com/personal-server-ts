import { expect, it } from "vitest";
import { hashTypedKey, resolveLegacyIntegerKey } from "./legacy-typed-key.js";

it("preserves the unique historical tuple for an exact decimal spelling", () => {
  const old = ["post", 5];
  expect(
    resolveLegacyIntegerKey(["post", "5"], new Set([hashTypedKey(old)])),
  ).toEqual(old);
  expect(
    resolveLegacyIntegerKey(["post", "05"], new Set([hashTypedKey(old)])),
  ).toBeNull();
});

it("refuses two stored identities instead of preferring either typed hash", () => {
  const text = ["post", "5"];
  const numeric = ["post", 5];
  const stored = new Set([hashTypedKey(text), hashTypedKey(numeric)]);
  expect(resolveLegacyIntegerKey(text, stored)).toBeNull();
});
