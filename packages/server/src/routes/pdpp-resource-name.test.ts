import assert from "node:assert/strict";
import { it } from "vitest";
import { pdppProtectedResourceMetadata } from "./pdpp-well-known.js";

it("supplies a useful default resource name and respects a configured display name", () => {
  const resource = "https://fixture.invalid";
  const base = { resource, coreQueryBase: "/v1" };
  assert.equal(pdppProtectedResourceMetadata(base).resource_name, "Personal Server");
  assert.equal(
    pdppProtectedResourceMetadata({ ...base, resourceName: "  Household Server  " })
      .resource_name,
    "Household Server",
  );
  assert.equal(pdppProtectedResourceMetadata(base).resource, resource);
});
