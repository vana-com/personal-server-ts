import { describe, expect, it } from "vitest";
import { createInMemoryPdppGrantBindingStore } from "./pdpp-binding-store.js";
import type { PdppGrantBinding } from "./pdpp-binding.js";

describe("grant binding presentation with ISO offsets", () => {
  it("orders by instant and uses grant ID when offsets name the same instant", () => {
    const store = createInMemoryPdppGrantBindingStore();
    const row: PdppGrantBinding = {
      pdppGrantId: "a",
      permission: { chainId: 1, contractAddress: "0x1", permissionId: "1" },
      ownerAddress: "0x2",
      granteeAddress: "0x3",
      pdppClientId: "fixture-client",
      granteeId: "fixture-builder",
      grantVersion: "1",
      boundAt: "2026-01-02T00:30:00+02:00",
    };
    store.putBinding({
      ...row,
      pdppGrantId: "b",
      boundAt: "2026-01-01T22:30:00Z",
    });
    store.putBinding({
      ...row,
      pdppGrantId: "c",
      boundAt: "2026-01-01T23:00:00Z",
    });
    store.putBinding(row);

    expect(
      store
        .getBindingsForPermission(row.permission)
        .map((binding) => binding.pdppGrantId),
    ).toEqual(["a", "b", "c"]);
  });
});
