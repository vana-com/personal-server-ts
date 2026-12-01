import { expect, it, vi } from "vitest";
import { createInventoryWriters } from "../sync/inventory-writers.js";
import {
  handlePersonalServerDataRequest,
  type PersonalServerDataApiDeps,
} from "./index.js";

it("tracks a direct data write through an authorization failure", async () => {
  const inventoryWriters = createInventoryWriters();
  let rejectAuth!: (error: Error) => void;
  const authorizeOwner = vi.fn(
    () =>
      new Promise<never>((_, reject) => {
        rejectAuth = reject;
      }),
  );
  const deps = {
    inventoryWriters,
    auth: { authorizeOwner },
  } as unknown as PersonalServerDataApiDeps;
  const before = inventoryWriters.snapshot();
  const request = handlePersonalServerDataRequest(
    new Request("https://fixture.test/v1/data/test.scope", { method: "POST" }),
    deps,
    { basePath: "/v1/data" },
  );
  await vi.waitFor(() => expect(authorizeOwner).toHaveBeenCalled());
  expect(inventoryWriters.snapshot().active).toBe(1);
  rejectAuth(new Error("refused"));
  await request;
  const after = inventoryWriters.snapshot();
  expect(after.active).toBe(0);
  expect(after.generation).not.toBe(before.generation);
});
