import { expect, it, vi } from "vitest";
import { isOwnAppRead } from "./own-app.js";

it("reports an invalid own-app response without echoing its malformed body", async () => {
  vi.stubGlobal(
    "fetch",
    async () => new Response("fixture HTML instead of JSON"),
  );
  try {
    await expect(
      isOwnAppRead({
        accountUrl: "https://account.test",
        appAddress: "0xAa",
        dataOwner: "0xBb",
        chainId: 14800,
      }),
    ).rejects.toMatchObject({ message: "Invalid own-app evidence" });
  } finally {
    vi.unstubAllGlobals();
  }
});
