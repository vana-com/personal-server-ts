import { expect, it, vi } from "vitest";
import { isOwnAppRead } from "./own-app.js";

it("stops reading oversized Account eligibility evidence", async () => {
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(" ".repeat(128 * 1024)));
    },
    pull(controller) {
      controller.enqueue(
        new TextEncoder().encode(
          JSON.stringify({
            object: "own_app_read_eligibility",
            appAddress: "0xapp",
            dataOwner: "0xowner",
            network: "moksha",
            eligibility: "eligible",
          }),
        ),
      );
      controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  using _fetch = vi
    .spyOn(globalThis, "fetch")
    .mockResolvedValue(new Response(body));
  await expect(
    isOwnAppRead({
      accountUrl: "https://account.example",
      appAddress: "0xapp",
      dataOwner: "0xowner",
      chainId: 14800,
    }),
  ).rejects.toThrow(/too large/i);
  expect(cancelled).toBe(true);
});
