import { expect, it, vi } from "vitest";
import { verifyTunnelUrl } from "./verify.js";

it("verifies the same health endpoint when the supplied public URL ends in a slash", async () => {
  const fetchFn = vi.fn<typeof fetch>(
    async (input) =>
      new Response(null, {
        status: String(input) === "https://fixture.invalid/health" ? 200 : 404,
      }),
  );
  const result = await verifyTunnelUrl("https://fixture.invalid/", {
    fetchFn,
    maxAttempts: 1,
  });
  expect(result).toEqual({ reachable: true, attempts: 1 });
  expect(fetchFn).toHaveBeenCalledWith("https://fixture.invalid/health", {
    signal: expect.any(AbortSignal),
  });
});
