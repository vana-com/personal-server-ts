import { expect, it, vi } from "vitest";
import {
  streamSyncRunsRoutes,
  type StreamSyncRunsRouteDeps,
} from "./stream-sync-runs.js";

it("answers too large even when upstream cancellation rejects", async () => {
  const token = "oversize-fixture";
  const put = vi.fn();
  const app = streamSyncRunsRoutes({
    serverOrigin: "http://127.0.0.1",
    serverOwner: `0x${"12".repeat(20)}` as const,
    gateway: {
      getServer: vi.fn().mockResolvedValue(null),
    } as unknown as StreamSyncRunsRouteDeps["gateway"],
    accessToken: token,
    intake: {} as StreamSyncRunsRouteDeps["intake"],
    blobs: { put } as unknown as StreamSyncRunsRouteDeps["blobs"],
  });
  const request = new Request("http://127.0.0.1/run/blobs/" + "a".repeat(64), {
    method: "PUT",
    headers: { authorization: `Bearer ${token}` },
    body: "bounded fixture",
  });
  const cancel = vi
    .fn()
    .mockRejectedValue(new Error("inert upstream cancel failure"));
  const releaseLock = vi.fn();
  // This test exercises declared chunk length, not a large allocation or network upload.
  Object.defineProperty(request.body!, "getReader", {
    value: () => ({
      read: vi.fn().mockResolvedValue({
        done: false,
        value: { byteLength: 32 * 1024 * 1024 + 1 },
      }),
      cancel,
      releaseLock,
    }),
  });
  const response = await app.fetch(request);
  expect(response.status).toBe(413);
  expect(await response.json()).toEqual({ error: "too_large" });
  expect(cancel).toHaveBeenCalledOnce();
  expect(releaseLock).toHaveBeenCalledOnce();
  expect(put).not.toHaveBeenCalled();
});
