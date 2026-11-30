import { expect, it, vi } from "vitest";
import {
  streamSyncRunsRoutes,
  type StreamSyncRunsRouteDeps,
} from "./stream-sync-runs.js";

async function oversizeResponse(cancel: () => Promise<void>) {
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
  const cancelSpy = vi.fn(cancel);
  const releaseLock = vi.fn();
  // This test exercises declared chunk length, not a large allocation or network upload.
  Object.defineProperty(request.body!, "getReader", {
    value: () => ({
      read: vi.fn().mockResolvedValue({
        done: false,
        value: { byteLength: 32 * 1024 * 1024 + 1 },
      }),
      cancel: cancelSpy,
      releaseLock,
    }),
  });
  const response = await app.fetch(request);
  return { response, cancel: cancelSpy, releaseLock, put };
}

it("answers too large even when upstream cancellation rejects", async () => {
  const { response, cancel, releaseLock, put } = await oversizeResponse(() =>
    Promise.reject(new Error("inert upstream cancel failure")),
  );
  expect(response.status).toBe(413);
  expect(await response.json()).toEqual({ error: "too_large" });
  expect(cancel).toHaveBeenCalledOnce();
  expect(releaseLock).toHaveBeenCalledOnce();
  expect(put).not.toHaveBeenCalled();
});

it("answers too large without waiting for upstream cancellation to settle", async () => {
  const answered = Symbol("answered");
  const outcome = await Promise.race([
    oversizeResponse(() => new Promise<void>(() => undefined)),
    new Promise<symbol>((resolve) => setTimeout(resolve, 1000, answered)),
  ]);
  expect(outcome).not.toBe(answered);
  const { response, cancel, put } = outcome as Awaited<
    ReturnType<typeof oversizeResponse>
  >;
  expect(response.status).toBe(413);
  expect(await response.json()).toEqual({ error: "too_large" });
  expect(cancel).toHaveBeenCalledOnce();
  expect(put).not.toHaveBeenCalled();
});
