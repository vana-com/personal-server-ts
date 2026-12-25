import { expect, it, vi } from "vitest";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import { streamSyncReadStatusRoutes } from "./stream-sync-read-status.js";

it("answers unavailable when the fallback read-status port fails", async () => {
  const accessToken = "fixture-read-status";
  const status = vi.fn(() => {
    throw new Error("synthetic status storage failure");
  });
  const route = streamSyncReadStatusRoutes({
    serverOrigin: "http://127.0.0.1",
    serverOwner: "0x1111111111111111111111111111111111111111",
    gateway: {} as GatewayClient,
    accessToken,
    streamSyncRead: { resolve: vi.fn(), status },
  });
  route.onError((error, c) =>
    error instanceof ProtocolError
      ? c.json(error.toJSON(), error.code as 503)
      : c.json({ error: String(error) }, 500),
  );
  const res = await route.request("/", {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  expect(res.status).toBe(503);
  const body = await res.json();
  expect(body).toMatchObject({
    error: {
      errorCode: "STREAM_READ_UNAVAILABLE",
      message: "Stream sync is unavailable",
    },
  });
  expect(body).not.toHaveProperty("streams");
  expect(status).toHaveBeenCalledOnce();
});
