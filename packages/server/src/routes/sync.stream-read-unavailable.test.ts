import { describe, it, expect, vi } from "vitest";
import { pino } from "pino";
import {
  createTestWallet,
  buildWeb3SignedHeader,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import type { OwnedAccountStorageMode } from "@opendatalabs/personal-server-ts-core/api";
import type { LocalSync } from "@opendatalabs/personal-server-ts-core/localdb";
import { syncRoutes } from "./sync.js";

const logger = pino({ level: "silent" });
const SERVER_ORIGIN = "http://localhost:8080";
const owner = createTestWallet(0);

type SyncResult = Awaited<ReturnType<LocalSync["syncConnection"]>>;

// A failed per-file sync: POST /file/:id must return the underlying
// error, the connection id and the failed streams — not a bare error code.
// Fails on the pinned code, which returns only
// `{ error: { errorCode: "STREAM_READ_UNAVAILABLE" } }`.
describe("POST /file/:id failed per-file sync", () => {
  function createFailedSyncApp(result: SyncResult) {
    const modeBox = { current: "switched" };
    const syncConnection = vi.fn(async (_connectionId: string) => result);
    const read = vi.fn(async () => new Response("must not be read"));
    const app = syncRoutes({
      logger,
      serverOrigin: SERVER_ORIGIN,
      serverOwner: owner.address,
      gateway: undefined as never,
      syncManager: null,
      localSync: { syncConnection } as unknown as LocalSync,
      accountStorageMode: {
        read: () => modeBox.current,
      } as unknown as OwnedAccountStorageMode,
      localFile: async () => ({ connectionId: "conn-1", read }),
    });
    return { app, syncConnection, read };
  }

  async function postFile(app: ReturnType<typeof createFailedSyncApp>["app"]) {
    const auth = await buildWeb3SignedHeader({
      wallet: owner,
      aud: SERVER_ORIGIN,
      method: "POST",
      uri: "/file/file-1",
    });
    return app.request("/file/file-1", {
      method: "POST",
      headers: { authorization: auth },
    });
  }

  it("returns the sync error, connection id and failed streams", async () => {
    const { app, syncConnection, read } = createFailedSyncApp({
      error: "upstream sync failed",
      connectionId: "conn-1",
      published: [],
      failedStreams: [
        { stream: "stream-a", reason: "stream_partial" },
        { stream: "stream-b", reason: "upstream_timeout" },
      ],
    });
    const res = await postFile(app);
    expect(res.status).toBe(503);
    const json = await res.json();
    expect(json).toEqual({
      error: {
        errorCode: "STREAM_READ_UNAVAILABLE",
        message: "upstream sync failed",
        connectionId: "conn-1",
        failedStreams: [
          { stream: "stream-a", reason: "stream_partial" },
          { stream: "stream-b", reason: "upstream_timeout" },
        ],
      },
    });
    expect(syncConnection).toHaveBeenCalledWith("conn-1");
    expect(read).not.toHaveBeenCalled();
  });

  it("omits failedStreams when the failed sync reports none", async () => {
    const { app } = createFailedSyncApp({
      error: "upstream sync failed",
      connectionId: "conn-1",
      published: [],
    });
    const res = await postFile(app);
    expect(res.status).toBe(503);
    const json = await res.json();
    expect(json).toEqual({
      error: {
        errorCode: "STREAM_READ_UNAVAILABLE",
        message: "upstream sync failed",
        connectionId: "conn-1",
      },
    });
    expect("failedStreams" in json.error).toBe(false);
  });
});
