import { afterEach, describe, expect, it, vi } from "vitest";
import { createSyncManager } from "../sync/engine/sync-manager.js";
import {
  closeWorldDrivers,
  world,
  CONNECTOR,
  OWNER,
} from "../../../server/src/localdb/log-world.test-utils.js";

vi.mock("../sync/workers/upload.js", () => ({
  uploadAll: vi.fn(async () => {}),
}));
vi.mock("../sync/workers/download.js", () => ({
  downloadAll: vi.fn(async () => {}),
  downloadScopes: vi.fn(async () => {}),
}));
vi.mock("../sync/workers/lost-data-points.js", () => ({
  requeueLostDataPoints: vi.fn(async () => ({ requeued: [], failed: [] })),
}));

afterEach(closeWorldDrivers);

describe("connection delete and manager queue order", () => {
  it("settles a zero-pin delete and switched apply on the real queues", async () => {
    let cleanupEntered!: () => void;
    const onCleanup = new Promise<void>(
      (resolve) => (cleanupEntered = resolve),
    );
    let allowCleanup!: () => void;
    const cleanupAllowed = new Promise<void>(
      (resolve) => (allowCleanup = resolve),
    );
    let applyEntered!: () => void;
    const onApply = new Promise<void>((resolve) => (applyEntered = resolve));
    let applyTimedOut = false;
    const w = await world({ streams: 1 });
    const d = await w.device("queue-order", {
      eraseLegacy: async () => {
        cleanupEntered();
        await cleanupAllowed;
        await manager.deleteScope("instagram.profile");
      },
    });
    await d.begin("unpublished", { connect: true });

    const manager = createSyncManager(
      {
        storage: {
          findUnsynced: () => [],
          listVersions: () => [],
          deleteScope: async () => 0,
        } as never,
        storageAdapter: {} as never,
        gateway: {} as never,
        signer: {} as never,
        keyring: { legacyMasterSig: new Uint8Array(32) },
        serverOwner: OWNER,
        logger: {
          info() {},
          error() {},
          warn() {},
          debug() {},
          trace() {},
          fatal() {},
        } as never,
      },
      {
        storage: {} as never,
        storageAdapter: {} as never,
        gateway: {} as never,
        cursor: { read: async () => null, write: async () => {} } as never,
        keyring: { legacyMasterSig: new Uint8Array(32) },
        serverOwner: OWNER,
        logger: {
          info() {},
          error() {},
          warn() {},
          debug() {},
          trace() {},
          fatal() {},
        } as never,
      },
      {
        accountStorageMode: { read: () => "switched" },
        localSync: {
          cycle: async () => {
            applyEntered();
            const timed = Symbol("apply timeout");
            const result = await Promise.race([
              d.sync.cycle(),
              new Promise<typeof timed>((resolve) =>
                setTimeout(() => resolve(timed), 1_500),
              ),
            ]);
            if (result === timed) applyTimedOut = true;
          },
          applyDelta: async () => ({}) as never,
        },
      },
    );

    const deletion = d.sync.deleter.requestConnectionDelete(CONNECTOR);
    await onCleanup;
    const applying = manager.trigger();
    await onApply;
    allowCleanup();

    const timeout = new Promise<never>((_, reject) =>
      setTimeout(
        () => reject(new Error("delete/apply did not settle within 3 seconds")),
        3_000,
      ),
    );
    await Promise.race([Promise.all([deletion, applying]), timeout]);
    expect(applyTimedOut).toBe(false);
    await d.sync.cycle();
    await d.sync.close();
  });
});
