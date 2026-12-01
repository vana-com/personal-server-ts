import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

import { DeleteCleanupFailedError } from "../workers/delete.js";
import type { UploadWorkerDeps } from "../workers/upload.js";
import type { DownloadWorkerDeps } from "../workers/download.js";
import type { StorageAdapter } from "../../storage/adapters/interface.js";
import type { GatewayClient } from "@opendatalabs/vana-sdk/browser";
import type { ServerSigner } from "../../signing/signer.js";
import type { SyncCursor } from "../cursor.js";
import type { Logger } from "../../logger/index.js";
import type {
  DataStoragePort,
  PendingBlobDeletion,
} from "../../ports/index.js";
import {
  createMemoryUploadAttemptStore,
  UPLOAD_ATTEMPTS_RESET_NOTICE,
  uploadAttemptKey,
  type UploadAttemptStore,
} from "../upload-attempts.js";
import { createMemoryPendingBlobDeletionStore } from "../pending-blob-deletions.js";

// Mock workers so we control their behavior
vi.mock("../workers/upload.js", () => ({
  uploadAll: vi.fn(),
}));

vi.mock("../workers/download.js", () => ({
  downloadAll: vi.fn(),
  downloadScopes: vi.fn(),
}));

vi.mock("../workers/lost-data-points.js", () => ({
  requeueLostDataPoints: vi.fn(async () => ({ requeued: [], failed: [] })),
}));

import { uploadAll } from "../workers/upload.js";
import { downloadAll, downloadScopes } from "../workers/download.js";
import { requeueLostDataPoints } from "../workers/lost-data-points.js";
import { createSyncManager } from "./sync-manager.js";
import { createUploadStateTracker } from "../upload-state.js";
import { deltaToCycle } from "./local-sync.test-helper.js";

function makeMockLogger(): Logger {
  return {
    info: vi.fn(),
    error: vi.fn(),
    warn: vi.fn(),
    debug: vi.fn(),
    trace: vi.fn(),
    fatal: vi.fn(),
  } as unknown as Logger;
}

function makeMockUploadDeps(): UploadWorkerDeps {
  const mockStorage: Partial<DataStoragePort> = {
    findUnsynced: vi.fn().mockReturnValue([]),
    updateFileId: vi.fn().mockReturnValue(true),
  };

  return {
    storage: mockStorage as DataStoragePort,
    storageAdapter: {} as StorageAdapter,
    gateway: {} as GatewayClient,
    signer: {} as ServerSigner,
    masterKey: new Uint8Array(65).fill(0xaa),
    serverOwner: "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12",
    logger: makeMockLogger(),
  };
}

function makeMockDownloadDeps(): DownloadWorkerDeps {
  const mockCursor: SyncCursor = {
    read: vi.fn().mockResolvedValue(null),
    write: vi.fn().mockResolvedValue(undefined),
  };

  return {
    storage: {} as DataStoragePort,
    storageAdapter: {} as StorageAdapter,
    gateway: {} as GatewayClient,
    cursor: mockCursor,
    masterKey: new Uint8Array(65).fill(0xaa),
    serverOwner: "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12",
    logger: makeMockLogger(),
  };
}

describe("SyncManager", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
    (uploadAll as ReturnType<typeof vi.fn>).mockResolvedValue([]);
    (downloadAll as ReturnType<typeof vi.fn>).mockResolvedValue([]);
    (downloadScopes as ReturnType<typeof vi.fn>).mockResolvedValue([]);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("tracks a sync cycle until a failed download settles", async () => {
    let started!: () => void;
    let fail!: (error: Error) => void;
    const entered = new Promise<void>((resolve) => {
      started = resolve;
    });
    vi.mocked(downloadAll).mockImplementation(async () => {
      started();
      return await new Promise<never>((_, reject) => {
        fail = reject;
      });
    });
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
    );
    const before = manager.getStatus().inventory;
    const cycle = manager.trigger();
    await entered;
    expect(manager.getStatus().inventory.active).toBeGreaterThan(0);
    fail(new Error("download failed"));
    await cycle;
    const after = manager.getStatus().inventory;
    expect(after.active).toBe(0);
    expect(after.generation).not.toBe(before.generation);
  });

  it("keeps an explicit Off on the legacy download path when a database hook exists", async () => {
    const download = makeMockDownloadDeps();
    const apply = vi.fn(async () => {});
    download.localSync = { apply };
    const cycle = vi.fn(async () => {});
    const manager = createSyncManager(makeMockUploadDeps(), download, {
      accountStorageMode: { read: () => "unswitched" },
      localSync: { cycle, applyDelta: deltaToCycle },
      transferMode: "download-only",
    });
    try {
      await manager.trigger();
      expect(downloadAll).toHaveBeenCalled();
      expect(vi.mocked(downloadAll).mock.calls[0][0].localSync).toBeUndefined();
      expect(apply).not.toHaveBeenCalled();
      expect(cycle).not.toHaveBeenCalled();
    } finally {
      await manager.stop();
    }
  });

  it("records an undefined download rejection and permits a later cycle", async () => {
    const download = makeMockDownloadDeps();
    const apply = vi.fn().mockRejectedValue(undefined);
    download.localSync = { apply };
    vi.mocked(downloadAll).mockImplementation(async (deps) => {
      await deps.localSync!.apply();
      return [];
    });
    const manager = createSyncManager(makeMockUploadDeps(), download, {
      transferMode: "download-only",
    });
    try {
      await expect(manager.trigger()).resolves.toBeUndefined();
      expect(manager.getStatus().errors).toEqual([
        expect.objectContaining({
          message: "Download cycle failed: undefined",
        }),
      ]);
      apply.mockResolvedValue(undefined);
      await expect(manager.trigger()).resolves.toBeUndefined();
      expect(apply).toHaveBeenCalledTimes(2);
    } finally {
      await manager.stop();
    }
  });

  it("falls back after an undefined startup hydration rejection", async () => {
    const download = makeMockDownloadDeps();
    download.localSync = { apply: vi.fn().mockRejectedValue(undefined) };
    vi.mocked(downloadScopes).mockImplementation(async (deps) => {
      await deps.localSync!.apply();
      return [];
    });
    const manager = createSyncManager(makeMockUploadDeps(), download, {
      transferMode: "download-only",
      hydrateScopes: ["example.records"],
    });
    try {
      await expect(manager.trigger()).resolves.toBeUndefined();
      expect(downloadAll).toHaveBeenCalledOnce();
      expect(manager.getStatus().hydratedScopes).toEqual([]);
      expect(download.logger.warn).toHaveBeenCalledWith(
        { error: "undefined" },
        "Scope hydration failed; continuing with full sync",
      );
    } finally {
      await manager.stop();
    }
  });

  it("start() triggers an immediate sync cycle", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
    });

    manager.start();

    // Flush microtasks to let the immediate cycle complete
    await vi.advanceTimersByTimeAsync(0);

    expect(uploadAll).toHaveBeenCalledTimes(1);
    expect(downloadAll).toHaveBeenCalledTimes(1);

    await manager.stop();
  });

  describe("stream sync write flag", () => {
    it("runs only the legacy upload when streamSync.write is off", async () => {
      const publisher = { cycle: vi.fn(async () => ({ runs: [] })) };
      const manager = createSyncManager(
        makeMockUploadDeps(),
        makeMockDownloadDeps(),
        { pollInterval: 60_000, streamSync: { write: false, publisher } },
      );
      manager.start();
      await vi.advanceTimersByTimeAsync(0);
      expect(uploadAll).toHaveBeenCalledTimes(1);
      expect(publisher.cycle).not.toHaveBeenCalled();
      await manager.stop();
    });

    it("publishes after the legacy upload when streamSync.write is on", async () => {
      const order: string[] = [];
      (uploadAll as ReturnType<typeof vi.fn>).mockImplementation(async () => {
        order.push("legacy");
        return [];
      });
      const publisher = {
        cycle: vi.fn(async () => {
          order.push("stream-sync");
          return { runs: [] };
        }),
      };
      const manager = createSyncManager(
        makeMockUploadDeps(),
        makeMockDownloadDeps(),
        { pollInterval: 60_000, streamSync: { write: true, publisher } },
      );
      manager.start();
      await vi.advanceTimersByTimeAsync(0);
      expect(order).toEqual(["legacy", "stream-sync"]);
      await manager.stop();
    });

    it("reports a failed stream-sync publish without failing the cycle", async () => {
      const publisher = {
        cycle: vi.fn(async () => {
          throw new Error("registry down");
        }),
      };
      const manager = createSyncManager(
        makeMockUploadDeps(),
        makeMockDownloadDeps(),
        { pollInterval: 60_000, streamSync: { write: true, publisher } },
      );
      manager.start();
      await vi.advanceTimersByTimeAsync(0);
      expect(downloadAll).toHaveBeenCalledTimes(1);
      expect(manager.getStatus().errors).toEqual([
        expect.objectContaining({
          message: "Stream sync publish failed: registry down",
        }),
      ]);
      await manager.stop();
    });
  });

  it("publishes boot hydration before the full download cycle resolves", async () => {
    let releaseFullDownload!: () => void;
    const fullDownload = new Promise<never[]>((resolve) => {
      releaseFullDownload = () => resolve([]);
    });
    (downloadAll as ReturnType<typeof vi.fn>).mockReturnValue(fullDownload);
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      {
        hydrateScopes: ["chatgpt.conversations"],
        transferMode: "download-only",
      },
    );

    manager.start();
    await vi.waitFor(() => expect(downloadAll).toHaveBeenCalledOnce());

    expect(downloadScopes).toHaveBeenCalledWith(
      expect.anything(),
      ["chatgpt.conversations"],
      { retryMemory: expect.anything() },
    );
    expect(manager.getStatus()).toMatchObject({
      syncing: true,
      hydratedScopes: ["chatgpt.conversations"],
      lastSync: null,
    });

    releaseFullDownload();
    await manager.stop();
  });

  it("keeps full-cycle startup behavior when no hydration scopes are set", async () => {
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      { transferMode: "download-only" },
    );

    manager.start();
    await vi.advanceTimersByTimeAsync(0);

    expect(downloadScopes).not.toHaveBeenCalled();
    expect(downloadAll).toHaveBeenCalledOnce();
    expect(manager.getStatus().hydratedScopes).toEqual([]);
    await manager.stop();
  });

  it("falls back to the full cycle when boot hydration fails", async () => {
    const downloadDeps = makeMockDownloadDeps();
    (downloadScopes as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error("gateway unavailable"),
    );
    const manager = createSyncManager(makeMockUploadDeps(), downloadDeps, {
      hydrateScopes: ["chatgpt.conversations"],
      transferMode: "download-only",
    });

    await manager.trigger();

    expect(downloadAll).toHaveBeenCalledOnce();
    expect(manager.getStatus()).toMatchObject({
      hydratedScopes: [],
      errors: [],
    });
    expect(downloadDeps.logger.warn).toHaveBeenCalledWith(
      { error: "gateway unavailable" },
      "Scope hydration failed; continuing with full sync",
    );
  });

  it("runs download-only cycles when uploads are disabled", async () => {
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      { transferMode: "download-only" },
    );

    manager.start();
    await vi.advanceTimersByTimeAsync(0);

    expect(uploadAll).not.toHaveBeenCalled();
    expect(downloadAll).toHaveBeenCalledTimes(1);
  });

  it("stop() prevents further cycles", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 10_000,
    });

    manager.start();

    // Flush the immediate cycle
    await vi.advanceTimersByTimeAsync(0);
    expect(uploadAll).toHaveBeenCalledTimes(1);

    await manager.stop();

    // Advance past multiple intervals — should NOT trigger another cycle
    await vi.advanceTimersByTimeAsync(50_000);

    expect(uploadAll).toHaveBeenCalledTimes(1);
    expect(manager.running).toBe(false);
  });

  it("trigger() runs a cycle immediately", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
    });

    await manager.trigger();

    expect(uploadAll).toHaveBeenCalledTimes(1);
    expect(downloadAll).toHaveBeenCalledTimes(1);
  });

  it("restarts polling after a manual trigger rejects", async () => {
    const pollInterval = 60_000;
    let calls = 0;
    let failNext = false;
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      {
        pollInterval,
        async canSync(): Promise<{ ok: true }> {
          calls += 1;
          if (failNext) {
            failNext = false;
            throw new Error("cycle broke");
          }
          return { ok: true };
        },
      },
    );
    try {
      manager.start();
      await vi.advanceTimersByTimeAsync(0);
      failNext = true;
      await expect(manager.trigger()).rejects.toThrow("cycle broke");
      const before = calls;
      await vi.advanceTimersByTimeAsync(pollInterval);
      expect(calls).toBeGreaterThan(before);
    } finally {
      await manager.stop();
    }
  });

  it("checks for lost data points once per boot, then keeps retrying failed scopes on every cycle until they recover", async () => {
    const check = vi.mocked(requeueLostDataPoints);
    check.mockReset();
    check
      .mockResolvedValueOnce({ requeued: [], failed: ["a.scope"] })
      .mockResolvedValue({ requeued: [], failed: ["a.scope"] });
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      {
        pollInterval: 60_000,
      },
    );

    for (let i = 0; i < 8; i += 1) await manager.trigger();

    expect(check).toHaveBeenCalledTimes(8);
    expect(check.mock.calls[0]?.[1]).toBeUndefined();
    expect(check.mock.calls[1]?.[1]).toEqual(["a.scope"]);
    expect(check.mock.calls[7]?.[1]).toEqual(["a.scope"]);
  });

  it("keeps retrying the lost data point check after it throws", async () => {
    const check = vi.mocked(requeueLostDataPoints);
    check.mockReset();
    check.mockRejectedValue(new Error("lookup failed"));
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      {
        pollInterval: 60_000,
      },
    );

    for (let i = 0; i < 8; i += 1) await manager.trigger();

    expect(check).toHaveBeenCalledTimes(8);
  });

  it("stops checking after a clean full pass", async () => {
    const check = vi.mocked(requeueLostDataPoints);
    check.mockReset();
    check.mockResolvedValue({ requeued: ["x"], failed: [] });
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      {
        pollInterval: 60_000,
      },
    );

    for (let i = 0; i < 3; i += 1) await manager.trigger();

    expect(check).toHaveBeenCalledTimes(1);
  });

  it("skips sync cycles when runtime registration blocks sync", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      hydrateScopes: ["chatgpt.conversations"],
      canSync: () => ({
        ok: false,
        reason: "unregistered",
        message: "Register this Personal Server before syncing.",
      }),
    });

    await manager.trigger();

    expect(uploadAll).not.toHaveBeenCalled();
    expect(downloadScopes).not.toHaveBeenCalled();
    expect(downloadAll).not.toHaveBeenCalled();
    expect(manager.getStatus()).toMatchObject({
      blocked: {
        reason: "unregistered",
        message: "Register this Personal Server before syncing.",
      },
    });
  });

  it("keeps explicit hydration behind the runtime sync gate", async () => {
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(makeMockUploadDeps(), downloadDeps, {
      canSync: () => ({
        ok: false,
        reason: "unregistered",
        message: "Register this Personal Server before syncing.",
      }),
    });

    await manager.hydrateScopes(["chatgpt.conversations"]);

    expect(downloadScopes).not.toHaveBeenCalled();
    expect(manager.getStatus()).toMatchObject({
      blocked: {
        reason: "unregistered",
        message: "Register this Personal Server before syncing.",
      },
      hydratedScopes: [],
    });
  });

  it("notifyNewData() schedules a debounced sync cycle while running", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
      notifyDebounceMs: 500,
    });

    manager.start();
    await vi.advanceTimersByTimeAsync(0);
    vi.clearAllMocks();

    manager.notifyNewData();
    manager.notifyNewData();

    await vi.advanceTimersByTimeAsync(499);
    expect(uploadAll).not.toHaveBeenCalled();
    expect(downloadAll).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1);

    expect(uploadAll).toHaveBeenCalledTimes(1);
    expect(downloadAll).toHaveBeenCalledTimes(1);

    await manager.stop();
  });

  it("notifyRecordsCommitted() starts the cycle now and absorbs a pending debounce", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
      notifyDebounceMs: 500,
    });

    manager.start();
    await vi.advanceTimersByTimeAsync(0);
    vi.clearAllMocks();

    manager.notifyNewData();
    manager.notifyRecordsCommitted();
    await vi.advanceTimersByTimeAsync(0);

    expect(uploadAll).toHaveBeenCalledTimes(1);
    expect(downloadAll).toHaveBeenCalledTimes(1);

    // The debounce the first call set is gone: no second cycle at 500 ms.
    await vi.advanceTimersByTimeAsync(600);
    expect(uploadAll).toHaveBeenCalledTimes(1);

    await manager.stop();
  });

  it("notifyRecordsCommitted() does not sync while stopped", async () => {
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      { pollInterval: 60_000, notifyDebounceMs: 500 },
    );

    manager.notifyRecordsCommitted();
    await vi.advanceTimersByTimeAsync(500);

    expect(uploadAll).not.toHaveBeenCalled();
  });

  it("notifyNewData() does not sync while stopped", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
      notifyDebounceMs: 500,
    });

    manager.notifyNewData();
    await vi.advanceTimersByTimeAsync(500);

    expect(uploadAll).not.toHaveBeenCalled();
    expect(downloadAll).not.toHaveBeenCalled();
  });

  it("baselines a subscriber without an event and stops notifying after unsubscribe", async () => {
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
    );
    const listener = vi.fn();
    const unsubscribe = manager.subscribeStatus(listener);
    try {
      expect(listener).not.toHaveBeenCalled();
      manager.start();
      expect(listener).toHaveBeenCalledWith(
        expect.objectContaining({ running: true }),
      );
      unsubscribe();
      listener.mockClear();
      await vi.advanceTimersByTimeAsync(0);
      await manager.stop();
      expect(listener).not.toHaveBeenCalled();
    } finally {
      unsubscribe();
      await manager.stop();
    }
  });

  it("continues delivering status and starts the cycle after a listener throws", async () => {
    const upload = makeMockUploadDeps();
    const manager = createSyncManager(upload, makeMockDownloadDeps());
    const stopBad = manager.subscribeStatus(() => {
      throw new Error("synthetic status listener failure");
    });
    const listener = vi.fn();
    const stopGood = manager.subscribeStatus(listener);
    try {
      expect(() => manager.start()).not.toThrow();
      expect(listener).toHaveBeenCalledWith(
        expect.objectContaining({ running: true }),
      );
      expect(upload.logger.warn).toHaveBeenCalledWith(
        { error: "synthetic status listener failure" },
        "a sync status listener threw",
      );
      await vi.advanceTimersByTimeAsync(0);
      expect(downloadAll).toHaveBeenCalled();
    } finally {
      stopBad();
      stopGood();
      await manager.stop();
    }
  });

  it("getStatus() returns correct pending count", () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();

    // Mock findUnsynced to return 3 pending entries
    (
      uploadDeps.storage.findUnsynced as ReturnType<typeof vi.fn>
    ).mockReturnValue([
      { id: 1, path: "a.json" },
      { id: 2, path: "b.json" },
      { id: 3, path: "c.json" },
    ]);

    const manager = createSyncManager(uploadDeps, downloadDeps);
    const status = manager.getStatus();

    expect(status.pendingFiles).toBe(3);
    expect(status.enabled).toBe(true);
    expect(status.running).toBe(false);
    expect(status.syncing).toBe(false);
    expect(status.lastSync).toBeNull();
    expect(status.errors).toEqual([]);
  });

  it("getStatus() separates lifecycle from active sync cycle", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
    });

    expect(manager.running).toBe(false);
    expect(manager.getStatus().running).toBe(false);
    expect(manager.getStatus().syncing).toBe(false);

    manager.start();
    expect(manager.running).toBe(true);
    expect(manager.getStatus().running).toBe(true);
    expect(manager.getStatus().syncing).toBe(true);

    // Flush the immediate cycle
    await vi.advanceTimersByTimeAsync(0);
    expect(manager.getStatus().syncing).toBe(false);

    await manager.stop();
    expect(manager.running).toBe(false);
    expect(manager.getStatus().running).toBe(false);
    expect(manager.getStatus().syncing).toBe(false);
  });

  it("upload errors are captured in getStatus().errors", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();

    (uploadAll as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
      new Error("Storage unavailable"),
    );

    const manager = createSyncManager(uploadDeps, downloadDeps);

    await manager.trigger();

    const status = manager.getStatus();
    expect(status.errors).toHaveLength(1);
    expect(status.errors[0].message).toContain("Storage unavailable");
    expect(status.errors[0].fileId).toBeNull();
    expect(status.errors[0].timestamp).toBeTruthy();
  });

  it("crash recovery: unsynced entries from previous session are uploaded", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();

    (uploadAll as ReturnType<typeof vi.fn>).mockResolvedValue([
      { path: "leftover.json", fileId: "file-001", url: "https://example.com" },
    ]);

    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 60_000,
    });

    manager.start();

    // Flush the immediate cycle (crash recovery)
    await vi.advanceTimersByTimeAsync(0);

    expect(uploadAll).toHaveBeenCalledTimes(1);

    await manager.stop();
  });

  it("multiple start() calls are idempotent (no duplicate intervals)", async () => {
    const uploadDeps = makeMockUploadDeps();
    const downloadDeps = makeMockDownloadDeps();
    const manager = createSyncManager(uploadDeps, downloadDeps, {
      pollInterval: 10_000,
    });

    manager.start();
    manager.start(); // no-op
    manager.start(); // no-op

    // Flush the immediate cycle
    await vi.advanceTimersByTimeAsync(0);

    // Only one initial cycle should have run
    expect(uploadAll).toHaveBeenCalledTimes(1);

    // Advance by one interval period
    await vi.advanceTimersByTimeAsync(10_000);

    // Should have one more cycle from the single interval
    expect(uploadAll).toHaveBeenCalledTimes(2);

    await manager.stop();
  });

  describe("durable delete", () => {
    const LIVE_HEAD = {
      expectedVersion: "1",
      dataHash: "0x" + "11".repeat(32),
      metadataHash: "0x" + "22".repeat(32),
    };
    function makeDeleteData() {
      return {
        tombstone: vi.fn(async () => ({
          status: "tombstoned" as const,
          dataPointId: "0xdp",
          version: "2",
          deletedAt: "2026-08-25T10:00:00.000Z",
          replaced: LIVE_HEAD,
        })),
        deleteBlobVersions: vi.fn(
          async (_scope: string, versions: string[]) => ({
            deleted: versions,
            missing: [],
            failed: [],
          }),
        ),
      };
    }

    function makePending(initial: PendingBlobDeletion[] = []) {
      const store = createMemoryPendingBlobDeletionStore();
      const ready = store.add(initial);
      return {
        list: vi.fn(async () => {
          await ready;
          return store.list();
        }),
        add: vi.fn(async (keys: PendingBlobDeletion[]) => {
          await ready;
          return store.add(keys);
        }),
        remove: vi.fn(async (keys: PendingBlobDeletion[]) => {
          await ready;
          return store.remove(keys);
        }),
      };
    }

    /** Covered local rows, one per version, as the index lists them. */
    function localRows(versions: number[]) {
      return versions.map((version) => ({
        path: `instagram.profile/v${version}.json`,
        scope: "instagram.profile",
        collectedAt: `2026-08-0${version}T00:00:00.000Z`,
        version,
        dataPointId: "0xdp",
        afterTombstoneVersion: null,
      }));
    }

    /** Per-version local storage: listing reads the live rows, each erase removes its own row. */
    function perVersionStorage(
      storage: Record<string, unknown>,
      rows: ReturnType<typeof localRows>,
    ) {
      storage.listVersions = vi.fn(() => rows);
      storage.deleteVersion = vi.fn(
        async (_scope: string, collectedAt: string) => {
          const at = rows.findIndex((row) => row.collectedAt === collectedAt);
          if (at < 0) return false;
          rows.splice(at, 1);
          return true;
        },
      );
    }

    it("deleteScope() runs tombstone -> blobs -> local through the wired ports", async () => {
      const uploadDeps = makeMockUploadDeps();
      perVersionStorage(uploadDeps.storage, localRows([1, 2]));
      const deleteData = makeDeleteData();
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData,
        pendingBlobDeletions: makePending(),
      });

      const result = await manager.deleteScope("instagram.profile");

      expect(deleteData.tombstone).toHaveBeenCalledWith("instagram.profile");
      expect(deleteData.deleteBlobVersions).toHaveBeenCalledWith(
        "instagram.profile",
        ["1", "2"],
      );
      expect(uploadDeps.storage.deleteVersion).toHaveBeenCalledTimes(2);
      expect(uploadDeps.storage.deleteVersion).toHaveBeenCalledWith(
        "instagram.profile",
        "2026-08-01T00:00:00.000Z",
        expect.objectContaining({ path: "instagram.profile/v1.json" }),
        undefined,
      );
      expect(uploadDeps.storage.deleteVersion).toHaveBeenCalledWith(
        "instagram.profile",
        "2026-08-02T00:00:00.000Z",
        expect.objectContaining({ path: "instagram.profile/v2.json" }),
        undefined,
      );
      expect(result.durable).toBe(true);
      expect(result.steps.local).toEqual({ status: "ok", deletedCount: 2 });
    });

    it("deleteScope() is local-only when no delete port is wired", async () => {
      const uploadDeps = makeMockUploadDeps();
      uploadDeps.storage.deleteScope = vi.fn(async () => 1);
      uploadDeps.storage.listVersions = vi.fn(() => []);
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps());

      const result = await manager.deleteScope("instagram.profile");

      expect(result.durable).toBe(false);
      expect(result.steps.gateway).toEqual({
        status: "skipped",
        reason: "sync-disabled",
      });
    });

    it("deleteScope(scope, within) enters the seal only after the running cycle leaves the mutation queue", async () => {
      // A cycle holds the queue and asks the seal for its own writes. If the
      // delete took the seal first it would wait on that cycle while the cycle
      // waits behind a pending On: a deadlock.
      let release!: () => void;
      const cycleHeld = new Promise<void>((resolve) => {
        release = resolve;
      });
      (uploadAll as ReturnType<typeof vi.fn>).mockImplementation(async () => {
        await cycleHeld;
        return [];
      });
      const uploadDeps = makeMockUploadDeps();
      uploadDeps.storage.deleteScope = vi.fn(async () => 1);
      uploadDeps.storage.listVersions = vi.fn(() => []);
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps());
      const cycle = manager.trigger();
      await vi.advanceTimersByTimeAsync(0);

      const within = vi.fn(async (write: (hold: never) => Promise<unknown>) =>
        write({} as never),
      );
      const deleting = manager.deleteScope(
        "instagram.profile",
        within as never,
      );
      await vi.advanceTimersByTimeAsync(50);
      expect(within).not.toHaveBeenCalled();

      release();
      await cycle;
      await deleting;
      expect(within).toHaveBeenCalledOnce();
      // The local removal got the hold the seal handed out.
      expect(uploadDeps.storage.deleteScope).toHaveBeenCalledWith(
        "instagram.profile",
        expect.anything(),
      );
    });

    it("deleteScope(scope, within) sends and removes nothing when the seal refuses", async () => {
      const uploadDeps = makeMockUploadDeps();
      uploadDeps.storage.deleteScope = vi.fn(async () => 1);
      uploadDeps.storage.listVersions = vi.fn(() => []);
      const deleteData = makeDeleteData();
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData,
        pendingBlobDeletions: makePending(),
      });
      const refusal = new Error("refused");
      await expect(
        manager.deleteScope("instagram.profile", (async () => {
          throw refusal;
        }) as never),
      ).rejects.toBe(refusal);
      expect(deleteData.tombstone).not.toHaveBeenCalled();
      expect(uploadDeps.storage.deleteScope).not.toHaveBeenCalled();
    });

    describe("upload state across a delete", () => {
      const row = (n: number, scope = "instagram.profile") => ({
        id: n,
        path: `${scope}/${n}.json`,
        scope,
        collectedAt: `2026-08-0${n}T00:00:00.000Z`,
        version: n,
        sizeBytes: 1024,
        dataPointId: null,
        afterTombstoneVersion: null,
      });

      /** Three held entries of the scope (+ one of another), all still unsynced. */
      function heldState(rows: ReturnType<typeof row>[]) {
        const state = createUploadStateTracker();
        const [tooLarge, retrying, stopped, other] = rows;
        state.markTooLarge(
          { scope: tooLarge.scope, path: tooLarge.path },
          337 * 1024 * 1024,
        );
        state.recordFailure(
          { scope: retrying.scope, path: retrying.path },
          "boom",
          Date.parse("2026-11-07T12:00:00Z"),
        );
        for (let i = 0; i < 8; i++)
          state.recordFailure(
            { scope: stopped.scope, path: stopped.path },
            "boom",
            Date.parse("2026-11-07T12:00:00Z"),
          );
        state.recordFailure(
          { scope: other.scope, path: other.path },
          "boom",
          Date.parse("2026-11-07T12:00:00Z"),
        );
        return state;
      }

      it("keeps retrying, stopped and too-large state when the gateway tombstone fails", async () => {
        const rows = [row(1), row(2), row(3), row(4, "notes.entries")];
        const uploadDeps = makeMockUploadDeps();
        const uploadState = heldState(rows);
        uploadDeps.uploadState = uploadState;
        uploadDeps.storage.findUnsynced = vi.fn(() => rows);
        uploadDeps.storage.listVersions = vi.fn(() => rows);
        uploadDeps.storage.deleteVersion = vi.fn(async () => true);
        const deleteData = makeDeleteData();
        deleteData.tombstone.mockRejectedValue(new Error("gateway down"));
        const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
          deleteData,
          pendingBlobDeletions: makePending(),
        });

        const result = await manager.deleteScope("instagram.profile");

        expect(result.steps.gateway.status).toBe("failed");
        expect(uploadDeps.storage.deleteVersion).not.toHaveBeenCalled();
        const held = uploadState.snapshot();
        expect(held.tooLarge).toHaveLength(1);
        expect(held.retrying).toHaveLength(2);
        expect(held.stopped).toHaveLength(1);
        // The retrying entry is not due early because a delete failed.
        const failedAt = Date.parse("2026-11-07T12:00:00Z");
        expect(uploadState.shouldAttempt(rows[1].path, failedAt + 1000)).toBe(
          false,
        );
      });

      it("clears upload state for exactly the entries the delete removed", async () => {
        const rows = [row(1), row(2), row(3), row(4, "notes.entries")];
        const uploadDeps = makeMockUploadDeps();
        const uploadState = heldState(rows);
        uploadDeps.uploadState = uploadState;
        uploadDeps.storage.findUnsynced = vi.fn(() => [...rows]);
        uploadDeps.storage.listVersions = vi.fn(() => []);
        // The local delete removes entries 1 and 2 and leaves entry 3 behind.
        uploadDeps.storage.deleteScope = vi.fn(async () => {
          rows.splice(0, 2);
          return 2;
        });
        const manager = createSyncManager(uploadDeps, makeMockDownloadDeps());

        await manager.deleteScope("instagram.profile");

        const paths = (list: { path: string }[]) => list.map((e) => e.path);
        const held = uploadState.snapshot();
        expect(paths(held.tooLarge)).toEqual([]);
        expect(paths(held.retrying)).toEqual(["notes.entries/4.json"]);
        expect(paths(held.stopped)).toEqual(["instagram.profile/3.json"]);
      });
    });

    it("retries pending blob deletions at the start of every cycle", async () => {
      const deleteData = makeDeleteData();
      const pending = makePending([
        { scope: "chatgpt.conversations", version: "3" },
      ]);
      const manager = createSyncManager(
        makeMockUploadDeps(),
        makeMockDownloadDeps(),
        { deleteData, pendingBlobDeletions: pending },
      );

      await manager.trigger();

      expect(deleteData.deleteBlobVersions).toHaveBeenCalledWith(
        "chatgpt.conversations",
        ["3"],
      );
      expect(pending.remove).toHaveBeenCalledWith([
        { scope: "chatgpt.conversations", version: "3" },
      ]);
      expect(uploadAll).toHaveBeenCalledTimes(1);
      // The upload worker shares the marker store for its own guarded cleanup.
      expect(uploadAll).toHaveBeenCalledWith(
        expect.objectContaining({ pendingBlobDeletions: pending }),
        expect.anything(),
      );
    });

    it("hands the retry the deletion-aware feed so an unexpanded marker of a re-added scope is dropped", async () => {
      const deleteData = makeDeleteData();
      const pending = makePending([
        { scope: "chatgpt.conversations", version: null },
      ]);
      const getDataPoint = vi.fn(async () => ({
        id: "0xdp",
        ownerAddress: "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12",
        scope: "chatgpt.conversations",
        dataHash: "0x" + "11".repeat(32),
        metadataHash: "0x" + "22".repeat(32),
        expectedVersion: "3",
        addedAt: "2026-08-25T11:00:00.000Z",
        deletedAt: null,
      }));
      const downloadDeps = makeMockDownloadDeps();
      downloadDeps.dataPointFeed = {
        getDataPoint,
        listDataPointsByOwner: vi.fn(),
      };
      const manager = createSyncManager(makeMockUploadDeps(), downloadDeps, {
        deleteData,
        pendingBlobDeletions: pending,
      });

      await manager.trigger();

      expect(getDataPoint).toHaveBeenCalledWith({
        ownerAddress: "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12",
        scope: "chatgpt.conversations",
      });
      expect(deleteData.deleteBlobVersions).not.toHaveBeenCalled();
      expect(pending.remove).toHaveBeenCalledWith([
        { scope: "chatgpt.conversations", version: null },
      ]);
    });

    it("hands back the finished result when the additions cleanup throws after the delete", async () => {
      const uploadDeps = makeMockUploadDeps();
      uploadDeps.storage.listVersions = vi.fn(() => []);
      uploadDeps.storage.deleteScope = vi.fn(async () => 0);
      uploadDeps.additions = {
        deleteScope: vi.fn(async () => {
          throw new Error("ledger down");
        }),
      } as unknown as UploadWorkerDeps["additions"];
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData: makeDeleteData(),
        pendingBlobDeletions: makePending(),
      });

      const error = await manager
        .deleteScope("instagram.profile")
        .catch((e) => e);

      expect(error).toBeInstanceOf(DeleteCleanupFailedError);
      expect(error.message).toBe("ledger down");
      expect(error.result).toMatchObject({
        scope: "instagram.profile",
        durable: true,
      });
    });

    it("re-submits a rolled-back delete inside the cycle, then reports it in status once the attempts run out", async () => {
      const uploadDeps = makeMockUploadDeps();
      uploadDeps.storage.listVersions = vi.fn(() => []);
      uploadDeps.storage.deleteScope = vi.fn(async () => 0);
      const deleteData = makeDeleteData();
      // Every tombstone fails: the registry always reports the rollback.
      const tombstoneFinality = {
        tombstoneState: vi.fn(async () => ({
          finalized: null,
          settling: false,
          rolledBack: { tombstoneVersion: "2", head: LIVE_HEAD },
        })),
        recheckNow: vi.fn(),
      };
      // The additions ledger is deleted through the manager's own queue, as
      // bootstrap wires it; awaiting that inside the cycle would deadlock.
      const additionsDeleteScope = vi.fn(async (scope: string) => {
        if (scope.startsWith("vana.system.")) return;
        await manager.deleteScope(`vana.system.additions.${scope}`);
      });
      uploadDeps.additions = {
        deleteScope: additionsDeleteScope,
      } as unknown as UploadWorkerDeps["additions"];
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData,
        pendingBlobDeletions: makePending(),
        tombstoneFinality,
      });

      await manager.deleteScope("instagram.profile");
      expect(deleteData.tombstone).toHaveBeenCalledTimes(2); // scope + ledger
      expect(manager.getStatus().deletions).toEqual({
        retrying: [],
        failed: [],
      });

      await manager.trigger();
      await vi.advanceTimersByTimeAsync(0);
      // Both queued scopes were re-submitted inside the cycle, and the source
      // scope's additions ledger was deleted again after it (no deadlock).
      expect(deleteData.tombstone).toHaveBeenCalledTimes(5);
      expect(additionsDeleteScope).toHaveBeenCalledWith("instagram.profile");
      expect(manager.getStatus().deletions?.retrying).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ scope: "instagram.profile", attempts: 1 }),
        ]),
      );

      for (let cycle = 0; cycle < 40; cycle++) {
        vi.setSystemTime(Date.now() + 10 * 60_000);
        await manager.trigger();
        await vi.advanceTimersByTimeAsync(0);
      }

      const status = manager.getStatus();
      expect(status.deletions?.failed).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ scope: "instagram.profile", attempts: 5 }),
        ]),
      );
      expect(status.errors).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            scope: "instagram.profile",
            message: expect.stringContaining("did not complete"),
          }),
        ]),
      );

      // The user deletes again: a fresh set of attempts.
      await manager.deleteScope("instagram.profile");
      expect(
        manager
          .getStatus()
          .deletions?.failed.some((s) => s.scope === "instagram.profile"),
      ).toBe(false);
    });

    it("does not start a delete while a sync cycle is mid-upload", async () => {
      const uploadDeps = makeMockUploadDeps();
      uploadDeps.storage.deleteScope = vi.fn(async () => 1);
      uploadDeps.storage.listVersions = vi.fn(() => []);
      const deleteData = makeDeleteData();
      let releaseUpload!: () => void;
      const uploadStarted = new Promise<void>((started) => {
        (uploadAll as ReturnType<typeof vi.fn>).mockImplementationOnce(() => {
          started();
          return new Promise<never[]>((resolve) => {
            releaseUpload = () => resolve([]);
          });
        });
      });
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData,
      });

      const cycle = manager.trigger();
      await uploadStarted;
      expect(uploadAll).toHaveBeenCalledTimes(1);

      const deletion = manager.deleteScope("instagram.profile");
      // Let any eagerly-scheduled work run: the delete must still be queued.
      for (let i = 0; i < 5; i += 1) await Promise.resolve();
      expect(deleteData.tombstone).not.toHaveBeenCalled();

      releaseUpload();
      await cycle;
      const result = await deletion;

      expect(deleteData.tombstone).toHaveBeenCalledWith("instagram.profile");
      expect(result.durable).toBe(true);
    });

    it("does not start a sync cycle while a delete is in flight", async () => {
      const uploadDeps = makeMockUploadDeps();
      perVersionStorage(uploadDeps.storage, localRows([1]));
      let releaseTombstone!: () => void;
      const deleteData = makeDeleteData();
      const tombstoneStarted = new Promise<void>((started) => {
        deleteData.tombstone.mockImplementationOnce(() => {
          started();
          return new Promise((resolve) => {
            releaseTombstone = () =>
              resolve({
                status: "tombstoned" as const,
                dataPointId: "0xdp",
                version: "2",
                deletedAt: "2026-08-25T10:00:00.000Z",
              });
          });
        });
      });
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData,
      });

      const deletion = manager.deleteScope("instagram.profile");
      await tombstoneStarted;
      const cycle = manager.trigger();
      for (let i = 0; i < 5; i += 1) await Promise.resolve();
      expect(uploadAll).not.toHaveBeenCalled();

      releaseTombstone();
      await deletion;
      await cycle;

      expect(uploadAll).toHaveBeenCalledTimes(1);
      // The local delete finished before the cycle's upload began.
      const deleteOrder = (
        uploadDeps.storage.deleteVersion as ReturnType<typeof vi.fn>
      ).mock.invocationCallOrder[0];
      const uploadOrder = (uploadAll as ReturnType<typeof vi.fn>).mock
        .invocationCallOrder[0];
      expect(deleteOrder).toBeLessThan(uploadOrder);
    });

    it("a failed delete does not block the next cycle", async () => {
      const uploadDeps = makeMockUploadDeps();
      perVersionStorage(uploadDeps.storage, localRows([1]));
      uploadDeps.storage.deleteVersion = vi.fn(async () => {
        throw new Error("index locked");
      });
      const deleteData = makeDeleteData();
      const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
        deleteData,
      });

      const result = await manager.deleteScope("instagram.profile");
      expect(result.steps.local.status).toBe("failed");

      await manager.trigger();
      expect(uploadAll).toHaveBeenCalledTimes(1);
    });
  });
});

describe("sync manager upload state", () => {
  it("shares one upload state with the upload worker and reports it in the status", async () => {
    const uploadDeps = makeMockUploadDeps();
    const manager = createSyncManager(uploadDeps, makeMockDownloadDeps(), {
      pollInterval: 60_000,
    });
    let seen: UploadWorkerDeps | undefined;
    (uploadAll as ReturnType<typeof vi.fn>).mockImplementation(async (deps) => {
      seen = deps;
      deps.uploadState?.markTooLarge({ scope: "s.big", path: "s/1.json" }, 9);
      return [];
    });

    expect(manager.getStatus().uploads).toEqual({
      tooLarge: [],
      unsizable: [],
      retrying: [],
      stopped: [],
    });
    await manager.trigger();
    await manager.stop();

    expect(seen?.uploadState).toBeDefined();
    expect(manager.getStatus().uploads?.tooLarge).toEqual([
      expect.objectContaining({ scope: "s.big", path: "s/1.json" }),
    ]);
  });
});

describe("sync manager upload attempt markers", () => {
  const entry = {
    id: 1,
    scope: "s.crashy",
    path: "s/1.json",
    collectedAt: "2026-11-07T10:00:00Z",
    version: 1,
    sizeBytes: 10,
  } as never;

  /** The ledger the manager hands the upload worker on its next cycle. */
  async function ledgerOf(manager: ReturnType<typeof createSyncManager>) {
    let seen: UploadWorkerDeps | undefined;
    (uploadAll as ReturnType<typeof vi.fn>).mockImplementation(async (deps) => {
      seen = deps;
      return [];
    });
    // start(), not trigger(): an owner trigger may lift the quarantine.
    manager.start();
    await vi.waitFor(() => expect(seen).toBeDefined());
    return seen!.uploadAttempts!;
  }

  /** A later process over the same bytes: it holds no dead predecessor's lock. */
  let boots = 0;
  const processOver = (store: UploadAttemptStore): UploadAttemptStore => ({
    namespace: `${store.namespace}#boot-${++boots}`,
    read: () => store.read(),
    write: (envelope) => store.write(envelope),
    preserveCorrupt: (value, stamp) => store.preserveCorrupt(value, stamp),
  });

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
  });
  afterEach(() => vi.useRealTimers());

  it("keeps the count and the quarantine when the manager is rebuilt over the same store", async () => {
    const store = createMemoryUploadAttemptStore();
    const build = () =>
      createSyncManager(makeMockUploadDeps(), makeMockDownloadDeps(), {
        uploadAttemptStore: processOver(store),
      });

    for (let boot = 0; boot < 2; boot++) {
      const manager = build();
      const ledger = await ledgerOf(manager);
      await ledger.recover();
      await ledger.begin(entry); // the process dies without settling
    }
    const rebuilt = build();
    const ledger = await ledgerOf(rebuilt);
    await ledger.recover();
    expect(
      ledger.isQuarantined(
        uploadAttemptKey(makeMockUploadDeps().serverOwner, entry),
      ),
    ).toBe(true);

    await rebuilt.retryQuarantinedUploads();
    expect(ledger.quarantined()).toEqual([]);
    await rebuilt.stop();
  });

  it("tells the owner, in the status errors, when a malformed ledger was reset", async () => {
    const store = createMemoryUploadAttemptStore();
    await store.write({ version: 9, records: [] } as never);
    const manager = createSyncManager(
      makeMockUploadDeps(),
      makeMockDownloadDeps(),
      { uploadAttemptStore: store },
    );
    const ledger = await ledgerOf(manager);

    expect(await ledger.recover()).toBe(true);

    expect(manager.getStatus().errors).toEqual([
      expect.objectContaining({
        message: UPLOAD_ATTEMPTS_RESET_NOTICE,
      }),
    ]);
    await manager.stop();
  });
});
