/** Loads of a server that downloads only what a request asks for. */
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DataStoragePort } from "../../ports/index.js";
import type { DownloadWorkerDeps } from "../workers/download.js";
import type { UploadWorkerDeps } from "../workers/upload.js";
import { createSyncManager, type SyncManager } from "./sync-manager.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const LIMIT_MS = 150;
const point = (scope: string) => ({
  id: `id:${scope}`,
  ownerAddress: OWNER,
  scope,
  dataHash: `0x${"11".repeat(32)}`,
  metadataHash: `0x${"22".repeat(32)}`,
  expectedVersion: "1",
  addedAt: "2026-01-21T10:00:00.000Z",
  deletedAt: null,
});
const never = () => new Promise<never>(() => {});

const managers: SyncManager[] = [];
afterEach(async () => {
  for (const manager of managers.splice(0)) await manager.stop();
});

function build(
  overrides: {
    download?: (url: string, signal?: AbortSignal) => Promise<Uint8Array>;
    list?: () => Promise<never>;
    canSync?: () => Promise<never>;
  } = {},
) {
  const download = vi.fn(overrides.download ?? never);
  const commitVersion = vi.fn();
  const logger = { info() {}, warn() {}, error() {}, debug() {} };
  const deps = {
    storage: {
      findByDataPointId: () => undefined,
      findUnsynced: () => [],
      findEntry: () => undefined,
      listVersions: () => [],
      countVersions: () => 0,
      commitVersion,
    } as unknown as DataStoragePort,
    storageAdapter: { urlForKey: (key: string) => key, download },
    gateway: {},
    dataPointFeed: {
      listDataPointsByOwner: overrides.list ?? never,
      getDataPoint: async ({ scope }: { scope: string }) =>
        scope === "stalled.file" ? point(scope) : null,
    },
    cursor: { read: async () => null, write: async () => {} },
    keyring: { legacyMasterSig: new Uint8Array(65).fill(0xaa) },
    serverOwner: OWNER,
    logger,
  };
  const manager = createSyncManager(
    { ...deps, signer: {} } as unknown as UploadWorkerDeps,
    deps as unknown as DownloadWorkerDeps,
    {
      transferMode: "download-only",
      requestedScopesOnly: true,
      requestedScopesLimitMs: LIMIT_MS,
      accountStorageMode: { owner: OWNER, read: () => "unswitched" },
      ...(overrides.canSync && { canSync: overrides.canSync }),
    },
  );
  managers.push(manager);
  return { manager, download, commitVersion };
}

const FAILED = {
  scope: "stalled.file",
  state: "failed",
  reason: "storage_unavailable",
  retryable: true,
};
const ABSENT = { scope: "other.file", state: "absent" };

describe("a load that never answers", () => {
  it("ends at the limit, and holds up no other scope meanwhile", async () => {
    const { manager, download } = build();
    const stalled = manager.hydrateScopes(["stalled.file", "other.file"]);
    await vi.waitFor(() => expect(download).toHaveBeenCalled());
    let ended = false;
    void stalled.then(() => (ended = true));
    expect(await manager.hydrateScopes(["other.file"])).toEqual([ABSENT]);
    expect(ended).toBe(false);
    expect(await stalled).toEqual([FAILED, ABSENT]);
  });

  it("takes the waiting requests for its scope along, and frees the turn", async () => {
    const { manager, download } = build();
    const first = manager.hydrateScopes(["stalled.file"]);
    await vi.waitFor(() => expect(download).toHaveBeenCalled());
    const started = performance.now();
    const second = manager.hydrateScopes(["stalled.file"]);
    expect(await Promise.all([first, second])).toEqual([[FAILED], [FAILED]]);
    expect(await manager.hydrateScopes(["stalled.file"])).toEqual([FAILED]);
    expect(performance.now() - started).toBeLessThan(LIMIT_MS * 4);
    // The failure is remembered for a moment: no second download follows it.
    expect(download).toHaveBeenCalledOnce();
  });

  it("tells the storage to stop, and stores nothing that arrives late", async () => {
    let deliver = (_bytes: Uint8Array) => {};
    let signal: AbortSignal | undefined;
    const { manager, commitVersion } = build({
      download: (_url, given) => {
        signal = given;
        return new Promise((resolve) => (deliver = resolve));
      },
    });
    expect(await manager.hydrateScopes(["stalled.file"])).toEqual([FAILED]);
    expect(signal?.aborted).toBe(true);
    deliver(new Uint8Array(16));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(commitVersion).not.toHaveBeenCalled();
  });

  it("ends when the manager stops", async () => {
    const { manager, download } = build();
    const load = manager.hydrateScopes(["stalled.file"]);
    await vi.waitFor(() => expect(download).toHaveBeenCalled());
    const started = performance.now();
    await manager.stop();
    expect(await load).toEqual([FAILED]);
    expect(performance.now() - started).toBeLessThan(LIMIT_MS);
  });

  it.each([
    ["the listing of a pattern", { list: never }, "chatgpt.*"],
    ["the registration check", { canSync: never }, "other.file"],
  ])("ends at the limit in %s too", async (_where, overrides, scope) => {
    const { manager } = build(overrides);
    expect(await manager.hydrateScopes([scope])).toEqual([
      {
        scope,
        state: "failed",
        reason: "gateway_unavailable",
        retryable: true,
      },
    ]);
  });
});
