/** Loads of a server that downloads only what a request asks for. */
import { encryptWithPassword } from "@opendatalabs/vana-sdk/node";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createOwnerKeyring,
  openpgpWriteKey,
} from "../../keys/owner-keyring.js";
import type { DataPointFeedPort, DataStoragePort } from "../../ports/index.js";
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
const keyring = createOwnerKeyring({
  legacySignature: `0x${"aa".repeat(65)}`,
});
/** A file that decrypts and parses, so that only a cancelled load drops it. */
async function encryptedFile(scope: string): Promise<Uint8Array> {
  const key = openpgpWriteKey(keyring, scope, false);
  const collectedAt = "2026-01-21T10:00:00Z";
  const text = JSON.stringify({ version: "1.0", scope, collectedAt, data: {} });
  return key.store(
    await encryptWithPassword(new TextEncoder().encode(text), key.password),
  );
}

const managers: SyncManager[] = [];
afterEach(async () => {
  for (const manager of managers.splice(0)) await manager.stop();
});

function build(
  overrides: {
    download?: (url: string, signal?: AbortSignal) => Promise<Uint8Array>;
    list?: DataPointFeedPort["listDataPointsByOwner"];
    canSync?: (signal?: AbortSignal) => Promise<never>;
    deleteVersion?: () => Promise<boolean>;
    limitMs?: number;
  } = {},
) {
  const download = vi.fn(overrides.download ?? never);
  const stored: Array<Record<string, unknown>> = [];
  const commitVersion = vi.fn(
    async ({ envelope, metadata }: Record<string, any>) => {
      stored.push({ id: stored.length + 1, ...envelope, ...metadata });
      return {
        kind: "stored",
        writeResult: { relativePath: "file", sizeBytes: 1 },
      };
    },
  );
  const logger = { info() {}, warn() {}, error() {}, debug() {} };
  const deps = {
    storage: {
      findByDataPointId: (id: string) =>
        stored.findLast((entry) => entry.dataPointId === id),
      findUnsynced: () => [],
      findEntry: () =>
        overrides.deleteVersion && {
          version: 0,
          collectedAt: "2026-01-21T10:00:00Z",
        },
      deleteVersion: overrides.deleteVersion,
      // The history of a scope may be long, and one lookup finds the version.
      listVersions: () => {
        throw new Error("no need to list the history");
      },
      countVersions: () => 10_000,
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
    keyring,
    serverOwner: OWNER,
    logger,
  };
  const manager = createSyncManager(
    { ...deps, signer: {} } as unknown as UploadWorkerDeps,
    deps as unknown as DownloadWorkerDeps,
    {
      transferMode: "download-only",
      requestedScopesOnly: true,
      requestedScopesLimitMs: overrides.limitMs ?? LIMIT_MS,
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
    const bytes = await encryptedFile("stalled.file");
    let deliver = () => {};
    let signal: AbortSignal | undefined;
    const { manager, commitVersion } = build({
      download: (_url, given) => {
        signal = given;
        return new Promise((resolve) => (deliver = () => resolve(bytes)));
      },
    });
    expect(await manager.hydrateScopes(["stalled.file"])).toEqual([FAILED]);
    expect(signal?.aborted).toBe(true);
    deliver();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(commitVersion).not.toHaveBeenCalled();
  });

  it("stores nothing when its time ends right before the commit", async () => {
    const bytes = await encryptedFile("stalled.file");
    const caller = new AbortController();
    const { manager, commitVersion } = build({
      limitMs: 5_000,
      download: async () => bytes,
      // The last wait before the commit.
      deleteVersion: async () => {
        caller.abort();
        return true;
      },
    });
    await manager.hydrateScopes(["stalled.file"], { signal: caller.signal });
    await manager.stop();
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

  it("stops every request with its caller, and lets the next caller try", async () => {
    const bytes = await encryptedFile("stalled.file");
    const signals: Array<AbortSignal | undefined> = [];
    const { manager, download } = build({
      limitMs: 5_000,
      download: (_url, signal) => {
        signals.push(signal);
        return signals.length === 1 ? never() : Promise.resolve(bytes);
      },
      list: (_owner, _cursor, options) => {
        signals.push(options?.signal);
        return never();
      },
    });
    const caller = new AbortController();
    const load = manager.hydrateScopes(["stalled.file"], {
      signal: caller.signal,
    });
    await vi.waitFor(() => expect(download).toHaveBeenCalled());
    caller.abort();
    expect(await load).toEqual([FAILED]);
    // A caller that left says nothing about the file.
    expect(await manager.hydrateScopes(["stalled.file"])).toMatchObject([
      { state: "loaded", file: { scope: "stalled.file", version: 1 } },
    ]);

    const second = new AbortController();
    const listing = manager.hydrateScopes(["chatgpt.*"], {
      signal: second.signal,
    });
    await vi.waitFor(() => expect(signals).toHaveLength(3));
    second.abort();
    await listing;
    expect(signals.map((signal) => signal?.aborted)).toEqual([
      true,
      false,
      true,
    ]);
  });

  it("passes its deadline to the registration check", async () => {
    let signal: AbortSignal | undefined;
    const { manager } = build({
      canSync: (given) => {
        signal = given;
        return never();
      },
    });
    const load = manager.hydrateScopes(["other.file"]);
    await vi.waitFor(() => expect(signal).toBeDefined());
    await manager.stop();
    await load;
    expect(signal?.aborted).toBe(true);
  });

  it("is over before a stop is", async () => {
    const bytes = await encryptedFile("stalled.file");
    let finish = () => {};
    const { manager, commitVersion } = build({
      limitMs: 5_000,
      download: async () => bytes,
    });
    let committed = false;
    commitVersion.mockImplementation(async () => {
      await new Promise<void>((resolve) => (finish = resolve));
      committed = true;
      return {
        kind: "stored",
        writeResult: { relativePath: "file", sizeBytes: 1 },
      };
    });
    const load = manager.hydrateScopes(["stalled.file"]);
    await vi.waitFor(() => expect(commitVersion).toHaveBeenCalled());
    let stopped = false;
    const stop = manager.stop().then(() => (stopped = true));
    await load;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(stopped).toBe(false);
    finish();
    await stop;
    expect(committed).toBe(true);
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

it("does not remember every name it was ever asked for", async () => {
  const { manager } = build();
  for (let i = 0; i < 20; i++)
    await manager.hydrateScopes(
      Array.from({ length: 50 }, (_, j) => `absent.name_${i}_${j}`),
    );
  const { hydratedScopes } = manager.getStatus();
  expect(hydratedScopes.length).toBeLessThanOrEqual(256);
  // The host waits for the names it asked for last.
  expect(hydratedScopes).toContain("absent.name_19_49");
});

it("lists the account once for all patterns, and downloads up to the limit", async () => {
  const names = ["b.two", "a.one", "a.two", "b.one", "stalled.file"];
  const list = vi.fn(async () => ({
    dataPoints: names.map(point),
    cursor: null,
  }));
  const { manager, download } = build({
    list,
    download: async (url) => encryptedFile(url.split("/")[0]!),
  });
  const loads = await manager.hydrateScopes(["b.*", "a.*", "stalled.file"], {
    limit: 3,
  });
  expect(list).toHaveBeenCalledOnce();
  expect(loads.map(({ scope, state }) => [scope, state])).toEqual([
    ["b.one", "loaded"],
    ["b.two", "loaded"],
    ["a.one", "loaded"],
    ["a.two", "failed"],
    ["stalled.file", "failed"],
  ]);
  expect(loads[3]).toMatchObject({ reason: "over_limit", retryable: false });
  expect(download).toHaveBeenCalledTimes(3);
});
