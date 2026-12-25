/**
 * The files of an account without stream sync, held in memory. A sandbox has no
 * disk, and only what a live request names is loaded.
 */
import type { LoadScopes } from "@opendatalabs/personal-server-ts-server/person";
import type { OwnedAccountStorageMode } from "@opendatalabs/personal-server-ts-core/api";
import type { DataStoragePort } from "@opendatalabs/personal-server-ts-core/ports";
import {
  readBuiltScopeBlocks,
  type DataBlockManifest,
  type DataScopeBlock,
} from "@opendatalabs/personal-server-ts-core/storage/blocks";
import { createMemoryDataStorage } from "@opendatalabs/personal-server-ts-core/storage/memory";
import {
  createRequestedRetryMemory,
  createRequestedScopeLoads,
  failedLoad,
  type DownloadWorkerDeps,
} from "@opendatalabs/personal-server-ts-core/sync";

type Built = { manifest: DataBlockManifest; blocks: DataScopeBlock[] };

/** Files with their blocks, which a read pages through. */
export function createFilesInMemory(): DataStoragePort {
  const files = createMemoryDataStorage();
  const built = new Map<string, Built>();
  const key = (scope: string, collectedAt: string) =>
    `${scope}\n${collectedAt}`;
  return {
    ...files,
    async writeBlockManifest(scope, collectedAt, manifest, blocks) {
      built.set(key(scope, collectedAt), { manifest, blocks });
    },
    hasScopeBlocks: (scope, collectedAt) => built.has(key(scope, collectedAt)),
    readBlockManifest: async (scope, collectedAt) =>
      built.get(key(scope, collectedAt))?.manifest ?? null,
    async readScopeBlocks(scope, collectedAt, options) {
      const blocks = built.get(key(scope, collectedAt));
      if (!blocks) throw new Error("The file has no blocks");
      return readBuiltScopeBlocks(blocks, options);
    },
    async deleteVersion(scope, collectedAt, fence, hold) {
      const isGone = await files.deleteVersion(scope, collectedAt, fence, hold);
      if (isGone) built.delete(key(scope, collectedAt));
      return isGone;
    },
    async deleteScope(scope, hold) {
      const count = await files.deleteScope(scope, hold);
      for (const name of built.keys())
        if (name.startsWith(`${scope}\n`)) built.delete(name);
      return count;
    },
  };
}

/**
 * Loads the files of some scopes. The account's mode is asked first: nothing
 * announces a switch, so "not switched" holds for one load.
 */
export function createOldFileLoads(options: {
  readonly files: DownloadWorkerDeps;
  readonly limits: {
    readonly maxSourceBytes: number;
    readonly maxTotalBytes: number;
  };
  readonly mode: OwnedAccountStorageMode;
  readonly refreshMode: () => Promise<void>;
}): { load: LoadScopes; close(): Promise<void> } {
  const { files, limits, mode } = options;
  const loads = createRequestedScopeLoads({
    storage: files.storage,
    retryMemory: createRequestedRetryMemory(),
    files: {
      maxFileBytes: limits.maxSourceBytes,
      maxTotalBytes: limits.maxTotalBytes,
    },
  });
  return {
    async load(scopes, asked) {
      const signal = loads.deadline(asked?.signal);
      await options.refreshMode();
      const now = mode.read();
      if (now === "unswitched") return loads.load(files, scopes, signal, asked);
      if (now === "switched") loads.forgetRefusals();
      return scopes.map((scope) =>
        failedLoad(
          scope,
          now === "switched"
            ? "stream_sync_unavailable"
            : "gateway_unavailable",
        ),
      );
    },
    close() {
      loads.stop();
      return loads.settled();
    },
  };
}
