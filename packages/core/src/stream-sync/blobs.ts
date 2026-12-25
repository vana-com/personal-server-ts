/**
 * Stream-sync blobs on a Personal Server `StorageAdapter`.
 *
 * Blob names are content addressed by the hash of the clear bytes, and
 * encryption is randomized, so a second upload of the same name carries
 * different ciphertext for the same clear bytes. The stored copy is kept.
 *
 * Every call goes through one shared send gate (a quota and an in-flight
 * window, adjusted by the storage service's answers) and retries transient
 * failures, honouring Retry-After (see `send-gate.ts`, `storage-retry.ts`).
 * The retry is safe: a read changes nothing, and a repeated upload keeps the
 * stored copy.
 */

import type { ByteBudget } from "../additions/budget.js";
import {
  StoredBlobConflictError,
  type BoundedStorageAdapter,
  type StorageAdapter,
} from "../storage/adapters/interface.js";
import { isDefinitiveNotFound } from "../storage/adapters/sdk.js";
import {
  BlobOverLimitError,
  type BoundedStreamSyncBlobReader,
  type DownloadRoom,
  type StreamSyncBlobs,
} from "./ports.js";
import {
  DEFAULT_STORAGE_ACCESS_POLICY,
  createStorageAccess,
  isTransientStorageError,
  type SendGovernor,
  type StorageAccessPolicy,
} from "./storage-retry.js";

/**
 * One governor per adapter instance: an adapter is one store, so every blob
 * wrapper made on it shares one gate, one quota and one byte budget. The
 * first wrapper's policy builds the governor; a later wrapper's is ignored.
 */
const governors = new WeakMap<StorageAdapter, SendGovernor>();

function governorFor(
  storage: StorageAdapter,
  policy: StorageAccessPolicy,
): SendGovernor {
  let governor = governors.get(storage);
  if (!governor) {
    governor = createStorageAccess(policy);
    // The quota the service publishes, if it publishes one, paces the gate.
    // The adapter replays one it already saw.
    governor.follow(storage);
    governors.set(storage, governor);
  }
  return governor;
}

/** The room of one download as the budget a storage adapter reads within. */
export function downloadBudget(
  room: DownloadRoom,
  signal: AbortSignal,
): ByteBudget {
  let arrived = 0;
  room.took(0);
  const receive = (bytes: number) => {
    if (arrived + bytes > room.limit())
      throw new BlobOverLimitError(arrived + bytes);
    arrived += bytes;
    room.took(arrived);
  };
  return {
    signal,
    chargesCopy: false,
    get remaining() {
      return Math.max(0, room.limit() - arrived);
    },
    charge(bytes = 0) {
      signal.throwIfAborted();
      if (bytes > 0) receive(bytes);
    },
    recordSpent: receive,
  };
}

/** With an adapter that has no `downloadBounded` there is no `getBounded`. */
export function createStorageStreamSyncBlobs(
  storage: BoundedStorageAdapter,
  policy?: Partial<StorageAccessPolicy>,
): StreamSyncBlobs & BoundedStreamSyncBlobReader;
export function createStorageStreamSyncBlobs(
  storage: StorageAdapter,
  policy?: Partial<StorageAccessPolicy>,
): StreamSyncBlobs;
export function createStorageStreamSyncBlobs(
  storage: StorageAdapter,
  policy: Partial<StorageAccessPolicy> = {},
): StreamSyncBlobs & Partial<BoundedStreamSyncBlobReader> {
  const reads = storageReads(storage, policy);
  const { governor } = reads;
  return {
    ...reads,
    put: (key, bytes, beforeAttempt) =>
      governor.run({ kind: "put", beforeAttempt }, async (signal) => {
        try {
          await storage.upload(key, bytes, signal);
        } catch (error) {
          if (error instanceof StoredBlobConflictError) return;
          throw error;
        }
      }),
  };
}

export function createStorageStreamSyncReader(
  storage: BoundedStorageAdapter,
  policy: Partial<StorageAccessPolicy> = {},
): BoundedStreamSyncBlobReader {
  const reads = storageReads(storage, policy);
  if (!reads.getBounded)
    throw new Error("A hosted reader needs bounded storage");
  return { ...reads, getBounded: reads.getBounded };
}

function storageReads(
  storage: StorageAdapter,
  policy: Partial<StorageAccessPolicy>,
) {
  const governor = governorFor(storage, {
    ...DEFAULT_STORAGE_ACCESS_POLICY,
    ...policy,
  });
  const probe = (key: string, signal?: AbortSignal) =>
    governor.run({ kind: "head", signal }, (signal) =>
      storage.exists(storage.urlForKey(key), signal),
    );
  async function read(
    key: string,
    signal: AbortSignal | undefined,
    download: (url: string, signal: AbortSignal) => Promise<Uint8Array>,
  ): Promise<Uint8Array | null> {
    const url = storage.urlForKey(key);
    const answer = await governor.run(
      { kind: "get", signal },
      async (signal) => {
        try {
          return { kind: "bytes" as const, bytes: await download(url, signal) };
        } catch (error) {
          // A transient failure is retried, never read as "absent".
          if (isTransientStorageError(error)) throw error;
          return { kind: "failure" as const, failure: error };
        }
      },
    );
    if (answer.kind === "bytes") return answer.bytes;
    if (answer.failure instanceof BlobOverLimitError) throw answer.failure;
    if (isDefinitiveNotFound(answer.failure)) return null;
    // The GET's slot is free by now: the probe asks for its own, so a probe
    // never waits for a slot while holding one.
    if (!(await probe(key, signal))) return null;
    throw answer.failure;
  }
  return {
    governor,
    // A HEAD probe through the same retry and limiter as `get`. The adapter
    // answers "absent" only for a definitive not-found.
    exists: probe,
    get: (key: string, signal?: AbortSignal) =>
      read(key, signal, (url, signal) => storage.download(url, signal)),
    ...(storage.downloadBounded && {
      getBounded: (key: string, room: DownloadRoom, signal?: AbortSignal) =>
        read(key, signal, (url, signal) =>
          storage.downloadBounded!(url, downloadBudget(room, signal)),
        ),
    }),
  };
}
