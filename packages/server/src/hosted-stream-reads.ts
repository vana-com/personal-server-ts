import type { Keyring } from "@opendatalabs/vana-sdk/browser";
import {
  createHostedStreamReads,
  type HostedPositionStore,
  type HostedStreamReads,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reads";
import { HOSTED_SOURCE_NAMES } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import { createHostedStreamReader } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import type { BoundedStorageAdapter } from "@opendatalabs/personal-server-ts-core/storage/adapters";
import {
  createStorageStreamSyncReader,
  createStreamSyncKeyPorts,
  type BoundedStreamSyncBlobReader,
  type StreamSyncRegistryReader,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import type { StreamSyncReadPort } from "@opendatalabs/personal-server-ts-core/api";
import type { Logger } from "pino";
import { openBetterSqlite3 } from "./localdb/better-sqlite3-driver.js";
import { nodeStreamCrypto } from "./stream-sync/node-stream-crypto.js";

/** Settings of stream reads on an always-on server. Absent: reads are off. */
export interface HostedStreamReadsSettings {
  /**
   * The most one source may take in storage, and the most one old file of an
   * account without stream sync may. Default 10 MB.
   */
  readonly maxSourceBytes?: number;
  /** The most all loaded sources, or files, may take. Default twice that. */
  readonly maxTotalBytes?: number;
  /** How long one request waits for its sources in all. Default 20 s. */
  readonly waitMs?: number;
  readonly maxConcurrentLoads?: number;
  readonly maxConcurrentBodies?: number;
  /** Where the newest position of each source is kept. Default: nowhere. */
  readonly positions?: HostedPositionStore;
}

const DEFAULT_MAX_SOURCE_BYTES = 10_000_000;
const DEFAULT_WAIT_MS = 20_000;
/** Below the 30 s an MCP tool call may take, so the reader answers first. */
const MAX_WAIT_MS = 25_000;
const REQUEST_TIMEOUT_MS = 30_000;
/** One object, with its retries. A load outlives the read that began it. */
const OBJECT_DEADLINE_MS = 60_000;
/** Storage requests in flight before one has succeeded: see `initialWindow`. */
const FIRST_REQUESTS = 4;

/**
 * Read the settings from `HOSTED_STREAM_READS` ("true" turns reads on),
 * `HOSTED_STREAM_MAX_SOURCE_BYTES`, `HOSTED_STREAM_MAX_TOTAL_BYTES` and
 * `HOSTED_STREAM_WAIT_MS`.
 */
export function readHostedStreamReadsEnv(
  env: NodeJS.ProcessEnv,
): HostedStreamReadsSettings | undefined {
  const flag = env.HOSTED_STREAM_READS;
  if (flag !== undefined && flag !== "" && flag !== "true" && flag !== "false")
    throw new Error("HOSTED_STREAM_READS must be true or false");
  const positive = (name: string, max: number) => {
    const raw = env[name];
    if (!raw) return undefined;
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value < 1 || value > max)
      throw new Error(`${name} must be a whole number from 1 to ${max}`);
    return value;
  };
  const maxSourceBytes = positive(
    "HOSTED_STREAM_MAX_SOURCE_BYTES",
    Number.MAX_SAFE_INTEGER,
  );
  const maxTotalBytes = positive(
    "HOSTED_STREAM_MAX_TOTAL_BYTES",
    Number.MAX_SAFE_INTEGER,
  );
  const waitMs = positive("HOSTED_STREAM_WAIT_MS", MAX_WAIT_MS);
  return flag === "true"
    ? { maxSourceBytes, maxTotalBytes, waitMs }
    : undefined;
}

/** The limits in force, which also hold for an account that reads files. */
export function hostedReadLimits(settings: HostedStreamReadsSettings) {
  const maxSourceBytes = settings.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  const maxTotalBytes = settings.maxTotalBytes ?? 2 * maxSourceBytes;
  return { maxSourceBytes, maxTotalBytes };
}

/** A request that never ends must not hold a load, and its source, forever. */
export function withRequestTimeout(base: typeof fetch): typeof fetch {
  return (input, init) => {
    const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
    return base(input, {
      ...init,
      signal: init?.signal ? AbortSignal.any([init.signal, timeout]) : timeout,
    });
  };
}

/** The stream reads of one owner, held in memory for the life of the process. */
export function createServerHostedStreamReads(options: {
  readonly settings: HostedStreamReadsSettings;
  readonly requestSignal?: () => AbortSignal;
  readonly owner: `0x${string}`;
  readonly network: string;
  readonly keyring: Keyring;
  readonly registry: StreamSyncRegistryReader;
  /** An adapter of its own: the deadline of its requests is set here. */
  readonly storage:
    BoundedStorageAdapter | { readonly blobs: BoundedStreamSyncBlobReader };
  readonly logger: Logger;
}): HostedStreamReads {
  const { settings, owner, network, keyring, registry, logger } = options;
  const { maxSourceBytes, maxTotalBytes } = hostedReadLimits(settings);
  const waitMs = settings.waitMs ?? DEFAULT_WAIT_MS;
  const blobs =
    "blobs" in options.storage
      ? options.storage.blobs
      : createStorageStreamSyncReader(options.storage, {
          retryBudgetMs: OBJECT_DEADLINE_MS,
          initialWindow: FIRST_REQUESTS,
        });
  return createHostedStreamReads({
    ...HOSTED_SOURCE_NAMES,
    waitMs,
    maxConcurrentBodies: settings.maxConcurrentBodies,
    logger,
    ...(settings.positions && { positions: settings.positions }),
    open: async (knownPositions, onPosition, positions) => {
      const keys = createStreamSyncKeyPorts(keyring, nodeStreamCrypto);
      const driver = openBetterSqlite3(":memory:");
      try {
        return await createHostedStreamReader({
          ...HOSTED_SOURCE_NAMES,
          driver,
          owner,
          network,
          registry,
          blobs,
          keys,
          streamCrypto: nodeStreamCrypto,
          logger,
          requestSignal: options.requestSignal,
          maxConcurrentLoads: settings.maxConcurrentLoads,
          maxSourceBytes,
          maxTotalBytes,
          waitMs,
          knownPositions,
          listPositionSources: positions.listSources,
          loadPosition: positions.loadSource,
          onPositionFailure: positions.onFailure,
          onPosition: (position) => {
            const { rss, heapUsed, external } = process.memoryUsage();
            logger.debug(
              { rss, heapUsed, external },
              "hosted stream reads: memory as a source is read further",
            );
            onPosition(position);
          },
        });
      } catch (error) {
        await driver.close().catch(() => undefined);
        throw error;
      }
    },
  });
}

/** The read port of a server whose every read must name its grant. */
export function hostedStreamSyncRead(
  reads: HostedStreamReads,
): StreamSyncReadPort {
  const needsGrant = async (): Promise<never> => {
    throw new Error("a hosted stream read needs the caller's grant");
  };
  return { onDemand: reads, resolve: needsGrant, listScopes: needsGrant };
}
