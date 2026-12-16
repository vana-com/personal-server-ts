import type { Keyring } from "@opendatalabs/vana-sdk/browser";
import {
  createHostedStreamReads,
  type HostedPositionStore,
  type HostedStreamReads,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reads";
import { createHostedStreamReader } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { legacyAliasScopes } from "@opendatalabs/personal-server-ts-core/legacy-projection";
import type { StorageAdapter } from "@opendatalabs/personal-server-ts-core/storage/adapters";
import {
  createStorageStreamSyncBlobs,
  createStreamSyncKeyPorts,
  type StreamSyncBlobReader,
  type StreamSyncRegistryReader,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import { sourceStreams } from "@opendatalabs/personal-server-ts-core/stream-sync-read/source-streams";
import type { StreamSyncReadPort } from "@opendatalabs/personal-server-ts-core/api";
import type { Logger } from "pino";
import { openBetterSqlite3 } from "./localdb/better-sqlite3-driver.js";
import { aliasScopes } from "./localdb/sync.js";
import { nodeStreamCrypto } from "./stream-sync/node-stream-crypto.js";

/** Settings of stream reads on an always-on server. Absent: reads are off. */
export interface HostedStreamReadsSettings {
  /** The most one source may take in storage. Default 25 MiB. */
  readonly maxSourceBytes?: number;
  /** How long one read waits for its sources. Default 20 s. */
  readonly waitMs?: number;
  /** Where the newest position of each source is kept. Default: nowhere. */
  readonly positions?: HostedPositionStore;
}

/** Names a title-cased source key gets wrong. */
const DISPLAY_NAMES: Readonly<Record<string, string>> = {
  chatgpt: "ChatGPT",
  doordash: "DoorDash",
  github: "GitHub",
  gmail: "Gmail",
  groupme: "GroupMe",
  heb: "H-E-B",
  icloud_notes: "iCloud Notes",
  imessage: "iMessage",
  linkedin: "LinkedIn",
  tiktok: "TikTok",
  usaa: "USAA",
  whatsapp: "WhatsApp",
  whatsapp_web: "WhatsApp",
  whoop: "WHOOP",
  ynab: "YNAB",
  youtube: "YouTube",
};

const DEFAULT_MAX_SOURCE_BYTES = 25 * 1024 * 1024;
const DEFAULT_WAIT_MS = 20_000;
/** Below the 30 s an MCP tool call may take, so the reader answers first. */
const MAX_WAIT_MS = 25_000;
const REQUEST_TIMEOUT_MS = 30_000;
/** One object, with its retries. A load outlives the read that began it. */
const OBJECT_DEADLINE_MS = 60_000;

/**
 * Read the settings from `HOSTED_STREAM_READS` ("true" turns reads on),
 * `HOSTED_STREAM_MAX_SOURCE_BYTES` and `HOSTED_STREAM_WAIT_MS`.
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
  const waitMs = positive("HOSTED_STREAM_WAIT_MS", MAX_WAIT_MS);
  return flag === "true" ? { maxSourceBytes, waitMs } : undefined;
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
  readonly owner: `0x${string}`;
  readonly network: string;
  readonly keyring: Keyring;
  readonly registry: StreamSyncRegistryReader;
  /** An adapter of its own: the deadline of its requests is set here. */
  readonly storage: StorageAdapter | { readonly blobs: StreamSyncBlobReader };
  readonly logger: Logger;
}): HostedStreamReads {
  const { settings, owner, network, keyring, registry, logger } = options;
  const maxSourceBytes = settings.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  const waitMs = settings.waitMs ?? DEFAULT_WAIT_MS;
  const blobs =
    "blobs" in options.storage
      ? options.storage.blobs
      : createStorageStreamSyncBlobs(options.storage, {
          retryBudgetMs: OBJECT_DEADLINE_MS,
        });
  const names = {
    streamScopeDeclarations: sourceStreams,
    aliasScopes,
    aliasTargets: legacyAliasScopes,
  };
  return createHostedStreamReads({
    ...names,
    displayNames: DISPLAY_NAMES,
    registry,
    waitMs,
    logger,
    ...(settings.positions && { positions: settings.positions }),
    open: async (onPosition) => {
      const keys = createStreamSyncKeyPorts(keyring, nodeStreamCrypto);
      const driver = openBetterSqlite3(":memory:");
      try {
        return await createHostedStreamReader({
          ...names,
          driver,
          owner,
          network,
          registry,
          blobs,
          keys,
          streamCrypto: nodeStreamCrypto,
          logger,
          maxSourceBytes,
          waitMs,
          onPosition: (position) => {
            const { rss, heapUsed, external } = process.memoryUsage();
            logger.debug(
              { rss, heapUsed, external },
              "hosted stream reads: memory after a load",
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
