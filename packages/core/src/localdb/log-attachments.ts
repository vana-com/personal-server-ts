import {
  parseScope,
  streamScope,
  type LogEntry,
  type LogAttachmentReference,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { ciphertextReference } from "../stream-sync/lifetime-custody.js";
import type { SeedAttachmentLoss } from "./replication-host.js";
import {
  checkAttachmentBytes,
  spoolAttachments,
  type BlobDescriptor,
} from "./blobs.js";
import type { LocalSyncDeps } from "./deps.js";
import type { SqlStatement } from "./driver.js";
import type { Spool } from "./log-spool.js";

export const LOG_ATTACHMENTS_SCHEMA = [
  `CREATE TABLE log_attachment_refs (
    connection_id TEXT NOT NULL REFERENCES connections(connection_id) ON DELETE CASCADE,
    generation INTEGER NOT NULL, stream TEXT NOT NULL, blob_id TEXT NOT NULL,
    cipher_sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
    PRIMARY KEY(connection_id,generation,stream,blob_id)
  ) WITHOUT ROWID`,
];

export async function sealLogAttachments(
  deps: LocalSyncDeps,
  descriptors: readonly BlobDescriptor[],
  spool: Spool,
): Promise<readonly LogAttachmentReference[]> {
  const refs: LogAttachmentReference[] = [];
  await spoolAttachments(
    deps,
    descriptors,
    async ({ scope, blobId }, cipher) => {
      const parsed = parseScope(scope);
      if (parsed?.kind !== "stream")
        throw new Error("Attachment requires a stream scope");
      refs.push(await spoolReference(spool, parsed.stream, blobId, cipher));
    },
  );
  return refs;
}

async function spoolReference(
  spool: Spool,
  stream: string,
  blobId: string,
  cipher: Uint8Array,
): Promise<LogAttachmentReference> {
  const reference = ciphertextReference(cipher);
  const address = reference.cipherSha256.slice(2);
  await spool.add(address, cipher);
  return { stream, blobId, address, ...reference };
}

export function orderedAttachmentReferences(
  refs: Iterable<LogAttachmentReference>,
): LogAttachmentReference[] {
  return [...refs].sort((a, b) =>
    a.stream === b.stream
      ? a.blobId < b.blobId
        ? -1
        : a.blobId === b.blobId
          ? 0
          : 1
      : a.stream < b.stream
        ? -1
        : 1,
  );
}

function attachmentIds(value: unknown): ReadonlySet<string> {
  const ids = new Set<string>();
  const pending: [string, unknown][] = [["", value]];
  while (pending.length) {
    const [key, next] = pending.pop()!;
    if (next !== null && typeof next === "object") {
      for (const entry of Object.entries(next)) pending.push(entry);
    } else if (typeof next === "string") {
      // Bare digests are ambiguous unless the record names a blob or its hash.
      const prefixed = next.startsWith("sha256:");
      const hash = prefixed ? next.slice(7) : next;
      if (
        (prefixed || key === "blob_id" || key === "sha256") &&
        /^[0-9a-f]{64}$/.test(hash)
      )
        ids.add(hash);
    }
  }
  return ids;
}

/** Inventory the verified snapshot winners while the fold reads their bodies. */
export function createSeedAttachmentInventory(
  deps: LocalSyncDeps,
  spool: Spool,
  legacy: { connector: string; ns: string; generation: number },
  successorNs: string,
) {
  const seen = new Set<string>();
  const references = new Map<string, LogAttachmentReference>();
  const losses: SeedAttachmentLoss[] = [];
  return {
    references,
    losses,
    async add(records: readonly LogEntry[]) {
      for (const record of records) {
        if (record.kind !== "upsert") continue;
        const { stream } = record;
        for (const blobId of attachmentIds(record.value)) {
          const key = JSON.stringify([stream, blobId]);
          if (seen.has(key)) continue;
          seen.add(key);
          const oldScope = streamScope(legacy.connector, legacy.ns, stream);
          const scope = streamScope(legacy.connector, successorNs, stream);
          // `null` says the object does not exist. A failed read says nothing
          // about it, so it must not be reported as a loss: the successor
          // never looks in the legacy scope again.
          let unread: unknown;
          const cipher = await deps.blobs
            .get(`${oldScope}/g${legacy.generation}-b-${blobId}`)
            .catch((error: unknown) => {
              unread = error ?? new Error("legacy attachment read failed");
              return null;
            });
          let bytes: Uint8Array | undefined;
          if (cipher !== null) {
            try {
              bytes = await deps.keys.decrypt(oldScope, cipher);
              checkAttachmentBytes(blobId, bytes);
            } catch {
              bytes = undefined;
            }
          }
          if (!bytes) {
            // A verified local copy can fill a hole in legacy storage.
            const [stored] = await deps.db.query<{ bytes: Uint8Array | null }>(
              "SELECT bytes FROM blobs WHERE blob_id=?",
              [blobId],
            );
            if (stored?.bytes) {
              try {
                checkAttachmentBytes(blobId, stored.bytes);
                bytes = stored.bytes;
              } catch {
                // The report records references with no verified copy.
              }
            }
          }
          if (bytes) {
            const sealed = await deps.keys.encrypt(scope, bytes);
            references.set(
              key,
              await spoolReference(spool, stream, blobId, sealed),
            );
          } else if (unread !== undefined) {
            // The connection stays on its legacy log and the seed is retried.
            throw new Error(
              `cutover: legacy attachment ${blobId} could not be read`,
              { cause: unread },
            );
          } else {
            losses.push({ stream, blobId });
          }
        }
      }
    },
  };
}

export function installLogAttachments(
  connectionId: string,
  generation: number,
  refs: readonly LogAttachmentReference[],
): SqlStatement[] {
  return refs.map(({ stream, blobId, cipherSha256, sizeBytes }) => ({
    sql: `INSERT OR REPLACE INTO log_attachment_refs
      (connection_id,generation,stream,blob_id,cipher_sha256,size_bytes)
      VALUES (?,?,?,?,?,?)`,
    params: [connectionId, generation, stream, blobId, cipherSha256, sizeBytes],
  }));
}
