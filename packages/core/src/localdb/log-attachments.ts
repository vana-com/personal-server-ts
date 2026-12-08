import {
  parseScope,
  type LogAttachmentReference,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { ciphertextReference } from "../stream-sync/lifetime-custody.js";
import { spoolAttachments, type BlobDescriptor } from "./blobs.js";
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
      const reference = ciphertextReference(cipher);
      const address = reference.cipherSha256.slice(2);
      await spool.add(address, cipher);
      refs.push({ stream: parsed.stream, blobId, address, ...reference });
    },
  );
  return refs.sort((a, b) =>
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
