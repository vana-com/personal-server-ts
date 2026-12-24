// Which ciphertext holds each attachment of a generation. A reader installs
// these rows; `log-attachments.ts` seals the attachments they name.
import type { LogAttachmentReference } from "@opendatalabs/personal-server-ts-stream-sync";
import type { SqlStatement } from "./driver.js";

export const LOG_ATTACHMENTS_SCHEMA = [
  `CREATE TABLE log_attachment_refs (
    connection_id TEXT NOT NULL REFERENCES connections(connection_id) ON DELETE CASCADE,
    generation INTEGER NOT NULL, stream TEXT NOT NULL, blob_id TEXT NOT NULL,
    cipher_sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
    PRIMARY KEY(connection_id,generation,stream,blob_id)
  ) WITHOUT ROWID`,
];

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
