import { withDeletePublicationFence } from "./delete-epoch.js";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";
import {
  heldPreviews,
  rebuildPreview,
  type LogPreview,
} from "./log-preview.js";
import { withOrigin } from "./merge.js";
import type { StoredRecord } from "./query.js";

export const LOG_OWNER_SUPPRESSION_SCHEMA = [
  `CREATE TABLE log_owner_suppression (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    PRIMARY KEY(connection_id,stream,pk_hash)) WITHOUT ROWID`,
  `CREATE TRIGGER suppress_run_rows_insert BEFORE INSERT ON run_rows
    WHEN NEW.op='upsert' AND EXISTS(
      SELECT 1 FROM runs r JOIN log_owner_suppression d ON d.connection_id=r.connection_id
      WHERE r.run_id=NEW.run_id AND d.stream=NEW.stream AND d.pk_hash=NEW.pk_hash)
    BEGIN SELECT RAISE(IGNORE); END`,
];

export function previewTouches(
  preview: LogPreview,
  keys: ReadonlySet<string>,
): boolean {
  return preview.operations.some((op) =>
    (op.kind === "complete" ? op.omitted : [op]).some((key) =>
      keys.has(JSON.stringify([op.stream, key.pkHash])),
    ),
  );
}

export async function suppressedKeys(
  deps: Pick<LocalSyncDeps, "db">,
  id: string,
) {
  const rows = await deps.db.query<{ stream: string; pk_hash: string }>(
    "SELECT stream,pk_hash FROM log_owner_suppression WHERE connection_id=?",
    [id],
  );
  return new Set(rows.map((row) => JSON.stringify([row.stream, row.pk_hash])));
}

/** The owner's erasure request survives any later apply rollback or replay.
 * The ordinary delete run still publishes the record's typed deletion key. */
export async function suppressOwnerRecord(
  deps: LocalSyncDeps,
  target: { connector: string; namespace: string },
  record: StoredRecord,
) {
  const id = controlScope(target.connector, target.namespace);
  return deps.queue.run(id, "end", () =>
    withDeletePublicationFence(deps.db, target.connector, async () => {
      const keys = new Set([JSON.stringify([record.stream, record.pkHash])]);
      const previews = await heldPreviews(deps, id);
      const first = previews.findIndex((preview) =>
        previewTouches(preview, keys),
      );
      const params = [id, record.stream, record.pkHash];
      await deps.db.batch(
        withOrigin("purge", [
          {
            sql: `INSERT OR IGNORE INTO log_owner_suppression
          SELECT connection_id,?,? FROM connections c WHERE c.connection_id=?
            AND c.control_state='active' AND c.deleted_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)`,
            params: [record.stream, record.pkHash, id],
          },
          ...["records", "log_final_records"].map((table) => ({
            sql: `DELETE FROM ${table} WHERE connection_id=? AND stream=? AND pk_hash=?
          AND EXISTS(SELECT 1 FROM log_owner_suppression WHERE connection_id=? AND stream=? AND pk_hash=?)`,
            params: [...params, ...params],
          })),
          {
            sql: `DELETE FROM run_rows WHERE op='upsert' AND stream=? AND pk_hash=?
              AND run_id IN (SELECT run_id FROM runs WHERE connection_id=?)
              AND EXISTS (SELECT 1 FROM log_owner_suppression WHERE connection_id=? AND stream=? AND pk_hash=?)`,
            params: [record.stream, record.pkHash, id, ...params],
          },
          {
            sql: `INSERT OR REPLACE INTO stream_change_marks(connection_id,stream,epoch,dirty)
              SELECT ?,?,COALESCE((SELECT epoch FROM stream_change_marks WHERE connection_id=? AND stream=?),0)+1,1`,
            params: [id, record.stream, id, record.stream],
          },
          ...(first < 0
            ? []
            : rebuildPreview(deps, id, previews.slice(0, first))),
        ]),
      );
    }),
  );
}

export async function suppressionCount(
  deps: Pick<LocalSyncDeps, "db">,
  id: string,
) {
  const [row] = await deps.db.query<{ count: number }>(
    "SELECT COUNT(*) AS count FROM log_owner_suppression WHERE connection_id=?",
    [id],
  );
  return row!.count;
}
