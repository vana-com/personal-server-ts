import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import {
  connectionUsesReplication,
  readState,
  replicationForConnection,
} from "./log-cutover-state.js";
import {
  controlScope,
  type ControlRead,
  type LogStreamMeta,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";
import { readerOf, type SqlReader, type SqlStatement } from "./driver.js";
import { operationStatements, type PreparedOperation } from "./log-batch.js";
import { releaseUnheldApplyPayloads } from "./log-scratch.js";
import {
  sameHash,
  type StreamLogAcceptance,
} from "./log-replication-evidence.js";
import { seenStamp } from "./merge.js";
import {
  listCursor,
  recordConfirmation,
  type RecordQuery,
  type StoredRecord,
} from "./query.js";
import type { OwnerRecordConfirmation } from "../storage/pdpp-records/types.js";

export const LOG_PREVIEW_SCHEMA = [
  `CREATE TABLE log_preview_segments (
    connection_id TEXT NOT NULL, position INTEGER NOT NULL,
    receipt TEXT NOT NULL, operations TEXT NOT NULL, streams TEXT NOT NULL,
    PRIMARY KEY (connection_id, position)) WITHOUT ROWID`,
  `CREATE TABLE log_preview_keys (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    PRIMARY KEY (connection_id, stream, pk_hash)) WITHOUT ROWID`,
  `CREATE TABLE log_preview_records (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    record_key TEXT NOT NULL, stamp_o INTEGER NOT NULL, stamp_r TEXT NOT NULL,
    body TEXT NOT NULL, body_sha256 TEXT NOT NULL, first_o INTEGER, seen_o INTEGER,
    seen_r TEXT, body_bytes INTEGER, stamp_n INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (connection_id, stream, pk_hash)) WITHOUT ROWID`,
  `CREATE INDEX log_preview_records_by_key ON log_preview_records(connection_id,stream,record_key)`,
  `CREATE TABLE log_preview_tombstones (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, pk_hash TEXT NOT NULL,
    stamp_o INTEGER NOT NULL, stamp_r TEXT NOT NULL, rank INTEGER NOT NULL, record_key TEXT,
    PRIMARY KEY (connection_id, stream, pk_hash)) WITHOUT ROWID`,
  `CREATE TABLE log_preview_heads (
    connection_id TEXT NOT NULL, stream TEXT NOT NULL, generation INTEGER NOT NULL,
    position INTEGER NOT NULL, data_hash TEXT NOT NULL, primary_key TEXT NOT NULL,
    profile_key TEXT NOT NULL, profile_version TEXT NOT NULL,
    complete INTEGER NOT NULL, observed_at INTEGER NOT NULL,
    PRIMARY KEY(connection_id,stream)) WITHOUT ROWID`,
  `CREATE TABLE log_preview_changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, connection_id TEXT NOT NULL,
    stream TEXT NOT NULL, pk_hash TEXT NOT NULL, record_key TEXT NOT NULL,
    op TEXT NOT NULL, stamp_o INTEGER NOT NULL)`,
  `CREATE INDEX log_preview_changes_by_key ON log_preview_changes(connection_id,stream,pk_hash)`,
  `CREATE VIEW log_accepted_records AS
    SELECT f.* FROM log_final_records f
    WHERE NOT EXISTS (SELECT 1 FROM log_preview_keys p
      WHERE p.connection_id=f.connection_id AND p.stream=f.stream AND p.pk_hash=f.pk_hash)
    UNION ALL SELECT * FROM log_preview_records`,
  `CREATE VIEW log_accepted_heads AS
    SELECT f.* FROM log_final_heads f WHERE NOT EXISTS(
      SELECT 1 FROM log_preview_heads p WHERE p.connection_id=f.connection_id AND p.stream=f.stream)
    UNION ALL SELECT * FROM log_preview_heads`,
  `CREATE VIEW log_accepted_changes AS
    SELECT seq,connection_id,stream,pk_hash,record_key,op,stamp_o FROM log_final_changes
    UNION ALL SELECT
      p.seq+COALESCE((SELECT seq FROM sqlite_sequence WHERE name='log_final_changes'),0),
      p.connection_id,p.stream,p.pk_hash,p.record_key,p.op,p.stamp_o
    FROM log_preview_changes p`,
];

const recordColumns =
  "connection_id,stream,pk_hash,record_key,stamp_o,stamp_r,body,body_sha256,first_o,seen_o,seen_r,body_bytes,stamp_n";

export const OWNER_RECORD_ACCEPTANCE_SCHEMA = [
  "DROP VIEW log_accepted_records",
  "ALTER TABLE log_final_records ADD COLUMN accepted_at INTEGER",
  "ALTER TABLE log_preview_records ADD COLUMN accepted_at INTEGER",
  // Keep the existing grant-facing view shape.
  `CREATE VIEW log_accepted_records AS
    SELECT ${recordColumns} FROM log_final_records f
    WHERE NOT EXISTS (SELECT 1 FROM log_preview_keys p
      WHERE p.connection_id=f.connection_id AND p.stream=f.stream AND p.pk_hash=f.pk_hash)
    UNION ALL SELECT ${recordColumns} FROM log_preview_records`,
];

/** Recover the first verified acceptance of each still-visible legacy preview row. */
export async function backfillPreviewAcceptance(
  db: SqlReader,
): Promise<SqlStatement[]> {
  const segments = await db.query<{
    connection_id: string;
    receipt: string;
    operations: string;
  }>(
    "SELECT connection_id,receipt,operations FROM log_preview_segments ORDER BY position",
  );
  const statements: SqlStatement[] = [];
  for (const segment of segments) {
    const receipt = JSON.parse(segment.receipt) as StreamLogAcceptance;
    const operations = JSON.parse(segment.operations) as PreparedOperation[];
    for (const operation of operations) {
      if (operation.kind !== "upsert") continue;
      statements.push({
        sql: `UPDATE log_preview_records SET accepted_at=?
          WHERE accepted_at IS NULL AND connection_id=? AND stream=? AND pk_hash=?
            AND stamp_o=? AND stamp_r=? AND stamp_n=? AND body_sha256=?`,
        params: [
          receipt.acceptedAt,
          segment.connection_id,
          operation.stream,
          operation.pkHash,
          operation.stampO,
          operation.stampR,
          operation.ordinal,
          operation.bodySha256,
        ],
      });
    }
  }
  return statements;
}

export interface LogPreview {
  readonly receipt: StreamLogAcceptance;
  readonly operations: readonly PreparedOperation[];
  readonly streams: readonly LogStreamMeta[];
}

export async function heldPreviews(
  deps: Pick<LocalSyncDeps, "db">,
  connectionId: string,
): Promise<LogPreview[]> {
  const rows = await deps.db.query<{
    receipt: string;
    operations: string;
    streams: string;
  }>(
    "SELECT receipt,operations,streams FROM log_preview_segments WHERE connection_id=? ORDER BY position",
    [connectionId],
  );
  return rows.map((row) => ({
    receipt: JSON.parse(row.receipt) as StreamLogAcceptance,
    operations: JSON.parse(row.operations) as PreparedOperation[],
    streams: JSON.parse(row.streams) as LogStreamMeta[],
  }));
}

/** Copy only affected keys from the current base and fold in log order.
 * Canonical histories, stream heads, checkpoints and blob links have no
 * triggers on the preview tables. */
export function rebuildPreview(
  deps: Pick<LocalSyncDeps, "newOp">,
  connectionId: string,
  previews: readonly LogPreview[],
): SqlStatement[] {
  const statements: SqlStatement[] = [
    ...["segments", "keys", "records", "tombstones", "heads", "changes"].map(
      (table) => ({
        sql: `DELETE FROM log_preview_${table} WHERE connection_id=?`,
        params: [connectionId],
      }),
    ),
  ];
  if (previews.length === 0)
    return [...statements, releaseUnheldApplyPayloads(connectionId)];
  for (const preview of previews) {
    statements.push({
      sql: "INSERT INTO log_preview_segments VALUES (?,?,?,?,?)",
      params: [
        connectionId,
        preview.receipt.position,
        JSON.stringify(preview.receipt),
        JSON.stringify(preview.operations),
        JSON.stringify(preview.streams),
      ],
    });
    const head = preview.receipt.members.find(
      (member) => member.scope === preview.receipt.scope,
    )!;
    for (const stream of preview.streams)
      statements.push({
        sql: "INSERT OR REPLACE INTO log_preview_heads VALUES (?,?,?,?,?,?,?,?,?,?)",
        params: [
          connectionId,
          stream.stream,
          preview.receipt.generation,
          head.position,
          head.dataHash,
          JSON.stringify(stream.primaryKey),
          stream.profile.key,
          stream.profile.version,
          stream.complete ? 1 : 0,
          preview.receipt.acceptedAt,
        ],
      });
    for (const op of preview.operations) {
      const keys = op.kind === "complete" ? op.omitted : [op];
      for (const key of keys)
        statements.push({
          sql: "INSERT OR IGNORE INTO log_preview_keys VALUES (?,?,?)",
          params: [connectionId, op.stream, key.pkHash],
        });
    }
  }
  const columns = `${recordColumns},accepted_at`;
  const tombstoneColumns =
    "connection_id,stream,pk_hash,stamp_o,stamp_r,rank,record_key";
  statements.push(
    {
      sql: `INSERT INTO log_preview_records (${columns}) SELECT ${columns} FROM log_final_records
        WHERE (connection_id,stream,pk_hash) IN
          (SELECT connection_id,stream,pk_hash FROM log_preview_keys WHERE connection_id=?)`,
      params: [connectionId],
    },
    {
      sql: `INSERT INTO log_preview_tombstones (${tombstoneColumns}) SELECT ${tombstoneColumns} FROM log_final_tombstones
        WHERE (connection_id,stream,pk_hash) IN
          (SELECT connection_id,stream,pk_hash FROM log_preview_keys WHERE connection_id=?)`,
      params: [connectionId],
    },
  );
  for (const preview of previews)
    for (const statement of operationStatements(
      connectionId,
      deps.newOp(),
      preview.operations,
      new Map(),
      "preview",
      preview.receipt.acceptedAt,
    ))
      statements.push(statement);
  statements.push({
    sql: `INSERT INTO log_preview_changes(connection_id,stream,pk_hash,record_key,op,stamp_o)
      SELECT k.connection_id,k.stream,k.pk_hash,COALESCE(p.record_key,f.record_key),
        CASE WHEN p.pk_hash IS NULL THEN 'remove' ELSE 'upsert' END,
        COALESCE(p.stamp_o,t.stamp_o,f.stamp_o)
      FROM log_preview_keys k
      LEFT JOIN log_preview_records p USING(connection_id,stream,pk_hash)
      LEFT JOIN log_final_records f USING(connection_id,stream,pk_hash)
      LEFT JOIN log_preview_tombstones t USING(connection_id,stream,pk_hash)
      WHERE k.connection_id=? AND (p.pk_hash IS NOT NULL OR f.pk_hash IS NOT NULL)
        AND (p.pk_hash IS NULL OR f.pk_hash IS NULL OR p.stamp_o!=f.stamp_o
          OR p.stamp_r!=f.stamp_r OR p.stamp_n!=f.stamp_n OR p.body_sha256!=f.body_sha256)
      ORDER BY k.stream,k.pk_hash`,
    params: [connectionId],
  });
  statements.push(releaseUnheldApplyPayloads(connectionId));
  return statements;
}

export function sameControl(
  receipt: StreamLogAcceptance,
  control: ControlRead,
): boolean {
  const effective =
    receipt.members.find(
      (member) => member.scope === receipt.scope.slice(0, -".~log".length),
    ) ?? receipt.control;
  return (
    control.found &&
    !control.deleted &&
    control.version === effective.position &&
    sameHash(effective.dataHash, control.dataHash) &&
    sameHash(effective.metadataHash, control.metadataHash)
  );
}

/** Return the identity of the authorized suffix. The read checks that identity
 * together with live local control and suppression before copying a body. */
export async function eligibleSuffix(
  deps: LocalSyncDeps,
  connectionId: string,
  ownerOffline = false,
) {
  const db = readerOf(deps.db);
  const held = await db.query<{
    connector: string;
    ns: string;
    generation: number;
    receipt: string;
  }>(
    `SELECT c.connector,c.ns,c.generation,p.receipt FROM log_preview_segments p
        JOIN connections c ON c.connection_id=p.connection_id
        WHERE c.connection_id=? AND ${readState("c")}='active' AND c.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)
        ORDER BY p.position`,
    [connectionId],
  );
  if (held.length === 0) return "";
  const replication = await replicationForConnection(deps, connectionId);
  if (!replication) return null;
  const { connector, ns, generation } = held[0]!;
  let control: ControlRead;
  try {
    control = await deps.registry.read(controlScope(connector, ns));
  } catch {
    // The owner can see a previously verified local preview while offline.
    // Grants still require live control and writer authority before delivery.
    if (!ownerOffline) return null;
    return held.at(-1)!.receipt;
  }
  for (const { receipt: encoded } of held) {
    const receipt = JSON.parse(encoded) as StreamLogAcceptance;
    if (receipt.generation !== generation || !sameControl(receipt, control))
      return null;
    const authority = await replication.writerAuthority(receipt);
    if (authority === "revoked" || (!ownerOffline && authority !== "current"))
      return null;
  }
  return held.at(-1)!.receipt;
}

export interface OwnerRecord extends StoredRecord, OwnerRecordConfirmation {}

const finalMatch = `FROM log_final_records f WHERE f.connection_id=r.connection_id
  AND f.stream=r.stream AND f.pk_hash=r.pk_hash AND f.body_sha256=r.body_sha256
  AND f.body=r.body AND f.stamp_o=r.stamp_o AND f.stamp_r=r.stamp_r AND f.stamp_n=r.stamp_n`;
const finalized = `EXISTS(SELECT 1 ${finalMatch})`;
const finalAcceptance = `(SELECT f.accepted_at ${finalMatch})`;

/** Used by the direct owner query and the linked, sorted HTTP listing. */
function ownerRows(
  targets: readonly {
    id: string;
    suffix: string | null;
    replicated: boolean;
  }[],
  stream: string,
) {
  return {
    params: targets.flatMap(({ id, suffix, replicated }) => [
      id,
      stream,
      suffix,
      Number(replicated),
    ]),
    cte: `owner_targets(connection_id,stream,suffix,replicated) AS (
        VALUES ${targets.map(() => "(?,?,?,?)").join(",")}
      ),
      owner_active AS (
        SELECT t.connection_id,t.stream,t.replicated,t.suffix=(SELECT p.receipt FROM log_preview_segments p
          WHERE p.connection_id=t.connection_id ORDER BY p.position DESC LIMIT 1) AS preview
        FROM owner_targets t JOIN connections c USING(connection_id)
        WHERE ${readState("c")} IN ('active','absent') AND c.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)
          AND NOT EXISTS (SELECT 1 FROM log_cutovers co
            WHERE (co.legacy_id=c.connection_id AND co.published=1) OR (co.lifetime=c.connection_id AND co.erased_at_version IS NOT NULL))
      ), owner_records AS (
        SELECT r.connection_id,r.stream,r.record_key,r.pk_hash,r.body,${seenStamp("r.").o} AS stamp_o,
          CASE WHEN a.replicated=0 OR ${finalized} THEN 'finalized' ELSE 'local' END AS confirmation,
          ${finalAcceptance} AS accepted_at
        FROM records r JOIN owner_active a USING(connection_id,stream)
        WHERE NOT (COALESCE(a.preview,0)=1 AND EXISTS (SELECT 1 FROM log_preview_keys k
          WHERE k.connection_id=r.connection_id AND k.stream=r.stream AND k.pk_hash=r.pk_hash
            AND ${seenStamp("r.").o} <= COALESCE(
              (SELECT MAX(p.stamp_o) FROM log_preview_records p WHERE p.connection_id=k.connection_id AND p.stream=k.stream AND p.pk_hash=k.pk_hash),
              (SELECT MAX(t.stamp_o) FROM log_preview_tombstones t WHERE t.connection_id=k.connection_id AND t.stream=k.stream AND t.pk_hash=k.pk_hash),
              0)))
        UNION ALL
        SELECT r.connection_id,r.stream,r.record_key,r.pk_hash,r.body,${seenStamp("r.").o} AS stamp_o,
          CASE WHEN ${finalized} THEN 'finalized' ELSE 'provisional' END AS confirmation,
          CASE WHEN ${finalized} THEN ${finalAcceptance} ELSE r.accepted_at END AS accepted_at
        FROM log_preview_records r JOIN owner_active a USING(connection_id,stream)
        WHERE COALESCE(a.preview,0)=1 AND NOT EXISTS (SELECT 1 FROM records local WHERE local.connection_id=r.connection_id
          AND local.stream=r.stream AND local.pk_hash=r.pk_hash AND ${seenStamp("local.").o}>r.stamp_o)
      ), owner_visible_records AS (
        SELECT r.* FROM owner_records r WHERE NOT EXISTS (SELECT 1 FROM log_owner_suppression d
          WHERE d.connection_id=r.connection_id AND d.stream=r.stream AND d.pk_hash=r.pk_hash)
      )`,
  };
}

export function createOwnerRecordQuery(
  deps: LocalSyncDeps,
  canonical: RecordQuery,
) {
  const db = readerOf(deps.db);

  async function read(
    connectionId: string,
    stream: string,
    recordKey: string | null,
    after: { recordKey: string; pkHash: string } | undefined,
    limit: number,
  ): Promise<OwnerRecord[]> {
    const suffix = await eligibleSuffix(deps, connectionId, true);
    const view = ownerRows(
      [{ id: connectionId, suffix, replicated: true }],
      stream,
    );
    const rows = await db.query<{
      record_key: string;
      pk_hash: string;
      body: string;
      stamp_o: number;
      confirmation: OwnerRecord["confirmation"];
      accepted_at: number | null;
    }>(
      `WITH ${view.cte}
      SELECT record_key,pk_hash,body,stamp_o,confirmation,accepted_at FROM owner_visible_records
      WHERE 1=1 ${recordKey === null ? "" : "AND record_key=?"}
        ${after ? "AND (record_key,pk_hash)>(?,?)" : ""}
      ORDER BY record_key,pk_hash LIMIT ?`,
      [
        ...view.params,
        ...(recordKey === null ? [] : [recordKey]),
        ...(after ? [after.recordKey, after.pkHash] : []),
        limit,
      ],
    );
    return rows.map((row) => ({
      stream,
      recordKey: row.record_key,
      pkHash: row.pk_hash,
      body: row.body,
      emittedAt: row.stamp_o,
      ...recordConfirmation(row),
    }));
  }
  return {
    async listingView(connectionIds: readonly string[], stream: string) {
      const targets = await Promise.all(
        [...new Set(connectionIds)].map(async (id) => ({
          id,
          suffix: await eligibleSuffix(deps, id, true),
          replicated: await connectionUsesReplication(deps, id),
        })),
      );
      // A page uses both the working and the accepted fold. Expire its offset
      // when either changes, even when the accepted history itself is static.
      const [clocks] = await db.query(
        `SELECT
          (SELECT seq FROM sqlite_sequence WHERE name='record_changes') AS working,
          (SELECT seq FROM sqlite_sequence WHERE name='log_preview_changes') AS preview,
          (SELECT seq FROM sqlite_sequence WHERE name='log_final_changes') AS finalized,
          (SELECT COUNT(*) FROM log_owner_suppression WHERE connection_id IN (${connectionIds.map(() => "?").join(",")})) AS suppression`,
        connectionIds,
      );
      return {
        ...ownerRows(targets, stream),
        revision: bytesToHex(
          sha256(new TextEncoder().encode(JSON.stringify([targets, clocks]))),
        ),
      };
    },
    async getRecord(
      input: Parameters<RecordQuery["getRecord"]>[0],
    ): Promise<OwnerRecord | null> {
      if (!(await connectionUsesReplication(deps, input.connectionId))) {
        const row = await canonical.getRecord(input);
        return row && { ...row, confirmation: "finalized", acceptedAt: null };
      }
      return (
        (
          await read(
            input.connectionId,
            input.stream,
            input.recordKey,
            undefined,
            1,
          )
        )[0] ?? null
      );
    },
    async listRecords(input: {
      readonly connectionId: string;
      readonly stream: string;
      readonly after?: { readonly recordKey: string; readonly pkHash: string };
      readonly limit?: number;
    }): Promise<{
      readonly records: readonly OwnerRecord[];
      readonly hasMore: boolean;
    }> {
      const limit = Math.max(1, Math.min(100, Math.trunc(input.limit ?? 25)));
      if (!(await connectionUsesReplication(deps, input.connectionId))) {
        const page = await canonical.listRecords({
          connectionId: input.connectionId,
          stream: input.stream,
          limit,
          ...(input.after && {
            cursor: listCursor(input.after.recordKey, input.after.pkHash),
          }),
        });
        return {
          records: page.records.map((row) => ({
            ...row,
            confirmation: "finalized",
            acceptedAt: null,
          })),
          hasMore: page.nextCursor !== null,
        };
      }
      const page = await read(
        input.connectionId,
        input.stream,
        null,
        input.after,
        limit + 1,
      );
      return { records: page.slice(0, limit), hasMore: page.length > limit };
    },
  };
}
