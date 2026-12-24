import {
  PdppBindingError,
  isRfc3339DateTime,
  type ReplaceStreamResult,
  type ReplaceStreamInput as SqliteReplaceStreamInput,
} from "@opendatalabs/personal-server-ts-core/pdpp-http";
export {
  PdppBindingError,
  isRfc3339DateTime,
  type ReplaceStreamResult,
  type ReplaceStreamInput as SqliteReplaceStreamInput,
} from "@opendatalabs/personal-server-ts-core/pdpp-http";
import { existingSourceDeleteJournal } from "./source-delete-journal.js";
import { SourceWriteFencedError } from "@opendatalabs/personal-server-ts-core/localdb";
import { assertSupportedSchemaVersions } from "./schema-versions.js";
import type { ReplicaCanonicalPort } from "./pdpp-replica-canonical-port.js";
import {
  binaryLength,
  readBinary,
  readBinaryRange,
  verifyBinary,
} from "./pdpp-binary-chunks.js";
import type { DeclarationBinding } from "@opendatalabs/personal-server-ts-core/replication/envelope";
import { timeSortKey } from "@opendatalabs/personal-server-ts-core/pdpp";
import {
  selectSyncChange,
  createSyncReferences,
  type ChangesSinceCursorPayload,
  decodeListCursor,
  decodeSyncPageCursor,
  listSnapshotPage,
  compareRecordIdentity,
  LIST_ORDER_COLUMNS,
  assertListCursorSort,
  cursorPosition,
  fieldSortKey,
  type ListPosition,
  type ListSort,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import type { Database } from "better-sqlite3";
import { PdppError } from "@opendatalabs/personal-server-ts-core/errors/pdpp";
import { createHash } from "node:crypto";
import { randomUUID } from "node:crypto";
import {
  encodeRecordKey,
  planIngest,
  RecordKeyError,
  summarizeIngest,
  decodeCursor,
  encodeCursor,
  InvalidCursorSyntaxError,
  CursorExpiredError,
  InvalidCursorError,
  BlobConflictError,
  type PdppRecordStore,
  type ChangesSinceOptions,
  type ChangesSincePage,
  type IngestOutcome,
  type IngestResult,
  type ListRecordsOptions,
  type ListRecordsPage,
  type PdppBlobMeta,
  type PdppRecordEnvelopeInput,
  type PdppRecordRow,
  type PdppStoredRecord,
  type RecordDataValidator,
  type StreamListing,
  type StreamSemantics,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import {
  isCompletionTime,
  liveSnapshotDigest,
  parseCompletionRequest,
  StreamCompletionError,
  type NativeStreamCompletionReceipt,
  type StreamCompletionRequest,
  type StreamDeclarationResolver,
} from "./pdpp-stream-completion.js";

export {
  StreamCompletionError,
  type NativeStreamCompletionReceipt,
  type StreamCompletionFailure,
  type StreamCompletionProof,
  type StreamCompletionRequest,
  type StreamDeclarationResolver,
} from "./pdpp-stream-completion.js";

export interface PdppInstanceBinding {
  instance: string;
  sourceId: string | null;
  label: string;
  deletedAt: string | null;
  method: string | null;
  generation: number;
  resetClock: number;
  empty?: boolean;
}

/** Outcome of a P7 stream replace. `applied: false` means nothing was written. */
/** One P7 completion receipt, see migration v7. */
export interface StreamCompletionReceipt {
  instance: string;
  stream: string;
  method: string;
  generation: number;
  sourceCollectedAt: string;
  /** Write clock value when the replace committed. */
  writeSeq: number;
  liveCount: number;
}

/** The refusal of an append-only delete while replication is enabled. */
function appendOnlyDeleteUnsupported(): PdppError {
  return new PdppError(
    "append_only_delete_unsupported",
    "This server replicates its records, and replication cannot carry an append-only delete",
  );
}

function blobIdForBytes(bytes: Uint8Array): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

/**
 * Schema migrations for the desktop SQLite backend of the PDPP record
 * persistence index, applied in order and tracked in `pdpp_schema_version`
 * so re-opening an existing database never re-runs or reinterprets an
 * already-applied migration (C7: "no schema version, no ALTER path").
 *
 * `pdpp_records` holds current state (one row per instance+stream+record_key).
 * `pdpp_record_changes` holds full version history for mutable_state streams
 * (append_only streams only ever have one history row per key, at version 1,
 * since duplicates are no-ops). `pdpp_blobs` holds blob metadata,
 * `pdpp_blob_bytes` holds bytes, and `pdpp_blob_claims` ties pending uploads
 * to an instance generation.
 */
const MIGRATIONS: string[] = [
  // v1: initial schema.
  `
CREATE TABLE IF NOT EXISTS pdpp_records (
  instance TEXT NOT NULL,
  stream TEXT NOT NULL,
  record_key TEXT NOT NULL,
  data TEXT, -- JSON; NULL when deleted = 1
  version INTEGER NOT NULL,
  emitted_at TEXT NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  deleted_at TEXT,
  PRIMARY KEY (instance, stream, record_key)
);

CREATE TABLE IF NOT EXISTS pdpp_record_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  instance TEXT NOT NULL,
  stream TEXT NOT NULL,
  record_key TEXT NOT NULL,
  version INTEGER NOT NULL,
  data TEXT, -- JSON; NULL for a tombstone version
  emitted_at TEXT NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  deleted_at TEXT,
  written_at INTEGER NOT NULL -- monotonic write sequence, for changes_since horizons
);

CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_lookup
  ON pdpp_record_changes (instance, stream, record_key, version);

CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_horizon
  ON pdpp_record_changes (stream, instance, written_at);

CREATE INDEX IF NOT EXISTS idx_pdpp_records_stream
  ON pdpp_records (stream, instance, emitted_at);

CREATE TABLE IF NOT EXISTS pdpp_blobs (
  blob_id TEXT PRIMARY KEY,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pdpp_write_clock (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  value INTEGER NOT NULL
);
INSERT OR IGNORE INTO pdpp_write_clock (id, value) VALUES (1, 0);
`,
  // v2: blob_ref reverse index (C2 fix — blob authorization must be able to
  // find the record that references a blob_id, not trust field-name
  // presence alone). Extracted from data.blob_ref.blob_id at write time so
  // lookup is an indexed column read, not a per-request JSON scan.
  `
ALTER TABLE pdpp_records ADD COLUMN blob_id TEXT;

CREATE INDEX IF NOT EXISTS idx_pdpp_records_blob_id
  ON pdpp_records (blob_id);
`,
  // v3: actual blob byte storage, separate from `pdpp_blobs` metadata so an
  // existing metadata-only row (legacy fixture, or a blob whose bytes were
  // never ingested by this store) is untouched by this migration and simply
  // has no matching pdpp_blob_bytes row -- getBlobBytes reports that as
  // "unavailable", not as corruption.
  `
CREATE TABLE IF NOT EXISTS pdpp_blob_bytes (
  blob_id TEXT PRIMARY KEY REFERENCES pdpp_blobs (blob_id),
  bytes BLOB NOT NULL
);
`,
  // v4: persist the method generation and generation-scoped blob claims.
  // Existing instances begin with an unbound method.
  `
CREATE TABLE IF NOT EXISTS pdpp_instance_binding (
  instance TEXT PRIMARY KEY,
  method TEXT,
  generation INTEGER NOT NULL CHECK (generation > 0),
  reset_clock INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO pdpp_instance_binding (instance, method, generation, reset_clock)
SELECT DISTINCT instance, NULL, 1, 0 FROM pdpp_records;

CREATE TABLE IF NOT EXISTS pdpp_blob_claims (
  blob_id TEXT NOT NULL REFERENCES pdpp_blobs (blob_id),
  instance TEXT NOT NULL,
  generation INTEGER NOT NULL,
  PRIMARY KEY (blob_id, instance)
);

INSERT OR IGNORE INTO pdpp_blob_claims (blob_id, instance, generation)
SELECT DISTINCT r.blob_id, r.instance, b.generation
FROM pdpp_records r
JOIN pdpp_instance_binding b ON b.instance = r.instance
JOIN pdpp_blobs m ON m.blob_id = r.blob_id
WHERE r.blob_id IS NOT NULL AND r.deleted = 0;
`,
  // v5: database epoch for opaque cursor binding. Tokens from a different
  // records DB, a rebuilt records DB, or a pre-epoch implementation expire
  // instead of being interpreted against this store.
  `
CREATE TABLE IF NOT EXISTS pdpp_store_metadata (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  epoch TEXT NOT NULL
);
`,
  // v6: the instance handle is also the connection id. Keep its source,
  // owner-facing label, and deletion tombstone on the existing binding row.
  `
ALTER TABLE pdpp_instance_binding ADD COLUMN source_id TEXT;
ALTER TABLE pdpp_instance_binding ADD COLUMN label TEXT NOT NULL DEFAULT '';
ALTER TABLE pdpp_instance_binding ADD COLUMN deleted_at TEXT;
`,
  // v7: completion evidence for P7. A row says the stream's current live set
  // is exactly what one full replace by `method` in `generation` delivered,
  // collected at the producer's `source_collected_at`. Only `replaceStream`
  // writes it; any other write to the stream deletes it.
  `
CREATE TABLE IF NOT EXISTS pdpp_stream_completion (
  instance TEXT NOT NULL,
  stream TEXT NOT NULL,
  method TEXT NOT NULL,
  generation INTEGER NOT NULL,
  source_collected_at TEXT NOT NULL,
  write_seq INTEGER NOT NULL,
  live_count INTEGER NOT NULL,
  PRIMARY KEY (instance, stream)
);
`,
  // v8: arrival order for the legacy view. Desktop served a stream in the
  // order each live key last arrived, and an unchanged re-delivery moved a
  // key to the end without a new version. A row holds the latest arrival of
  // one live key in the generation that wrote it. It is not record state:
  // no version, emitted_at, history row or write clock moves with it. Rows
  // stored before v8 have none, and none is guessed for them.
  `
CREATE TABLE IF NOT EXISTS pdpp_record_arrival (
  instance TEXT NOT NULL,
  stream TEXT NOT NULL,
  record_key TEXT NOT NULL,
  generation INTEGER NOT NULL,
  arrival INTEGER NOT NULL,
  PRIMARY KEY (instance, stream, record_key)
);

CREATE INDEX IF NOT EXISTS idx_pdpp_record_arrival_order
  ON pdpp_record_arrival (instance, stream, arrival);
`,
  // v9: native completion receipts (completeStreams). A receipt may now carry
  // the digest of the live set it describes and how its time was taken. Both
  // are null on every receipt P7 writes and on every receipt stored before
  // v9, which stay producer-asserted and are never relabeled. The columns are
  // added by `addCompletionProofColumns`, which keeps one that already exists
  // only if it is a compatible nullable TEXT column, so a database whose
  // version was only rewound can be upgraded again.
  "",
  // v10: cover the stream-summary query so it need not visit JSON record rows.
  `
CREATE INDEX IF NOT EXISTS idx_pdpp_records_live_instance_stream_emitted_at
  ON pdpp_records (instance, stream, emitted_at)
  WHERE deleted = 0;
`,
  // v11: monotonic cursor for arrival-only ordering changes in the legacy view.
  `
CREATE TABLE IF NOT EXISTS pdpp_record_arrival_clock (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  value INTEGER NOT NULL
);
INSERT OR IGNORE INTO pdpp_record_arrival_clock (id, value) VALUES (1, 0);
`,
  // v12: ordered history traversal and one-key as-of lookup. The horizon
  // index alone scans an instance's full history for every outer row.
  `
CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_snapshot_order
  ON pdpp_record_changes (stream, emitted_at, record_key, instance, written_at);
CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_snapshot_latest
  ON pdpp_record_changes (instance, stream, record_key, written_at DESC, version DESC);
`,
  // v13: an `emitted_key` that orders emitted time by instant rather than by
  // timestamp text, for list order, list seeks and the latest stream time.
  // `migrateToV13` applies it.
  "",
  // v14: one recoverable export-to-live transition per Claude connection.
  `CREATE TABLE IF NOT EXISTS pdpp_claude_transition (
    instance TEXT PRIMARY KEY,
    archive_instance TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL,
    snapshots_json TEXT NOT NULL,
    conversations_covered INTEGER NOT NULL DEFAULT 0
  );`,
  // v15: expression index for the retained-history blob reference check in
  // `deleteUnclaimedBlobs`. Without it each candidate blob scanned every
  // history row at every writable open. `json_valid` guards the extraction:
  // `json_extract` raises on malformed JSON, which would make this index
  // (and every later insert of such a row) fail. The outer CAST gives the
  // expression TEXT affinity, which the TEXT `blob_id` comparison needs before
  // the planner will search it; a CASE alone does not provide that. Additive
  // only; the expression must stay identical to `noRetainedHistoryReferenceSql`.
  `
CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_blob_ref
  ON pdpp_record_changes (CAST(CASE WHEN json_valid(data) THEN json_extract(data, '$.blob_ref.blob_id') END AS TEXT));
`,
  // v16: converge main v15 (history index) with Desktop v15 (Strava).
  // Either v15 database may lack the other addition; preserve both by presence.
  `CREATE TABLE IF NOT EXISTS pdpp_strava_transition (
    instance TEXT PRIMARY KEY,
    archive_instance TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL,
    snapshots_json TEXT NOT NULL,
    activities_covered INTEGER NOT NULL DEFAULT 0
  );
CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_blob_ref
  ON pdpp_record_changes (CAST(CASE WHEN json_valid(data) THEN json_extract(data, '$.blob_ref.blob_id') END AS TEXT));
`,
  // v17: every retained write horizon identifies the history, even after
  // an exact database copy forks at the same numeric write sequence.
  `
CREATE TABLE IF NOT EXISTS pdpp_cursor_history_control (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  origin TEXT NOT NULL,
  floor INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pdpp_cursor_history_marks (
  seq INTEGER PRIMARY KEY,
  mark TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pdpp_cursor_scope_marks (
  instance TEXT NOT NULL,
  stream TEXT NOT NULL,
  mark TEXT NOT NULL,
  PRIMARY KEY (instance, stream)
) WITHOUT ROWID;
INSERT OR IGNORE INTO pdpp_cursor_history_control
  SELECT 1, lower(hex(randomblob(16))), value FROM pdpp_write_clock WHERE id = 1;
INSERT OR IGNORE INTO pdpp_cursor_history_marks
  SELECT value, lower(hex(randomblob(16))) FROM pdpp_write_clock WHERE id = 1;
CREATE TRIGGER IF NOT EXISTS pdpp_cursor_history_retire AFTER UPDATE OF origin
ON pdpp_cursor_history_control BEGIN
  DELETE FROM pdpp_cursor_history_marks;
  INSERT INTO pdpp_cursor_history_marks VALUES(NEW.floor, lower(hex(randomblob(16))));
END;
CREATE TRIGGER IF NOT EXISTS pdpp_cursor_clock_mark AFTER UPDATE OF value ON pdpp_write_clock
WHEN NEW.value != OLD.value BEGIN
  INSERT OR REPLACE INTO pdpp_cursor_history_marks VALUES(NEW.value, lower(hex(randomblob(16))));
  UPDATE pdpp_cursor_history_control SET origin = lower(hex(randomblob(16))), floor = NEW.value
    WHERE id = 1 AND NEW.value < OLD.value;
END;
CREATE TRIGGER IF NOT EXISTS pdpp_cursor_history_append AFTER INSERT ON pdpp_record_changes
WHEN NEW.written_at = (SELECT value FROM pdpp_write_clock WHERE id = 1) BEGIN
  UPDATE pdpp_cursor_history_marks SET mark = lower(hex(randomblob(16))) WHERE seq = NEW.written_at;
END;
CREATE TRIGGER IF NOT EXISTS pdpp_cursor_history_insert_past AFTER INSERT ON pdpp_record_changes
WHEN NEW.written_at < (SELECT value FROM pdpp_write_clock WHERE id = 1) BEGIN
  INSERT INTO pdpp_cursor_scope_marks VALUES (NEW.instance, NEW.stream, lower(hex(randomblob(16))))
    ON CONFLICT(instance, stream) DO UPDATE SET mark = excluded.mark;
END;
CREATE TRIGGER IF NOT EXISTS pdpp_cursor_history_update AFTER UPDATE ON pdpp_record_changes BEGIN
  INSERT INTO pdpp_cursor_scope_marks VALUES (OLD.instance, OLD.stream, lower(hex(randomblob(16))))
    ON CONFLICT(instance, stream) DO UPDATE SET mark = excluded.mark;
  INSERT INTO pdpp_cursor_scope_marks SELECT NEW.instance, NEW.stream, lower(hex(randomblob(16)))
    WHERE NEW.instance != OLD.instance OR NEW.stream != OLD.stream
    ON CONFLICT(instance, stream) DO UPDATE SET mark = excluded.mark;
END;
CREATE TRIGGER IF NOT EXISTS pdpp_cursor_history_delete AFTER DELETE ON pdpp_record_changes BEGIN
  INSERT INTO pdpp_cursor_scope_marks VALUES (OLD.instance, OLD.stream, lower(hex(randomblob(16))))
    ON CONFLICT(instance, stream) DO UPDATE SET mark = excluded.mark;
END;
`,
];

/** The records namespace in the shared index.db; preflight before bootstrap effects. */
export const PDPP_RECORD_SCHEMA_VERSION = MIGRATIONS.length;

function addCompletionProofColumns(db: Database): void {
  // `table_xinfo`, unlike `table_info`, also lists generated columns.
  const existing = new Map(
    (
      db.prepare("PRAGMA table_xinfo(pdpp_stream_completion)").all() as {
        name: string;
        type: string;
        notnull: number;
        dflt_value: string | null;
        pk: number;
        hidden: number;
      }[]
    ).map((column) => [column.name, column]),
  );
  for (const name of ["snapshot_sha256", "collection_time_basis"]) {
    const column = existing.get(name);
    if (!column) {
      db.exec(`ALTER TABLE pdpp_stream_completion ADD COLUMN ${name} TEXT`);
    } else if (
      column.type.toUpperCase() !== "TEXT" ||
      column.notnull !== 0 ||
      column.dflt_value !== null ||
      column.pk !== 0 ||
      column.hidden !== 0
    ) {
      throw new Error(
        `pdpp_stream_completion.${name} exists with an incompatible definition; v9 needs a nullable TEXT column with no default. Refusing to open.`,
      );
    }
  }
}

/** `emitted_key` is `timeSortKey(emitted_at)`, written by SQL on every insert. */
function registerTimeKey(db: Database): void {
  db.function("pdpp_time_key", { deterministic: true }, (value: unknown) =>
    timeSortKey(String(value)),
  );
  // spec-core §8 "Stable sort": the sort key of a frozen `sort_field` value.
  db.function(
    "pdpp_field_sort_key",
    { deterministic: true },
    (data: unknown, field: unknown) => {
      if (typeof data !== "string" || typeof field !== "string") return null;
      const parsed: unknown = JSON.parse(data);
      if (parsed === null || typeof parsed !== "object") return null;
      return Object.hasOwn(parsed, field)
        ? fieldSortKey((parsed as Record<string, unknown>)[field])
        : null;
    },
  );
}

function migrateToV13(db: Database): void {
  for (const table of ["pdpp_records", "pdpp_record_changes"]) {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all() as {
      name: string;
    }[];
    if (!columns.some((c) => c.name === "emitted_key")) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN emitted_key TEXT`);
    }
    db.exec(
      `UPDATE ${table} SET emitted_key = pdpp_time_key(emitted_at) WHERE emitted_key IS NULL`,
    );
  }
  db.exec(`
DROP INDEX IF EXISTS idx_pdpp_record_changes_snapshot_order;
CREATE INDEX IF NOT EXISTS idx_pdpp_record_changes_snapshot_key_order
  ON pdpp_record_changes (stream, emitted_key, record_key, instance, written_at);
CREATE INDEX IF NOT EXISTS idx_pdpp_records_live_instance_stream_emitted_key
  ON pdpp_records (instance, stream, emitted_key, emitted_at)
  WHERE deleted = 0;
`);
}

function migrate(db: Database): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS pdpp_schema_version (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      version INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO pdpp_schema_version (id, version) VALUES (1, 0);
  `);
  const current = db
    .prepare("SELECT version FROM pdpp_schema_version WHERE id = 1")
    .get() as { version: number };

  const applyFrom = db.transaction((fromVersion: number) => {
    for (let v = fromVersion; v < MIGRATIONS.length; v++) {
      db.exec(MIGRATIONS[v]);
      if (v === 8) addCompletionProofColumns(db);
      if (v === 4) {
        db.prepare(
          "INSERT OR IGNORE INTO pdpp_store_metadata (id, epoch) VALUES (1, ?)",
        ).run(randomUUID());
      }
      if (v === 12) migrateToV13(db);
    }
    db.prepare("UPDATE pdpp_schema_version SET version = ? WHERE id = 1").run(
      MIGRATIONS.length,
    );
  });

  if (current.version < MIGRATIONS.length) {
    applyFrom(current.version);
  } else if (current.version > MIGRATIONS.length) {
    // A newer schema version than this code knows how to read. Refuse to
    // guess at compatibility rather than silently reinterpreting unknown
    // state (matches the AS store's UnsupportedAuthStateError precedent).
    throw new Error(
      `pdpp_records database schema version ${current.version} is newer than this build supports (${MIGRATIONS.length}). Refusing to open — upgrade this build before opening this database.`,
    );
  }
}

// Historical schemas remain readable and erasable; no API creates new archives.
const RETIRED_ARCHIVE_TABLES = [
  "pdpp_claude_transition",
  "pdpp_strava_transition",
] as const;

function sweepStaleBlobClaims(db: Database): void {
  db.transaction(() => {
    // A method-transition archive is retained history, not a registered
    // instance: it has no binding row, so only the transition ledger vouches
    // for its claims. Erasing the connection drops the ledger row and claims.
    db.exec(`
      DELETE FROM pdpp_blob_claims
      WHERE NOT EXISTS (
        SELECT 1 FROM pdpp_instance_binding b
        WHERE b.instance = pdpp_blob_claims.instance
          AND b.generation = pdpp_blob_claims.generation
      )
      ${RETIRED_ARCHIVE_TABLES.map(
        (table) => `AND NOT EXISTS (
        SELECT 1 FROM ${table} t
        WHERE t.archive_instance = pdpp_blob_claims.instance
      )`,
      ).join("\n")};
    `);
    collectStartupUnclaimedBlobs(db);
  })();
}

/**
 * Automatic (startup) blob collection. A history row whose JSON cannot be
 * parsed may reference any blob, so collection is skipped while one exists.
 * Explicit owner erasure calls `deleteUnclaimedBlobs` directly and is not
 * gated here.
 */
function collectStartupUnclaimedBlobs(db: Database): void {
  const { found } = db
    .prepare(
      "SELECT EXISTS (SELECT 1 FROM pdpp_record_changes WHERE NOT json_valid(data)) AS found",
    )
    .get() as { found: number };
  if (found === 1) {
    const { count } = db
      .prepare(
        "SELECT COUNT(*) AS count FROM pdpp_record_changes WHERE NOT json_valid(data)",
      )
      .get() as { count: number };
    console.warn(
      `[pdpp-records] skipped startup blob collection: ${count} history row(s) hold invalid JSON, so their blob references cannot be read`,
    );
    return;
  }
  deleteUnclaimedBlobs(db);
}

/**
 * `NOT EXISTS` predicate: no retained history row references `blobId`.
 * The expression must match the v15 index `idx_pdpp_record_changes_blob_ref`
 * exactly, so the planner searches by blob id rather than scanning history.
 */
export function noRetainedHistoryReferenceSql(blobId: string): string {
  return `NOT EXISTS (SELECT 1 FROM pdpp_record_changes WHERE CAST(CASE WHEN json_valid(data) THEN json_extract(data, '$.blob_ref.blob_id') END AS TEXT) = ${blobId})`;
}

function deleteUnclaimedBlobs(db: Database): void {
  // Claims reconstructed by v4 only cover current records. Retained history
  // independently owns its bytes, even after overwrite or tombstone. Explicit
  // owner erasure removes that history before calling this collector.
  db.exec(`
    DELETE FROM pdpp_blob_bytes
    WHERE blob_id IN (
      SELECT blob_id FROM pdpp_blobs b
      WHERE NOT EXISTS (SELECT 1 FROM pdpp_blob_claims c WHERE c.blob_id = b.blob_id)
        AND NOT EXISTS (SELECT 1 FROM pdpp_records r WHERE r.blob_id = b.blob_id AND r.deleted = 0)
        AND ${noRetainedHistoryReferenceSql("b.blob_id")}
    );
    DELETE FROM pdpp_blobs
    WHERE NOT EXISTS (SELECT 1 FROM pdpp_blob_claims c WHERE c.blob_id = pdpp_blobs.blob_id)
      AND NOT EXISTS (SELECT 1 FROM pdpp_records r WHERE r.blob_id = pdpp_blobs.blob_id AND r.deleted = 0)
      AND ${noRetainedHistoryReferenceSql("pdpp_blobs.blob_id")};
  `);
}

interface BindingRowDb {
  instance: string;
  source_id: string | null;
  label: string;
  deleted_at: string | null;
  method: string | null;
  generation: number;
  reset_clock: number;
}

function toBinding(row: BindingRowDb): PdppInstanceBinding {
  return {
    instance: row.instance,
    sourceId: row.source_id,
    label: row.label,
    deletedAt: row.deleted_at,
    method: row.method,
    generation: row.generation,
    resetClock: row.reset_clock,
  };
}

function ensureBinding(db: Database, instance: string): BindingRowDb {
  db.prepare(
    "INSERT OR IGNORE INTO pdpp_instance_binding (instance, method, generation, reset_clock) VALUES (?, NULL, 1, 0)",
  ).run(instance);
  return db
    .prepare("SELECT * FROM pdpp_instance_binding WHERE instance = ?")
    .get(instance) as BindingRowDb;
}

// A horizon that is not a non-negative integer would compare false against
// every reset_clock and pass the P10c fence, so it is refused.
function parseHorizon(value: unknown): number {
  const horizon = Number(value);
  if (!/^\d+$/.test(String(value)) || !Number.isSafeInteger(horizon)) {
    throw new InvalidCursorError();
  }
  return horizon;
}

function parseOffset(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new InvalidCursorError();
  }
  return value;
}

function instanceHasRecords(db: Database, instance: string): boolean {
  const row = db
    .prepare(
      `SELECT EXISTS(SELECT 1 FROM pdpp_records WHERE instance = ?)
        OR EXISTS(SELECT 1 FROM pdpp_record_changes WHERE instance = ?) AS has_records`,
    )
    .get(instance, instance) as { has_records: number };
  return row.has_records === 1;
}

function extractBlobId(data: Record<string, unknown> | null): string | null {
  if (!data) return null;
  const blobRef = data.blob_ref as { blob_id?: unknown } | undefined;
  if (
    blobRef &&
    typeof blobRef === "object" &&
    typeof blobRef.blob_id === "string"
  ) {
    return blobRef.blob_id;
  }
  return null;
}

interface RecordRowDb {
  instance: string;
  stream: string;
  record_key: string;
  data: string | null;
  version: number;
  emitted_at: string;
  deleted: number;
  deleted_at: string | null;
}

function toRow(db: RecordRowDb): PdppRecordRow {
  if (db.deleted) {
    return {
      instance: db.instance,
      stream: db.stream,
      recordKey: db.record_key,
      version: db.version,
      deletedAt: db.deleted_at ?? db.emitted_at,
      emittedAt: db.emitted_at,
      deleted: true,
    };
  }
  return {
    instance: db.instance,
    stream: db.stream,
    recordKey: db.record_key,
    data: db.data ? JSON.parse(db.data) : {},
    version: db.version,
    emittedAt: db.emitted_at,
    deleted: false,
  };
}

/**
 * SQLite-backed PdppRecordStore for desktop persistence. Requires
 * `better-sqlite3` (already a `packages/server` dependency in this repo).
 * A readonly database must already have the current schema; no migration,
 * journal-mode change or stale-blob sweep runs. SQLite rejects write methods.
 */
/** Where the store keeps canonical blob bytes. */
export interface CanonicalBlobBytes {
  has(blobId: string): boolean;
  /** The stored bytes, only when they match `meta`'s size and hash. */
  readVerified(meta: PdppBlobMeta): Uint8Array<ArrayBuffer> | undefined;
  /**
   * Bytes `start..endInclusive`, size-checked against `meta` but not hashed:
   * for a blob a caller already read whole through `readVerified`. Same
   * source order as `readVerified`.
   */
  readRange(
    meta: PdppBlobMeta,
    start: number,
    endInclusive: number,
  ): Uint8Array<ArrayBuffer> | undefined;
  /** Run first in a blob write transaction. */
  clearMalformed(blobId: string): void;
  write(blobId: string, bytes: Uint8Array): void;
}

export interface SqliteRecordStoreOptions {
  /**
   * Replication, built after the canonical schema migrated. Absent, the store
   * reads and writes only canonical tables. See pdpp-replica-canonical-port.ts.
   */
  replica?: (
    db: Database,
    assertSourceWriteOpen: () => void,
  ) => ReplicaCanonicalPort;
  /** Shared with the switched deleter for the lifetime of this boot. */
  sourceDeleteHold?: () => string | undefined;
}

export function createSqliteRecordStore(
  db: Database,
  options: SqliteRecordStoreOptions = {},
): PdppRecordStore & {
  writeClock(): number;
  listConnections(sourceId: string): PdppInstanceBinding[];
  registerConnection(input: {
    instance: string;
    sourceId: string;
    method: string;
    label: string;
  }): PdppInstanceBinding;
  deleteConnection(instance: string): PdppInstanceBinding;
  resetConnection(instance: string): PdppInstanceBinding;
  listHeldStreams(instance: string): string[];
  hasHeldSourceData(instance: string): boolean;
  /** Omit the instance for writes that copy unclassified or whole-store data. */
  assertSourceWriteOpen(instance?: string, sourceId?: string): void;
  sourceWriteHoldReason(): string | undefined;
  sourceWriteOpen(instance?: string): boolean;
  backfillSourceForDelete(instance: string, sourceId: string): void;
  getInstanceBinding(instance: string): PdppInstanceBinding;
  /**
   * Run synchronous reads against one SQLite read snapshot. A write from any
   * connection that commits while `read` runs stays invisible to it, so the
   * bindings, listings and pages it sees belong to one point in time.
   */
  readSnapshot<T>(read: () => T): T;
  /** Validate history and commit under one SQLite write reservation. */
  writeTransaction<T>(write: () => T): T;
  /** Last nondeleted data for every retained key; constraints for guarded repair, never disclosure. */
  listRetainedRecordData(
    instance: string,
    stream: string,
  ): { data: Record<string, unknown>; emittedAt: string }[];
  storeBlobBytesForInstance(input: {
    instance: string;
    method: string;
    generation: number;
    bytes: Uint8Array;
    mimeType: string;
  }): PdppBlobMeta;
  replaceStream(input: SqliteReplaceStreamInput): ReplaceStreamResult;
  /** P7 replacements and their completion receipts commit together or all roll back. */
  replaceStreams(inputs: readonly SqliteReplaceStreamInput[]): void;
  /** Completion receipts of one instance, as stored. */
  listStreamCompletions(instance: string): StreamCompletionReceipt[];
  /**
   * Metadata-only completion: proves, for each requested stream, that the
   * live set SQLite holds is exactly the one the digest names, then stores
   * every receipt in one immediate transaction. It writes no rows, history,
   * arrival or clock. The binding must already be registered, undeleted and
   * equal to the request's source, method and generation; nothing is
   * registered here. The caller is not authenticated at this seam.
   * Throws `PdppBindingError` for the binding and `StreamCompletionError`
   * for a malformed request, declaration, stored data or receipt, or a
   * conflicting proof. SQLite failures (busy, trigger aborts) propagate
   * unchanged. Any throw rolls the transaction back.
   */
  completeStreams(
    request: StreamCompletionRequest,
    declarations: StreamDeclarationResolver,
  ): { receipts: NativeStreamCompletionReceipt[] };
  /**
   * Live record keys of one stream in the order each last arrived in the
   * current generation, for the legacy view only. A key with no arrival
   * since v8 is absent.
   */
  listArrivalOrder(instance: string, stream: string): string[];
  /** `changesSince` over the subset of `options.instanceIds` a reader may see. */
  changesSinceForInstances(
    stream: string,
    options: ChangesSinceOptions,
    visibleInstanceIds: string[],
  ): ChangesSincePage;
} {
  assertSupportedSchemaVersions(db, PDPP_RECORD_SCHEMA_VERSION);
  // Insert statements call it, so even a readonly handle must register it
  // before they are prepared.
  registerTimeKey(db);
  if (db.readonly) {
    const current = db
      .prepare("SELECT version FROM pdpp_schema_version WHERE id = 1")
      .get() as { version: number } | undefined;
    if (current?.version !== MIGRATIONS.length) {
      throw new Error(
        "Readonly PDPP store requires the current schema version",
      );
    }
  } else {
    db.pragma("journal_mode = WAL");
    migrate(db);
    sweepStaleBlobClaims(db);
  }
  const bindingSource = db.prepare(
    "SELECT source_id FROM pdpp_instance_binding WHERE instance = ?",
  );
  function sourceWriteHoldReason(
    instance?: string,
    sourceId?: string,
  ): string | undefined {
    const switched = options.sourceDeleteHold?.();
    if (switched !== undefined) return switched;
    const sourceDeletes = existingSourceDeleteJournal(db);
    if (!sourceDeletes?.pending().length) return;
    const canonical = "canonical source deletion is unfinished";
    if (instance === undefined) return canonical;
    const stored = bindingSource.get(instance) as
      { source_id: string | null } | undefined;
    try {
      sourceDeletes.admission.check({
        instance,
        sourceId: stored?.source_id ?? null,
      });
      if (sourceId !== undefined && sourceId !== stored?.source_id)
        sourceDeletes.admission.check({ instance, sourceId });
    } catch (error) {
      if (error instanceof SourceWriteFencedError) return canonical;
      throw error;
    }
  }
  function sourceWriteOpen(instance?: string, sourceId?: string): boolean {
    if (!db.inTransaction)
      throw new Error("source write admission requires a transaction");
    return sourceWriteHoldReason(instance, sourceId) === undefined;
  }
  function assertSourceWriteOpen(instance?: string, sourceId?: string): void {
    if (!sourceWriteOpen(instance, sourceId))
      throw new PdppBindingError("source_delete_in_progress");
  }
  const replica = options.replica?.(db, assertSourceWriteOpen);
  /**
   * Every connection-scoped write enters through this quarantine boundary.
   * Without replication a top-level call begins the transaction main began:
   * deferred, so a mutation that writes nothing takes no write lock.
   * With replication the transaction is immediate and starts from derived
   * state that matches canonical rows.
   */
  const connectionMutation = <T>(
    instances: string | readonly string[] | (() => readonly string[]),
    write: () => T,
    options: { kind: "write"; immediate?: boolean } | { kind: "remove" } = {
      kind: "write",
    },
  ): T => {
    const run = () => {
      const ids = typeof instances === "function" ? instances() : instances;
      for (const instance of new Set(typeof ids === "string" ? [ids] : ids)) {
        if (options.kind === "write") assertSourceWriteOpen(instance);
        replica?.assertConnectionWritable(instance);
      }
      return write();
    };
    // Inside an outer transaction better-sqlite3 runs this as a SAVEPOINT, so
    // a mutator that throws undoes its own writes even if the caller catches
    // the error and commits. That is what main's per-mutator
    // `db.transaction` gave every one of these.
    if (replica) return replica.exclusive(run);
    const atomic = db.transaction(run);
    return options.kind === "write" && options.immediate
      ? atomic.immediate()
      : atomic();
  };
  /** The one mutation main opened with `BEGIN IMMEDIATE`: a stream completion. */
  const immediateConnectionMutation = <T>(
    instance: string,
    write: () => T,
  ): T =>
    connectionMutation(instance, write, { kind: "write", immediate: true });
  /** Replica quarantine filter for read SQL; empty without replication. */
  const unquarantined = (alias: string) =>
    replica ? ` AND ${replica.unquarantinedRecordSql(alias)}` : "";
  /** The history identity and rows must be read in the same SQLite snapshot. */
  const inReadSnapshot = <T>(read: () => T): T =>
    db.transaction(read).deferred();

  const nextWriteSeq = db.prepare(
    "UPDATE pdpp_write_clock SET value = value + 1 WHERE id = 1 RETURNING value",
  );
  const readWriteClockStmt = db.prepare(
    "SELECT value FROM pdpp_write_clock WHERE id = 1",
  );
  const readWriteClock = () =>
    (readWriteClockStmt.get() as { value: number }).value;

  const getCurrentStmt = db.prepare(
    "SELECT * FROM pdpp_records WHERE instance = ? AND stream = ? AND record_key = ?",
  );
  const upsertCurrentStmt = db.prepare(`
    INSERT INTO pdpp_records (instance, stream, record_key, data, version, emitted_at, emitted_key, deleted, deleted_at, blob_id)
    VALUES (@instance, @stream, @record_key, @data, @version, @emitted_at, pdpp_time_key(@emitted_at), @deleted, @deleted_at, @blob_id)
    ON CONFLICT (instance, stream, record_key) DO UPDATE SET
      data = excluded.data,
      version = excluded.version,
      emitted_at = excluded.emitted_at,
      emitted_key = excluded.emitted_key,
      deleted = excluded.deleted,
      deleted_at = excluded.deleted_at,
      blob_id = excluded.blob_id
  `);
  const insertHistoryStmt = db.prepare(`
    INSERT INTO pdpp_record_changes
      (instance, stream, record_key, version, data, emitted_at, emitted_key, deleted, deleted_at, written_at)
    VALUES (@instance, @stream, @record_key, @version, @data, @emitted_at, pdpp_time_key(@emitted_at), @deleted, @deleted_at, @written_at)
  `);
  const putBlobStmt = db.prepare(`
    INSERT INTO pdpp_blobs (blob_id, mime_type, size_bytes, sha256)
    VALUES (@blob_id, @mime_type, @size_bytes, @sha256)
    ON CONFLICT (blob_id) DO UPDATE SET
      mime_type = excluded.mime_type, size_bytes = excluded.size_bytes, sha256 = excluded.sha256
  `);
  const getBlobStmt = db.prepare("SELECT * FROM pdpp_blobs WHERE blob_id = ?");
  const findBlobRefsStmt = db.prepare(
    `SELECT r.instance, r.stream, r.record_key FROM pdpp_records r WHERE r.blob_id = ? AND r.deleted = 0${unquarantined("r")}`,
  );
  // A blob may be held by any top-level field shaped `{ blob_id }`, not only
  // `blob_ref` (spec-core §8, found by shape). The indexed column covers
  // `blob_ref`; this scan answers only when that finds nothing.
  const findBlobRefsByShapeStmt = db.prepare(
    `SELECT r.instance, r.stream, r.record_key FROM pdpp_records r WHERE r.deleted = 0 AND json_valid(r.data) AND EXISTS (SELECT 1 FROM json_each(r.data) f WHERE f.type = 'object' AND json_extract(f.value, '$.blob_id') = ?)${unquarantined("r")}`,
  );
  const insertBlobBytesStmt = db.prepare(
    "INSERT INTO pdpp_blob_bytes (blob_id, bytes) VALUES (@blob_id, @bytes)",
  );
  const getBlobBytesStmt = db.prepare(
    "SELECT bytes FROM pdpp_blob_bytes WHERE blob_id = ?",
  );
  const dropCompletionStmt = db.prepare(
    "DELETE FROM pdpp_stream_completion WHERE instance = ? AND stream = ?",
  );
  function dropCompletion(instance: string, stream: string): void {
    if (dropCompletionStmt.run(instance, stream).changes > 0)
      replica?.captureInvalidation(instance, stream);
  }

  const noteArrivalStmt = db.prepare(`
    INSERT INTO pdpp_record_arrival (instance, stream, record_key, generation, arrival)
    VALUES (@instance, @stream, @record_key, @generation, (
      SELECT COALESCE(MAX(arrival), 0) + 1 FROM pdpp_record_arrival
      WHERE instance = @instance AND stream = @stream
    ))
    ON CONFLICT (instance, stream, record_key) DO UPDATE SET
      generation = excluded.generation,
      arrival = excluded.arrival
  `);
  const forgetArrivalStmt = db.prepare(
    "DELETE FROM pdpp_record_arrival WHERE instance = ? AND stream = ? AND record_key = ?",
  );

  /** `recordKey` is now the last live key of its stream to arrive. */
  function noteArrival(
    instance: string,
    stream: string,
    recordKey: string,
    generation: number,
  ): void {
    noteArrivalStmt.run({
      instance,
      stream,
      record_key: recordKey,
      generation,
    });
    db.prepare(
      "UPDATE pdpp_record_arrival_clock SET value = value + 1 WHERE id = 1",
    ).run();
  }

  function latestVersion(
    instance: string,
    stream: string,
    recordKey: string,
  ): number {
    const row = getCurrentStmt.get(instance, stream, recordKey) as
      RecordRowDb | undefined;
    return row?.version ?? 0;
  }

  function ingestBatch(
    envelopes: PdppRecordEnvelopeInput[],
    streamSemantics: (stream: string, instance: string) => StreamSemantics,
    primaryKeyFields: (stream: string, instance: string) => string[],
    binding?: { method: string; generation: number },
    validateData?: RecordDataValidator,
    declarationFor?: (
      stream: string,
      instance: string,
    ) => DeclarationBinding | undefined,
  ): IngestResult {
    const results: IngestOutcome[] = [];

    // The whole batch is one SQLite transaction: a thrown error rolls back
    // every write from this call, never leaving partial version/
    // record_changes state. A rejected envelope is an outcome, not a
    // failure: it writes nothing and the rest of the batch proceeds.
    // Reads inside the transaction see earlier writes of the same batch, so
    // two envelopes for one key are decided in order.
    const runBatch = db.transaction(() => {
      if (!binding) {
        // P8a: every canonical write names its method and generation. A write
        // without them (the sync importer, which has no method identity)
        // cannot be checked against the binding or the blob claims, so it is
        // refused whether or not the instance has a binding row yet.
        envelopes.forEach((_, index) =>
          results.push({
            index,
            outcome: "rejected",
            reason: "method_required",
          }),
        );
        return;
      }
      const { generation } = binding;
      if (envelopes.length > 0) {
        checkBinding(binding.method, generation, envelopes);
      }
      // Replication cannot carry an append-only delete (merge-plan.ts and
      // pdpp-replication-sqlite.ts refuse it), so while it is on, the whole
      // batch is refused before any write instead of diverging the peers.
      if (replica)
        for (const envelope of envelopes)
          if (
            envelope.op === "delete" &&
            streamSemantics(envelope.stream, envelope.instance) ===
              "append_only"
          )
            throw appendOnlyDeleteUnsupported();
      envelopes.forEach((envelope, index) => {
        const semantics = streamSemantics(envelope.stream, envelope.instance);
        const primaryKey = primaryKeyFields(envelope.stream, envelope.instance);
        const plan = planIngest(
          index,
          envelope,
          semantics,
          primaryKey,
          (recordKey) => {
            const row = getCurrentStmt.get(
              envelope.instance,
              envelope.stream,
              recordKey,
            ) as RecordRowDb | undefined;
            return row
              ? {
                  deleted: row.deleted === 1,
                  data: row.data ? JSON.parse(row.data) : null,
                }
              : undefined;
          },
          validateData,
        );
        results.push(plan.outcome);
        if (!plan.write) {
          // An equal re-delivery is still an arrival. A delete of a missing
          // key and an append_only conflict are not.
          if (
            plan.outcome.outcome === "unchanged" &&
            !plan.outcome.flag &&
            envelope.op !== "delete"
          ) {
            noteArrival(
              envelope.instance,
              envelope.stream,
              encodeRecordKey(envelope.key),
              generation,
            );
          }
          return;
        }

        const { recordKey, data } = plan.write;
        const blobId = extractBlobId(data);
        if (
          binding &&
          blobId &&
          !blobClaimedByCurrentGeneration(blobId, envelope.instance)
        ) {
          results[results.length - 1] = {
            index,
            outcome: "rejected",
            reason: "blob_unclaimed",
          };
          return;
        }
        writeVersion(
          envelope.instance,
          envelope.stream,
          recordKey,
          data,
          envelope.emitted_at,
        );
        replica?.recordWritten(
          envelope.instance,
          envelope.stream,
          recordKey,
          semantics,
          primaryKey,
          declarationFor?.(envelope.stream, envelope.instance),
        );
        if (data === null) {
          forgetArrivalStmt.run(envelope.instance, envelope.stream, recordKey);
        } else {
          noteArrival(
            envelope.instance,
            envelope.stream,
            recordKey,
            generation,
          );
        }
      });
      replica?.settleLocalWrites();
    });

    connectionMutation(
      envelopes.map((envelope) => envelope.instance),
      () => runBatch(),
    );
    return summarizeIngest(results);
  }

  function blobClaimedByCurrentGeneration(
    blobId: string,
    instance: string,
  ): boolean {
    return !!db
      .prepare(
        "SELECT 1 FROM pdpp_blob_claims WHERE blob_id = ? AND instance = ? AND generation = (SELECT generation FROM pdpp_instance_binding WHERE instance = ?)",
      )
      .get(blobId, instance, instance);
  }

  /** Writes the next version of a key: `data === null` is a tombstone. */
  function writeVersion(
    instance: string,
    stream: string,
    recordKey: string,
    data: Record<string, unknown> | null,
    emittedAt: string,
  ): void {
    replica?.assertKeyWritable(instance, stream, recordKey);
    const deleted = data === null;
    const version = latestVersion(instance, stream, recordKey) + 1;
    const writtenAt = nextWriteSeq.get() as { value: number };
    // The stream no longer holds what a replace delivered. `replaceStream`
    // writes its own receipt after its writes.
    dropCompletion(instance, stream);
    const dataJson = deleted ? null : JSON.stringify(data);
    const deletedAt = deleted ? emittedAt : null;
    upsertCurrentStmt.run({
      instance,
      stream,
      record_key: recordKey,
      data: dataJson,
      version,
      emitted_at: emittedAt,
      deleted: deleted ? 1 : 0,
      deleted_at: deletedAt,
      blob_id: extractBlobId(data),
    });
    insertHistoryStmt.run({
      instance,
      stream,
      record_key: recordKey,
      version,
      data: dataJson,
      emitted_at: emittedAt,
      deleted: deleted ? 1 : 0,
      deleted_at: deletedAt,
      written_at: writtenAt.value,
    });
  }

  // P7: the records are the complete live set of (instance, stream) from a
  // covered full refresh by the bound method. Under Q1 every live row of the
  // instance was written by that method in this generation, so a live key the
  // snapshot lacks has no other evidence and is tombstoned. Any rejected
  // record rejects the whole request before anything is written.
  //
  // With `sourceCollectedAt`, an applied replace also stores its completion
  // receipt in the same transaction. Without it there is no receipt, and an
  // older one is deleted: it would describe a collection that is no longer
  // the latest.
  function replaceStream(input: SqliteReplaceStreamInput): ReplaceStreamResult {
    if (
      input.sourceCollectedAt !== undefined &&
      !isRfc3339DateTime(input.sourceCollectedAt)
    ) {
      throw new TypeError("invalid_source_collected_at");
    }
    if (
      input.completionPolicy !== undefined &&
      (input.completionPolicy !== "preserve_if_unchanged" ||
        input.sourceCollectedAt !== undefined)
    ) {
      throw new TypeError("invalid_completion_policy");
    }
    return connectionMutation(input.instance, (): ReplaceStreamResult => {
      checkInstanceBinding(input.instance, input.method, input.generation);
      replica?.assertStreamWritable(
        input.instance,
        input.stream,
        input.generation,
      );

      const seen = new Set<string>();
      /** Live keys of the snapshot, in the order it delivered them. */
      const snapshotOrder: string[] = [];
      const results: IngestOutcome[] = [];
      const writes: {
        recordKey: string;
        data: Record<string, unknown> | null;
        emittedAt: string;
      }[] = [];
      input.envelopes.forEach((envelope, index) => {
        const reject = (reason: string) =>
          results.push({ index, outcome: "rejected", reason });
        let recordKey: string;
        try {
          recordKey = encodeRecordKey(envelope.key);
        } catch (err) {
          if (err instanceof RecordKeyError) return reject(err.message);
          throw err;
        }
        if (seen.has(recordKey)) return reject("duplicate key in snapshot");
        seen.add(recordKey);

        const plan = planIngest(
          index,
          envelope,
          "mutable_state",
          input.primaryKey,
          (key) => {
            const row = getCurrentStmt.get(
              input.instance,
              input.stream,
              key,
            ) as RecordRowDb | undefined;
            return row
              ? {
                  deleted: row.deleted === 1,
                  data: row.data ? JSON.parse(row.data) : null,
                }
              : undefined;
          },
          input.validateData,
        );
        if (plan.outcome.outcome === "rejected") {
          return void results.push(plan.outcome);
        }
        if (envelope.op !== "delete") snapshotOrder.push(recordKey);
        if (!plan.write) return void results.push(plan.outcome);
        const blobId = extractBlobId(plan.write.data);
        if (blobId && !blobClaimedByCurrentGeneration(blobId, input.instance)) {
          return reject("blob_unclaimed");
        }
        results.push(plan.outcome);
        writes.push({
          recordKey,
          data: plan.write.data,
          emittedAt: envelope.emitted_at,
        });
      });

      const summary = summarizeIngest(results);
      if (summary.rejected.length > 0) {
        return { ...summary, applied: false, deleted: 0 };
      }

      const preserved = input.completionPolicy
        ? validReceiptOfUnchangedSet(input, writes.length, seen)
        : false;

      for (const write of writes) {
        writeVersion(
          input.instance,
          input.stream,
          write.recordKey,
          write.data,
          write.emittedAt,
        );
        replica?.recordWritten(
          input.instance,
          input.stream,
          write.recordKey,
          "mutable_state",
          input.primaryKey,
          input.declaration,
        );
      }
      const missing = (
        db
          .prepare(
            "SELECT record_key FROM pdpp_records WHERE instance = ? AND stream = ? AND deleted = 0",
          )
          .all(input.instance, input.stream) as { record_key: string }[]
      ).filter(({ record_key }) => !seen.has(record_key));
      for (const { record_key } of missing) {
        writeVersion(
          input.instance,
          input.stream,
          record_key,
          null,
          input.emittedAt,
        );
        replica?.recordWritten(
          input.instance,
          input.stream,
          record_key,
          "mutable_state",
          input.primaryKey,
          input.declaration,
        );
      }
      // Desktop rebuilt a fully refreshed stream in emit order, unchanged
      // keys included.
      db.prepare(
        "DELETE FROM pdpp_record_arrival WHERE instance = ? AND stream = ?",
      ).run(input.instance, input.stream);
      for (const recordKey of snapshotOrder) {
        noteArrival(input.instance, input.stream, recordKey, input.generation);
      }
      if (!preserved) dropCompletion(input.instance, input.stream);
      if (input.sourceCollectedAt !== undefined) {
        db.prepare(
          `INSERT INTO pdpp_stream_completion
             (instance, stream, method, generation, source_collected_at, write_seq, live_count)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          input.instance,
          input.stream,
          input.method,
          input.generation,
          input.sourceCollectedAt,
          readWriteClock(),
          (
            db
              .prepare(
                "SELECT COUNT(*) AS n FROM pdpp_records WHERE instance = ? AND stream = ? AND deleted = 0",
              )
              .get(input.instance, input.stream) as { n: number }
          ).n,
        );
      }
      if (input.sourceCollectedAt !== undefined)
        replica?.captureCompletion(input.instance, input.stream);
      replica?.settleLocalWrites();
      return { ...summary, applied: true, deleted: missing.length };
    });
  }

  // Under `preserve_if_unchanged`: true when this replace writes nothing to
  // the stream's rows, no live key is missing from the snapshot, and the
  // stream's current receipt still describes the live set. The receipt is then
  // left as stored. Changed content is judged by `planIngest` (`writes` is
  // empty only when every snapshot key is live and equal), and a retained
  // extra key shows up as a live key the snapshot lacks. Anything else,
  // including a stale or tampered receipt, returns false and the caller drops
  // the receipt as P7 always has.
  function validReceiptOfUnchangedSet(
    input: {
      instance: string;
      stream: string;
      method: string;
      generation: number;
      primaryKey: string[];
    },
    writeCount: number,
    seen: Set<string>,
  ): boolean {
    if (writeCount > 0) return false;
    const rows = db
      .prepare(
        "SELECT record_key, data FROM pdpp_records WHERE instance = ? AND stream = ? AND deleted = 0",
      )
      .all(input.instance, input.stream) as {
      record_key: string;
      data: string;
    }[];
    if (rows.some((row) => !seen.has(row.record_key))) return false;
    const prior = db
      .prepare(
        "SELECT * FROM pdpp_stream_completion WHERE instance = ? AND stream = ?",
      )
      .get(input.instance, input.stream) as CompletionRowDb | undefined;
    if (!prior) return false;
    const binding = db
      .prepare("SELECT source_id FROM pdpp_instance_binding WHERE instance = ?")
      .get(input.instance) as { source_id: string };
    try {
      return receiptInvariantsHold(prior, {
        method: input.method,
        generation: input.generation,
        liveCount: rows.length,
        clock: readWriteClock(),
        lastChange: lastChangeSeq(input.instance, input.stream),
        digest: () =>
          liveSnapshotDigest(
            { ...input, sourceId: binding.source_id },
            input.primaryKey,
            rows.map((row) => ({
              recordKey: row.record_key,
              dataJson: row.data,
            })),
          ),
      });
    } catch (error) {
      // A live set the digest cannot describe cannot match a native receipt.
      if (error instanceof StreamCompletionError) return false;
      throw error;
    }
  }

  function checkBinding(
    method: string,
    generation: number,
    envelopes: PdppRecordEnvelopeInput[],
  ): void {
    const instances = new Set(envelopes.map((envelope) => envelope.instance));
    if (instances.size !== 1) throw new PdppBindingError("invalid_request");
    checkInstanceBinding([...instances][0], method, generation);
  }

  /** Check every write against the connection's registered method/generation. */
  function checkInstanceBinding(
    instance: string,
    method: string,
    generation: number,
  ): void {
    // Only a named method may write.
    if (typeof method !== "string" || method.length === 0) {
      throw new PdppBindingError("method_required");
    }
    const current = ensureBinding(db, instance);
    if (current.deleted_at !== null) {
      throw new PdppBindingError("connection_deleted");
    }
    if (current.source_id === null) {
      throw new PdppBindingError("connection_required");
    }
    if (current.generation !== generation) {
      throw new PdppBindingError("binding_generation_mismatch");
    }
    if (current.method !== method) {
      throw new PdppBindingError("instance_bound_to_other_method");
    }
  }

  // Read-only: an instance with no row reports the row `ensureBinding` would
  // create, without creating it.
  function getInstanceBinding(instance: string): PdppInstanceBinding {
    const row = (db
      .prepare("SELECT * FROM pdpp_instance_binding WHERE instance = ?")
      .get(instance) as BindingRowDb | undefined) ?? {
      instance,
      source_id: null,
      label: "",
      deleted_at: null,
      method: null,
      generation: 1,
      reset_clock: 0,
    };
    return {
      ...toBinding(row),
      empty: !instanceHasRecords(db, instance),
    };
  }

  function writeClock(): number {
    return readWriteClock();
  }

  function listConnections(sourceId: string): PdppInstanceBinding[] {
    const rows = db
      .prepare(
        "SELECT * FROM pdpp_instance_binding WHERE source_id = ? AND deleted_at IS NULL ORDER BY instance",
      )
      .all(sourceId) as BindingRowDb[];
    return rows.map(toBinding);
  }

  function registerConnection(input: {
    instance: string;
    sourceId: string;
    method: string;
    label: string;
  }): PdppInstanceBinding {
    return connectionMutation(input.instance, () => {
      assertSourceWriteOpen(input.instance, input.sourceId);
      const current = ensureBinding(db, input.instance);
      if (current.deleted_at !== null) {
        throw new PdppBindingError("connection_deleted");
      }
      if (
        current.source_id !== null &&
        (current.source_id !== input.sourceId ||
          current.method !== input.method)
      ) {
        throw new PdppBindingError("connection_conflict");
      }
      if (current.method !== null && current.method !== input.method) {
        throw new PdppBindingError("connection_conflict");
      }
      db.prepare(
        "UPDATE pdpp_instance_binding SET source_id = ?, method = ?, label = ? WHERE instance = ?",
      ).run(input.sourceId, input.method, input.label, input.instance);
      if (current.source_id === null)
        replica?.captureLifecycle(input.instance, "connection-register");
      replica?.notifyVisibility();
      return getInstanceBinding(input.instance);
    });
  }

  function deleteConnection(instance: string): PdppInstanceBinding {
    return connectionMutation(
      instance,
      () => {
        const current = ensureBinding(db, instance);
        if (current.deleted_at !== null) return toBinding(current);
        eraseInstanceData(instance);
        const resetClock = (nextWriteSeq.get() as { value: number }).value;
        const deletedAt = new Date().toISOString();
        db.prepare(
          "UPDATE pdpp_instance_binding SET deleted_at = ?, generation = generation + 1, reset_clock = ? WHERE instance = ?",
        ).run(deletedAt, resetClock, instance);
        replica?.captureLifecycle(instance, "connection-delete");
        replica?.notifyVisibility();
        return getInstanceBinding(instance);
      },
      { kind: "remove" },
    );
  }

  /**
   * Erases a live connection's rows and starts its next generation, keeping
   * the id registered: unlike `deleteConnection`, the next collection writes
   * to the same connection (at the new `binding_generation`). A deleted
   * connection is returned unchanged. The replica records `connection-reset`.
   * Only a registered connection resets: an unknown or unbound id throws and
   * creates no row (the replica baseline refuses an unbound connection).
   */
  function resetConnection(instance: string): PdppInstanceBinding {
    return connectionMutation(
      instance,
      () => {
        const current = db
          .prepare("SELECT * FROM pdpp_instance_binding WHERE instance = ?")
          .get(instance) as BindingRowDb | undefined;
        if (!current || current.source_id === null || current.method === null) {
          throw new PdppBindingError("connection_not_found");
        }
        if (current.deleted_at !== null) return getInstanceBinding(instance);
        eraseInstanceData(instance);
        const resetClock = (nextWriteSeq.get() as { value: number }).value;
        db.prepare(
          "UPDATE pdpp_instance_binding SET generation = generation + 1, reset_clock = ? WHERE instance = ?",
        ).run(resetClock, instance);
        replica?.captureLifecycle(instance, "connection-reset");
        replica?.notifyVisibility();
        return getInstanceBinding(instance);
      },
      { kind: "remove" },
    );
  }

  function listHeldStreams(instance: string): string[] {
    const instances = [instance];
    for (const table of RETIRED_ARCHIVE_TABLES) {
      const archive = db
        .prepare(`SELECT archive_instance FROM ${table} WHERE instance = ?`)
        .get(instance) as { archive_instance: string } | undefined;
      if (archive) instances.push(archive.archive_instance);
    }
    const streams = db.prepare(`
      SELECT stream FROM pdpp_records WHERE instance = ?
      UNION SELECT stream FROM pdpp_record_changes WHERE instance = ?
      UNION SELECT stream FROM pdpp_stream_completion WHERE instance = ?
    `);
    return [
      ...new Set(
        instances.flatMap((id) =>
          (streams.all(id, id, id) as { stream: string }[]).map(
            ({ stream }) => stream,
          ),
        ),
      ),
    ];
  }

  function hasHeldSourceData(instance: string): boolean {
    if (listHeldStreams(instance).length > 0) return true;
    return !!db
      .prepare("SELECT 1 FROM pdpp_blob_claims WHERE instance = ? LIMIT 1")
      .get(instance);
  }

  // The source journal's prepare transaction has classified the entire binding.
  function backfillSourceForDelete(instance: string, sourceId: string): void {
    db.prepare(
      "UPDATE pdpp_instance_binding SET source_id = ? WHERE instance = ? AND source_id IS NULL AND deleted_at IS NULL",
    ).run(sourceId, instance);
  }

  function eraseInstanceData(instance: string): void {
    // Frozen historical archives still belong to the deleted connection.
    for (const table of RETIRED_ARCHIVE_TABLES) {
      const archive = db
        .prepare(`SELECT archive_instance FROM ${table} WHERE instance = ?`)
        .get(instance) as { archive_instance: string } | undefined;
      if (!archive) continue;
      db.prepare(`DELETE FROM ${table} WHERE instance = ?`).run(instance);
      eraseInstanceData(archive.archive_instance);
    }
    db.prepare("DELETE FROM pdpp_records WHERE instance = ?").run(instance);
    db.prepare("DELETE FROM pdpp_record_changes WHERE instance = ?").run(
      instance,
    );
    db.prepare("DELETE FROM pdpp_blob_claims WHERE instance = ?").run(instance);
    db.prepare("DELETE FROM pdpp_stream_completion WHERE instance = ?").run(
      instance,
    );
    db.prepare("DELETE FROM pdpp_record_arrival WHERE instance = ?").run(
      instance,
    );
    deleteUnclaimedBlobs(db);
  }

  function listStreamCompletions(instance: string): StreamCompletionReceipt[] {
    const rows = db
      .prepare(
        "SELECT * FROM pdpp_stream_completion WHERE instance = ? ORDER BY stream",
      )
      .all(instance) as {
      instance: string;
      stream: string;
      method: string;
      generation: number;
      source_collected_at: string;
      write_seq: number;
      live_count: number;
    }[];
    return rows.map((row) => ({
      instance: row.instance,
      stream: row.stream,
      method: row.method,
      generation: row.generation,
      sourceCollectedAt: row.source_collected_at,
      writeSeq: row.write_seq,
      liveCount: row.live_count,
    }));
  }

  type CompletionRowDb = {
    instance: string;
    stream: string;
    method: string;
    generation: number;
    source_collected_at: string;
    write_seq: number;
    live_count: number;
    snapshot_sha256: string | null;
    collection_time_basis: string | null;
  };

  function lastChangeSeq(instance: string, stream: string): number {
    return (
      db
        .prepare(
          "SELECT COALESCE(MAX(written_at), 0) AS seq FROM pdpp_record_changes WHERE instance = ? AND stream = ?",
        )
        .get(instance, stream) as { seq: number }
    ).seq;
  }

  /**
   * Whether a stored receipt still describes the live set it was written
   * for. It never compares the write clock to the global one: unrelated
   * writes move that without touching this stream.
   */
  function receiptInvariantsHold(
    prior: CompletionRowDb,
    expected: {
      method: string;
      generation: number;
      liveCount: number;
      clock: number;
      lastChange: number;
      /** The digest of the current live set, asked for only by a native receipt. */
      digest: () => string;
    },
  ): boolean {
    const native = prior.snapshot_sha256 !== null;
    return (
      prior.method === expected.method &&
      prior.generation === expected.generation &&
      prior.live_count === expected.liveCount &&
      Number.isSafeInteger(prior.write_seq) &&
      prior.write_seq >= 0 &&
      prior.write_seq <= expected.clock &&
      prior.write_seq >= expected.lastChange &&
      (native
        ? isCompletionTime(prior.source_collected_at)
        : isRfc3339DateTime(prior.source_collected_at)) &&
      native === (prior.collection_time_basis !== null) &&
      (!native ||
        (prior.snapshot_sha256 === expected.digest() &&
          prior.collection_time_basis === "host_run_finished"))
    );
  }

  function completeStreams(
    rawRequest: StreamCompletionRequest,
    declarations: StreamDeclarationResolver,
  ): { receipts: NativeStreamCompletionReceipt[] } {
    const request = parseCompletionRequest(rawRequest);
    return immediateConnectionMutation(request.instance, () => {
      const binding = db
        .prepare("SELECT * FROM pdpp_instance_binding WHERE instance = ?")
        .get(request.instance) as BindingRowDb | undefined;
      if (!binding || binding.source_id === null) {
        throw new PdppBindingError("connection_required");
      }
      if (binding.deleted_at !== null) {
        throw new PdppBindingError("connection_deleted");
      }
      if (binding.source_id !== request.sourceId) {
        throw new PdppBindingError("source_mismatch");
      }
      if (binding.generation !== request.generation) {
        throw new PdppBindingError("binding_generation_mismatch");
      }
      if (binding.method !== request.method) {
        throw new PdppBindingError("instance_bound_to_other_method");
      }

      const clock = readWriteClock();
      const requestedAt = Date.parse(request.sourceCollectedAt);
      // Validate every stream before the first receipt is written.
      const writes: { stream: string; kind: "insert" | "update" | "keep" }[] =
        [];
      for (const proof of request.streams) {
        replica?.assertStreamWritable(
          request.instance,
          proof.stream,
          request.generation,
        );
        const primaryKey = declarations(request.sourceId, proof.stream);
        if (primaryKey === undefined) {
          throw new StreamCompletionError("unknown_stream");
        }
        if (
          primaryKey.length === 0 ||
          !primaryKey.every((field) => typeof field === "string" && field)
        ) {
          throw new StreamCompletionError("invalid_declaration");
        }
        const rows = db
          .prepare(
            "SELECT record_key, data FROM pdpp_records WHERE instance = ? AND stream = ? AND deleted = 0",
          )
          .all(request.instance, proof.stream) as {
          record_key: string;
          data: string;
        }[];
        if (rows.length !== proof.liveCount) {
          throw new StreamCompletionError("snapshot_conflict");
        }
        const digest = liveSnapshotDigest(
          { ...request, stream: proof.stream },
          primaryKey,
          rows.map((row) => ({
            recordKey: row.record_key,
            dataJson: row.data,
          })),
        );
        if (digest !== proof.snapshotSha256) {
          throw new StreamCompletionError("snapshot_conflict");
        }

        const prior = db
          .prepare(
            "SELECT * FROM pdpp_stream_completion WHERE instance = ? AND stream = ?",
          )
          .get(request.instance, proof.stream) as CompletionRowDb | undefined;
        if (!prior) {
          writes.push({ stream: proof.stream, kind: "insert" });
          continue;
        }
        // A receipt is deleted by every write that could invalidate it, so a
        // stored one that disagrees with the live data was tampered with.
        const native = prior.snapshot_sha256 !== null;
        if (
          !receiptInvariantsHold(prior, {
            method: request.method,
            generation: request.generation,
            liveCount: rows.length,
            clock,
            lastChange: lastChangeSeq(request.instance, proof.stream),
            digest: () => digest,
          })
        ) {
          throw new StreamCompletionError("invalid_prior_receipt");
        }
        const priorAt = Date.parse(prior.source_collected_at);
        if (requestedAt < priorAt) {
          throw new StreamCompletionError("time_conflict");
        }
        if (requestedAt === priorAt) {
          // Same instant: an exact replay keeps its bytes. A digest-less
          // receipt cannot be relabeled as native proof at its own time.
          if (!native) throw new StreamCompletionError("time_conflict");
          writes.push({ stream: proof.stream, kind: "keep" });
        } else {
          writes.push({ stream: proof.stream, kind: "update" });
        }
      }

      for (const [index, write] of writes.entries()) {
        const proof = request.streams[index];
        if (write.kind === "insert") {
          db.prepare(
            `INSERT INTO pdpp_stream_completion
               (instance, stream, method, generation, source_collected_at, write_seq, live_count, snapshot_sha256, collection_time_basis)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).run(
            request.instance,
            proof.stream,
            request.method,
            request.generation,
            request.sourceCollectedAt,
            clock,
            proof.liveCount,
            proof.snapshotSha256,
            request.collectionTimeBasis,
          );
        } else if (write.kind === "update") {
          db.prepare(
            `UPDATE pdpp_stream_completion
                SET source_collected_at = ?, write_seq = ?, snapshot_sha256 = ?, collection_time_basis = ?
              WHERE instance = ? AND stream = ?`,
          ).run(
            request.sourceCollectedAt,
            clock,
            proof.snapshotSha256,
            request.collectionTimeBasis,
            request.instance,
            proof.stream,
          );
        }
      }

      for (const write of writes) {
        if (write.kind !== "keep")
          replica?.captureCompletion(request.instance, write.stream);
      }
      return {
        receipts: request.streams.map((proof) => {
          const row = db
            .prepare(
              "SELECT * FROM pdpp_stream_completion WHERE instance = ? AND stream = ?",
            )
            .get(request.instance, proof.stream) as CompletionRowDb;
          return {
            instance: row.instance,
            stream: row.stream,
            method: row.method,
            generation: row.generation,
            sourceCollectedAt: row.source_collected_at,
            writeSeq: row.write_seq,
            liveCount: row.live_count,
            snapshotSha256: row.snapshot_sha256 as string,
            collectionTimeBasis: "host_run_finished" as const,
          };
        }),
      };
    });
  }

  function listArrivalOrder(instance: string, stream: string): string[] {
    const rows = db
      .prepare(
        `SELECT a.record_key FROM pdpp_record_arrival a
         JOIN pdpp_instance_binding b
           ON b.instance = a.instance AND b.generation = a.generation
         WHERE a.instance = ? AND a.stream = ?
         ORDER BY a.arrival`,
      )
      .all(instance, stream) as { record_key: string }[];
    return rows.map((row) => row.record_key);
  }

  function getRecord(
    instance: string,
    stream: string,
    recordKey: string,
  ): PdppStoredRecord | undefined {
    const row = (
      replica
        ? db
            .prepare(
              `SELECT r.* FROM pdpp_records r WHERE r.instance=? AND r.stream=? AND r.record_key=?${unquarantined("r")}`,
            )
            .get(instance, stream, recordKey)
        : getCurrentStmt.get(instance, stream, recordKey)
    ) as RecordRowDb | undefined;
    if (!row || row.deleted) return undefined;
    return toRow(row) as PdppStoredRecord;
  }

  // P10c: a token whose horizon is below the reset_clock of any instance it
  // reads spans a generation change. `null` means the token predates horizons,
  // so any generation change of a read instance expires it.
  function assertNotResetSince(
    instanceIds: string[],
    horizons: Array<number | null>,
  ): void {
    if (instanceIds.length === 0) return;
    const resetClocks = db
      .prepare(
        `SELECT reset_clock FROM pdpp_instance_binding
         WHERE instance IN (${instanceIds.map(() => "?").join(",")}) AND reset_clock > 0`,
      )
      .all(...instanceIds) as { reset_clock: number }[];
    if (
      resetClocks.some(({ reset_clock }) =>
        horizons.some((h) => h === null || h < reset_clock),
      )
    ) {
      throw new CursorExpiredError();
    }
  }

  function cursorEpoch(
    stream: string,
    instances: string[],
    horizon: number,
    sinceHorizon: number | null = null,
  ): string {
    const row = db
      .prepare("SELECT epoch FROM pdpp_store_metadata WHERE id = 1")
      .get() as { epoch: string } | undefined;
    if (!row) throw new CursorExpiredError();
    const control = db
      .prepare(
        "SELECT origin, floor FROM pdpp_cursor_history_control WHERE id = 1",
      )
      .get() as { origin: string; floor: number } | undefined;
    if (!control) throw new CursorExpiredError();
    const marker = (seq: number) => {
      const value = db
        .prepare("SELECT mark FROM pdpp_cursor_history_marks WHERE seq = ?")
        .get(seq) as { mark: string } | undefined;
      if (!value || seq < control.floor || seq > readWriteClock())
        throw new CursorExpiredError();
      return value.mark;
    };
    // Rewriting or pruning a stream retires its cursors without disturbing a
    // grant for a different stream or connection.
    const ids = [...new Set(instances)].sort();
    const scopeMarks =
      ids.length === 0
        ? []
        : db
            .prepare(
              `SELECT instance, mark FROM pdpp_cursor_scope_marks
         WHERE stream = ? AND instance IN (${ids.map(() => "?").join(",")})
         ORDER BY instance`,
            )
            .all(stream, ...ids);
    return createHash("sha256")
      .update(
        JSON.stringify([
          row.epoch,
          ids,
          scopeMarks,
          control.origin,
          control.floor,
          marker(horizon),
          sinceHorizon === null ? null : marker(sinceHorizon),
        ]),
      )
      .digest("hex");
  }

  function assertCursorScope(
    payload: { stream?: string; epoch?: string },
    stream: string,
    instances: string[],
    horizon: number,
    sinceHorizon: number | null = null,
  ): void {
    if (payload.stream !== stream) {
      throw new CursorExpiredError();
    }
    if (
      payload.epoch !== cursorEpoch(stream, instances, horizon, sinceHorizon)
    ) {
      throw new CursorExpiredError();
    }
  }

  /** Latest version of each complete identity at one fixed write horizon. */
  function* snapshotRows(
    stream: string,
    instanceIds: string[],
    horizon: number,
    options: {
      order?: "asc" | "desc";
      after?: ListPosition | null;
      liveOnly?: boolean;
      /** Absent: emitted order (spec-core §8 "Stable sort"). */
      sort?: ListSort;
    } = {},
  ): Generator<RecordRowDb & { written_at: number }> {
    const dir = options.order === "desc" ? "DESC" : "ASC";
    const comparison = options.order === "desc" ? "<" : ">";
    const sort = options.sort;
    const params: unknown[] = [];
    // Field order: the sort key of the frozen `sort_field` value, null when
    // absent or invalid (sorted after every value in both directions).
    const sortKeyColumn =
      sort?.by === "field" ? ", pdpp_field_sort_key(c.data, ?) AS sk" : "";
    if (sort?.by === "field") params.push(sort.field);
    let sql = `SELECT c.*${sortKeyColumn} FROM pdpp_record_changes c ${sort === undefined ? "INDEXED BY idx_pdpp_record_changes_snapshot_key_order" : ""}
      WHERE c.stream = ? AND c.instance IN (${instanceIds.map(() => "?").join(",")}) AND c.written_at <= ?
      AND c.version = (
        SELECT c2.version FROM pdpp_record_changes c2 INDEXED BY idx_pdpp_record_changes_snapshot_latest
        WHERE c2.instance = c.instance AND c2.stream = c.stream AND c2.record_key = c.record_key AND c2.written_at <= ?
        ORDER BY c2.written_at DESC, c2.version DESC LIMIT 1
      )`;
    params.push(stream, ...instanceIds, horizon, horizon);
    if (options.liveOnly) sql += " AND c.deleted = 0";
    sql += unquarantined("c");
    if (sort === undefined) {
      if (options.after) {
        sql += ` AND (c.emitted_key, c.record_key, c.instance) ${comparison} (?, ?, ?)`;
        params.push(
          options.after.sortKey ?? "",
          options.after.recordKey,
          options.after.instance,
        );
      }
      sql += ` ORDER BY ${LIST_ORDER_COLUMNS.map((column) => `c.${column} ${dir}`).join(", ")}`;
      for (const row of db.prepare(sql).iterate(...params))
        yield row as RecordRowDb & { written_at: number };
      return;
    }
    // Key and field order: `(instance_id, canonical key)` by code point
    // (SQLite BINARY compares UTF-8 bytes, which is code-point order).
    let outer = `SELECT * FROM (${sql}) s WHERE 1 = 1`;
    const after = options.after;
    if (after) {
      const identity = `(s.instance, s.record_key) ${comparison} (?, ?)`;
      if (sort.by === "key") {
        outer += ` AND ${identity}`;
        params.push(after.instance, after.recordKey);
      } else if (after.sortKey === null) {
        outer += ` AND s.sk IS NULL AND ${identity}`;
        params.push(after.instance, after.recordKey);
      } else {
        outer += ` AND (s.sk IS NULL OR s.sk ${comparison} ? OR (s.sk = ? AND ${identity}))`;
        params.push(
          after.sortKey,
          after.sortKey,
          after.instance,
          after.recordKey,
        );
      }
    }
    outer += ` ORDER BY ${sort.by === "field" ? `(s.sk IS NULL) ASC, s.sk ${dir}, ` : ""}s.instance ${dir}, s.record_key ${dir}`;
    for (const row of db.prepare(outer).iterate(...params))
      yield row as RecordRowDb & { written_at: number };
  }

  function listRecords(
    stream: string,
    options: ListRecordsOptions,
  ): ListRecordsPage {
    // Within one read snapshot, a fence that commits meanwhile
    // cannot mix into the page or label its cursor with the post-fence epoch.
    return inReadSnapshot(() => listRecordsAtHorizon(stream, options));
  }
  function listRecordsAtHorizon(
    stream: string,
    options: ListRecordsOptions,
  ): ListRecordsPage {
    let startAfter: ListPosition | null = null;
    let horizon: number;
    if (options.cursor) {
      const payload = decodeListCursor(options.cursor);
      if (payload.order !== options.order) throw new InvalidCursorError();
      assertListCursorSort(payload, options.sort);
      horizon = parseHorizon(payload.horizon);
      assertCursorScope(payload, stream, options.instanceIds, horizon);
      replica?.assertCursorIntegrity(
        payload,
        options.instanceIds,
        options.fields,
      );
      assertNotResetSince(options.instanceIds, [horizon]);
      startAfter = cursorPosition(payload, options.sort);
    } else {
      horizon = readWriteClock();
    }

    // The generator holds at most one raw row beyond the visible client page.
    function* rows(): Generator<PdppStoredRecord> {
      for (const row of snapshotRows(stream, options.instanceIds, horizon, {
        order: options.order,
        after: startAfter,
        liveOnly: true,
        sort: options.sort,
      })) {
        yield toRow(row) as PdppStoredRecord;
      }
    }
    const hasLaterWrites = horizon < readWriteClock();
    const erasure =
      db.prepare(`SELECT 1 FROM pdpp_record_changes INDEXED BY idx_pdpp_record_changes_snapshot_latest
      WHERE instance = ? AND stream = ? AND record_key = ? AND written_at > ? AND deleted = 1 LIMIT 1`);
    return listSnapshotPage(
      rows(),
      options,
      {
        stream,
        epoch: cursorEpoch(stream, options.instanceIds, horizon),
        ...replica?.cursorBinding(options.instanceIds, options.fields),
        horizon: String(horizon),
      },
      (row) =>
        hasLaterWrites &&
        erasure.get(row.instance, row.stream, row.recordKey, horizon) !==
          undefined,
    );
  }

  function deleteRecord(
    instance: string,
    stream: string,
    recordKey: string,
    deletedAt: string,
    streamSemantics: StreamSemantics,
  ): boolean {
    // spec-core §4 "Stream semantics", `append_only`: "Explicit deletion is
    // permitted" (§8 "Delete a record"; RS item 1). Only re-emitted
    // duplicates are no-ops, at ingest.
    // While replication is on it cannot carry the delete: refuse it.
    if (replica && streamSemantics === "append_only")
      throw appendOnlyDeleteUnsupported();
    let result = false;
    const run = () =>
      connectionMutation(instance, () => {
        replica?.assertKeyWritable(instance, stream, recordKey);
        const existing = getCurrentStmt.get(instance, stream, recordKey) as
          RecordRowDb | undefined;
        if (!existing || existing.deleted) return;

        const version = existing.version + 1;
        const writtenAt = nextWriteSeq.get() as { value: number };
        dropCompletion(instance, stream);
        upsertCurrentStmt.run({
          instance,
          stream,
          record_key: recordKey,
          data: null,
          version,
          emitted_at: deletedAt,
          deleted: 1,
          deleted_at: deletedAt,
          blob_id: null,
        });
        insertHistoryStmt.run({
          instance,
          stream,
          record_key: recordKey,
          version,
          data: null,
          emitted_at: deletedAt,
          deleted: 1,
          deleted_at: deletedAt,
          written_at: writtenAt.value,
        });
        replica?.recordWritten(instance, stream, recordKey, streamSemantics);
        forgetArrivalStmt.run(instance, stream, recordKey);
        replica?.settleLocalWrites();
        result = true;
      });
    run();
    return result;
  }

  function changesSince(
    stream: string,
    options: ChangesSinceOptions,
    visibleInstanceIds: string[] = options.instanceIds,
  ): ChangesSincePage {
    return inReadSnapshot(() =>
      changesSinceInSnapshot(stream, options, visibleInstanceIds),
    );
  }

  function changesSinceInSnapshot(
    stream: string,
    options: ChangesSinceOptions,
    visibleInstanceIds: string[],
  ): ChangesSincePage {
    let horizon: number;
    let sinceHorizon: number | null;
    let offset = 0;
    let page: ChangesSinceCursorPayload | undefined;
    let checkpoint: ChangesSinceCursorPayload | undefined;

    if (options.cursor) {
      const payload = decodeSyncPageCursor(options.cursor, options.order);
      page = payload;
      horizon = parseHorizon(payload.horizon);
      if (horizon > readWriteClock()) throw new CursorExpiredError();
      sinceHorizon =
        payload.sinceHorizon !== null
          ? parseHorizon(payload.sinceHorizon)
          : null;
      assertCursorScope(
        payload,
        stream,
        options.instanceIds,
        horizon,
        sinceHorizon,
      );
      offset = parseOffset(payload.offset);
      replica?.assertCursorIntegrity(
        payload,
        options.instanceIds,
        options.fields,
      );
    } else if (options.changesSince) {
      let payload;
      try {
        payload = decodeCursor(options.changesSince);
      } catch (err) {
        if (err instanceof InvalidCursorSyntaxError)
          throw new CursorExpiredError();
        throw err;
      }
      if (payload.kind !== "changes_since") throw new InvalidCursorError();
      sinceHorizon = parseHorizon(payload.horizon);
      assertCursorScope(payload, stream, options.instanceIds, sinceHorizon);
      replica?.assertCursorIntegrity(payload, options.instanceIds, undefined);
      horizon = readWriteClock();
      // A checkpoint cannot be newer than this store's own write clock. One
      // that is was issued before the store lost history, so the history it
      // names is gone.
      if (sinceHorizon > horizon) throw new CursorExpiredError();
      checkpoint = payload;
    } else {
      sinceHorizon = null;
      horizon = readWriteClock();
    }

    assertNotResetSince(options.instanceIds, [
      horizon,
      sinceHorizon ?? horizon,
    ]);

    const visibleIds = [...new Set(visibleInstanceIds)].filter((id) =>
      options.instanceIds.includes(id),
    );
    const latestRows = visibleIds.length
      ? snapshotRows(stream, visibleIds, horizon)
      : [];

    const targetAt = db.prepare(
      `SELECT c.* FROM pdpp_record_changes c INDEXED BY idx_pdpp_record_changes_snapshot_latest
       WHERE c.instance = ? AND c.stream = ? AND c.record_key = ? AND c.written_at <= ?${unquarantined("c")}
       ORDER BY c.written_at DESC, c.version DESC LIMIT 1`,
    );
    const deletedAfter =
      db.prepare(`SELECT 1 FROM pdpp_record_changes INDEXED BY idx_pdpp_record_changes_snapshot_latest
      WHERE instance = ? AND stream = ? AND record_key = ? AND written_at > ? AND deleted = 1 LIMIT 1`);
    const references = createSyncReferences<number>({
      options,
      history: {
        at: (instance, targetStream, recordKey, at) => {
          const row = targetAt.get(instance, targetStream, recordKey, at) as
            RecordRowDb | undefined;
          return row && !row.deleted
            ? (toRow(row) as PdppStoredRecord)
            : undefined;
        },
        deletedAfter: (instance, targetStream, recordKey, at) =>
          deletedAfter.get(instance, targetStream, recordKey, at) !== undefined,
      },
      horizon,
      sinceHorizon,
      page,
      checkpoint,
    });

    const changed: PdppRecordRow[] = [];
    for (const entry of latestRows) {
      let written = true;
      if (sinceHorizon !== null) {
        const wroteSincePrior = db
          .prepare(
            `SELECT 1 FROM pdpp_record_changes
             WHERE stream = ? AND instance = ? AND record_key = ?
             AND written_at > ? AND written_at <= ? LIMIT 1`,
          )
          .get(
            entry.stream,
            entry.instance,
            entry.record_key,
            sinceHorizon,
            horizon,
          );
        written = wroteSincePrior !== undefined;
        if (!written && !references.candidate(toRow(entry as RecordRowDb)))
          continue;
      }

      const previous =
        sinceHorizon === null
          ? undefined
          : (db
              .prepare(
                `
        SELECT * FROM pdpp_record_changes
        WHERE stream = ? AND instance = ? AND record_key = ? AND written_at <= ?
        ORDER BY version DESC LIMIT 1
      `,
              )
              .get(
                entry.stream,
                entry.instance,
                entry.record_key,
                sinceHorizon,
              ) as RecordRowDb | undefined);
      const current = toRow(entry as RecordRowDb);
      // A record erased and rewritten since the prior session was withheld
      // from that session's pages while it was open, so it is delivered here
      // even when its content matches the earlier version.
      const rewritten =
        sinceHorizon !== null &&
        !current.deleted &&
        (!options.isVisible || options.isVisible(current)) &&
        db
          .prepare(
            `SELECT 1 FROM pdpp_record_changes
             WHERE stream = ? AND instance = ? AND record_key = ? AND deleted = 1
             AND written_at > ? AND written_at <= ? LIMIT 1`,
          )
          .get(
            entry.stream,
            entry.instance,
            entry.record_key,
            sinceHorizon,
            horizon,
          ) !== undefined;
      const prior = previous && !rewritten ? toRow(previous) : undefined;
      const selected = selectSyncChange(
        current,
        prior,
        options,
        options.references || !written
          ? references.selection(current, prior, written)
          : undefined,
      );
      if (selected) changed.push(selected);
    }

    // spec-core §8 "Stable sort": `(instance_id, key)` in the direction
    // `order` selects (RS item 21).
    const direction = options.order === "desc" ? -1 : 1;
    changed.sort((a, b) => direction * compareRecordIdentity(a, b));
    let rows = changed.slice(offset, offset + options.limit);
    const hasMore = offset + options.limit < changed.length;
    if (options.expireOnErasure && horizon < readWriteClock()) {
      // A record erased after the session horizon is not served on a later
      // page, even if it was rewritten: the next session delivers it. Dropping
      // it from the page, not the session list, keeps the offsets of the
      // remaining pages stable.
      const erased = db.prepare(
        `SELECT 1 FROM pdpp_record_changes INDEXED BY idx_pdpp_record_changes_snapshot_latest
        WHERE instance = ? AND stream = ? AND record_key = ? AND written_at > ? AND deleted = 1 LIMIT 1`,
      );
      rows = rows.filter(
        (row) =>
          row.deleted ||
          erased.get(row.instance, stream, row.recordKey, horizon) ===
            undefined,
      );
    }
    const data = rows.map((row) => references.serve(row));

    return {
      data,
      hasMore,
      nextCursor: hasMore
        ? encodeCursor({
            kind: "changes_since",
            stream,
            epoch: cursorEpoch(
              stream,
              options.instanceIds,
              horizon,
              sinceHorizon,
            ),
            ...replica?.cursorBinding(options.instanceIds, options.fields),
            horizon: String(horizon),
            sinceHorizon: sinceHorizon !== null ? String(sinceHorizon) : null,
            offset: offset + options.limit,
            orderKey: "code-point",
            order: options.order ?? "asc",
            ...references.pageState(),
          })
        : undefined,
      nextChangesSince: hasMore
        ? undefined
        : encodeCursor({
            kind: "changes_since",
            stream,
            epoch: cursorEpoch(stream, options.instanceIds, horizon),
            ...replica?.cursorBinding(options.instanceIds, undefined),
            horizon: String(horizon),
            sinceHorizon: null,
            offset: 0,
            ...references.checkpointState(),
          }),
    };
  }

  function listStreams(instanceIds: string[]): StreamListing[] {
    const placeholders = instanceIds.map(() => "?").join(",");
    const rows = db
      .prepare(
        // SQLite takes a bare column from the row that holds the single MAX.
        `SELECT stream, COUNT(*) as count, emitted_at as last_updated, MAX(emitted_key)
         FROM pdpp_records r WHERE deleted = 0 AND instance IN (${placeholders})${unquarantined("r")}
         GROUP BY stream`,
      )
      .all(...instanceIds) as Array<{
      stream: string;
      count: number;
      last_updated: string | null;
    }>;
    return rows.map((r) => ({
      stream: r.stream,
      recordCount: r.count,
      lastUpdated: r.last_updated,
    }));
  }

  function getBlobMeta(blobId: string): PdppBlobMeta | undefined {
    const row = getBlobStmt.get(blobId) as
      | {
          blob_id: string;
          mime_type: string;
          size_bytes: number;
          sha256: string;
        }
      | undefined;
    if (!row) return undefined;
    return {
      blobId: row.blob_id,
      mimeType: row.mime_type,
      sizeBytes: row.size_bytes,
      sha256: row.sha256,
    };
  }

  /**
   * Without replication the store writes main's `pdpp_blob_bytes` format. It
   * also reads a blob over 1 MiB that replication stored only as verified
   * canonical chunks, so that blob stays readable before a flag-off boot
   * writes main's row for it.
   */
  const chunkStore = () =>
    db
      .prepare(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pdpp_binary_manifests'",
      )
      .get() !== undefined;
  const blobBytes: CanonicalBlobBytes = replica?.blobBytes ?? {
    has: (blobId) =>
      getBlobBytesStmt.get(blobId) !== undefined ||
      (chunkStore() && binaryLength(db, "canonical", blobId) !== undefined),
    readVerified(meta) {
      const row = getBlobBytesStmt.get(meta.blobId) as
        { bytes: Buffer } | undefined;
      if (!row)
        return chunkStore() &&
          verifyBinary(
            db,
            "canonical",
            meta.blobId,
            `sha256:${meta.sha256}`,
            meta.sizeBytes,
          )
          ? readBinary(db, "canonical", meta.blobId)
          : undefined;
      const stored = new Uint8Array(row.bytes);
      if (stored.byteLength !== meta.sizeBytes) return undefined;
      return createHash("sha256").update(stored).digest("hex") === meta.sha256
        ? (stored as Uint8Array<ArrayBuffer>)
        : undefined;
    },
    readRange(meta, start, endInclusive) {
      if (
        !Number.isSafeInteger(start) ||
        !Number.isSafeInteger(endInclusive) ||
        start < 0 ||
        endInclusive < start ||
        endInclusive >= meta.sizeBytes
      )
        return undefined;
      const length = endInclusive - start + 1;
      const row = db
        .prepare(
          "SELECT length(bytes) AS size, substr(bytes, ?, ?) AS bytes FROM pdpp_blob_bytes WHERE blob_id = ?",
        )
        .get(start + 1, length, meta.blobId) as
        { size: number; bytes: Buffer } | undefined;
      if (row)
        return row.size === meta.sizeBytes && row.bytes.length === length
          ? (new Uint8Array(row.bytes) as Uint8Array<ArrayBuffer>)
          : undefined;
      return chunkStore()
        ? readBinaryRange(
            db,
            "canonical",
            meta.blobId,
            meta.sizeBytes,
            start,
            endInclusive,
          )
        : undefined;
    },
    clearMalformed: () => {},
    write: (blobId, bytes) =>
      insertBlobBytesStmt.run({ blob_id: blobId, bytes: Buffer.from(bytes) }),
  };

  /** True only when a stored bytes row actually hash/size-matches `meta`. */
  function storedBytesVerify(meta: PdppBlobMeta): boolean {
    return blobBytes.readVerified(meta) !== undefined;
  }

  function storeBlobBytes(
    bytes: Uint8Array,
    mimeType: string,
    instance?: string,
  ): PdppBlobMeta {
    const blobId = blobIdForBytes(bytes);
    const sha256 = blobId.slice("sha256:".length);
    const candidate: PdppBlobMeta = {
      blobId,
      mimeType,
      sizeBytes: bytes.byteLength,
      sha256,
    };

    // The existing-row read and the write both happen inside one
    // transaction, not a check-then-upsert outside it -- otherwise two
    // concurrent writers for the same content could both see "no existing
    // row" and race to insert, or one could complete a metadata-only row
    // while another concurrently overwrites it.
    const run = db.transaction((): PdppBlobMeta => {
      if (replica) assertSourceWriteOpen(instance);
      blobBytes.clearMalformed(blobId);
      const existing = getBlobMeta(blobId);

      if (existing) {
        if (
          existing.mimeType !== mimeType ||
          existing.sha256 !== sha256 ||
          existing.sizeBytes !== bytes.byteLength
        ) {
          throw new BlobConflictError(blobId, existing);
        }
        if (!blobBytes.has(blobId)) {
          // Metadata-only row (legacy/test fixture via putBlobMeta, or a
          // prior write that never got this far): complete it with real
          // bytes now instead of reporting a false "already stored" no-op.
          blobBytes.write(blobId, bytes);
          return existing;
        }
        if (!storedBytesVerify(existing)) {
          // Bytes present but corrupt relative to their own metadata.
          // Refuse rather than report success over broken content, and
          // rather than silently repair -- the row stays exactly as it was
          // (the transaction makes no writes on this branch).
          throw new BlobConflictError(blobId, existing);
        }
        // Verified idempotent no-op: content and mimeType both match.
        return existing;
      }

      putBlobStmt.run({
        blob_id: candidate.blobId,
        mime_type: candidate.mimeType,
        size_bytes: candidate.sizeBytes,
        sha256: candidate.sha256,
      });
      blobBytes.write(blobId, bytes);
      return candidate;
    });

    return replica ? run.immediate() : run();
  }

  function storeBlobBytesForInstance(input: {
    instance: string;
    method: string;
    generation: number;
    bytes: Uint8Array;
    mimeType: string;
  }): PdppBlobMeta {
    return connectionMutation(input.instance, () => {
      const binding = ensureBinding(db, input.instance);
      if (binding.deleted_at !== null) {
        throw new PdppBindingError("connection_deleted");
      }
      if (binding.source_id === null) {
        throw new PdppBindingError("connection_required");
      }
      if (binding.generation !== input.generation) {
        throw new PdppBindingError("binding_generation_mismatch");
      }
      if (binding.method !== input.method) {
        throw new PdppBindingError("instance_bound_to_other_method");
      }
      const meta = storeBlobBytes(input.bytes, input.mimeType, input.instance);
      db.prepare(
        `INSERT INTO pdpp_blob_claims (blob_id, instance, generation)
         VALUES (?, ?, ?)
         ON CONFLICT (blob_id, instance) DO UPDATE SET generation = excluded.generation`,
      ).run(meta.blobId, input.instance, input.generation);
      replica?.captureBlob(input.instance, meta.blobId);
      replica?.notifyVisibility();
      return meta;
    });
  }

  function getBlobBytes(blobId: string): Uint8Array<ArrayBuffer> | undefined {
    // Verification and assembly share a snapshot.
    return inReadSnapshot(() => {
      const meta = getBlobMeta(blobId);
      return meta ? blobBytes.readVerified(meta) : undefined;
    });
  }

  function getBlobRange(
    blobId: string,
    start: number,
    endInclusive: number,
  ): Uint8Array<ArrayBuffer> | undefined {
    return inReadSnapshot(() => {
      const meta = getBlobMeta(blobId);
      return meta ? blobBytes.readRange(meta, start, endInclusive) : undefined;
    });
  }

  return {
    writeClock,
    listConnections,
    registerConnection,
    deleteConnection,
    resetConnection,
    listHeldStreams,
    hasHeldSourceData,
    assertSourceWriteOpen,
    sourceWriteOpen,
    sourceWriteHoldReason,
    backfillSourceForDelete,
    ingestBatch,
    getInstanceBinding,
    listRetainedRecordData: (instance: string, stream: string) => {
      const prior = db.prepare(`SELECT data FROM pdpp_record_changes
        WHERE instance = ? AND stream = ? AND record_key = ? AND deleted = 0
        ORDER BY version DESC LIMIT 1`);
      const rows = db
        .prepare(
          `SELECT record_key, data, emitted_at FROM pdpp_records
        WHERE instance = ? AND stream = ? ORDER BY record_key`,
        )
        .all(instance, stream) as {
        record_key: string;
        data: string | null;
        emitted_at: string;
      }[];
      return rows.map((row) => {
        const data =
          row.data ??
          (
            prior.get(instance, stream, row.record_key) as
              { data: string } | undefined
          )?.data;
        if (!data) throw new Error("Retained record history unavailable");
        return {
          data: JSON.parse(data) as Record<string, unknown>,
          emittedAt: row.emitted_at,
        };
      });
    },
    readSnapshot: <T>(read: () => T): T =>
      replica ? replica.snapshot(read) : db.transaction(read).deferred(),
    writeTransaction: <T>(write: () => T): T =>
      replica ? replica.exclusive(write) : db.transaction(write).immediate(),
    storeBlobBytesForInstance,
    replaceStream,
    replaceStreams: (inputs) => {
      const replaceAll = () => {
        for (const input of inputs) {
          if (!replaceStream(input).applied)
            throw new Error("canonical_batch_rejected");
        }
      };
      if (replica) replica.exclusive(replaceAll);
      else db.transaction(replaceAll)();
    },
    listStreamCompletions,
    completeStreams,
    listArrivalOrder,
    getRecord,
    listRecords,
    deleteRecord,
    changesSince: (stream, options) => changesSince(stream, options),
    changesSinceForInstances: changesSince,
    listStreams,
    putBlobMeta: (meta: PdppBlobMeta) => {
      const write = () =>
        putBlobStmt.run({
          blob_id: meta.blobId,
          mime_type: meta.mimeType,
          size_bytes: meta.sizeBytes,
          sha256: meta.sha256,
        });
      if (!replica) return write();
      return db
        .transaction(() => {
          assertSourceWriteOpen();
          return write();
        })
        .immediate();
    },
    getBlobMeta,
    storeBlobBytes,
    getBlobBytes,
    getBlobRange,
    findBlobReferences: (blobId: string) => {
      type Row = { instance: string; stream: string; record_key: string };
      const indexed = findBlobRefsStmt.all(blobId) as Row[];
      const rows =
        indexed.length > 0
          ? indexed
          : (findBlobRefsByShapeStmt.all(blobId) as Row[]);
      return rows.map((row) => ({
        instance: row.instance,
        stream: row.stream,
        recordKey: row.record_key,
      }));
    },
    close: () => db.close(),
  };
}
