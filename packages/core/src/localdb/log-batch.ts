// One batch of the stream-sync log's operations as local state: checked and
// hashed (`prepareOperations`), turned into the statements that write it
// (`operationStatements`, `mergeStaged`, `streamHeadStatements`), and written
// with its neighbours (`commitStaged`, `applyInGroups`). The reader that picks
// the batches and their order is `log-apply.ts`; the one that loads a whole
// first load key by key is `log-keyed.ts`. Both build their statements here, so
// a rule of the merge (a tombstone's rank, which row a delete spares) has one
// owner.

import { sha256 } from "@noble/hashes/sha2";
import {
  HEAD_FORMAT,
  canonicalJson,
  deletionKeyMatchesHash,
  isKeyPieces,
  pkHash,
  toHex,
  type WireEntry,
  type WireKey,
  type WireOperation,
  type LogStreamMeta,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { computeRecordKeyFromData } from "../storage/pdpp-records/record-key.js";
import { cursorApplied } from "./cursor.js";
import type { LocalSyncDeps } from "./deps.js";
import { scratchDriver } from "./delete-epoch.js";
import { resolveBodies } from "./log-bodies.js";
import { logKeyReader } from "./log-key-pieces.js";
import {
  APPLY_PAYLOAD_GUARD,
  APPLY_PAYLOADS,
  newSession,
  PROCESS,
  releaseUnheldApplyPayload,
} from "./log-scratch.js";
import type { SqlStatement } from "./driver.js";
import type { LogState } from "./log-state.js";
import { writeLogState } from "./log-state.js";
import { mergeIncoming, seenPair, withOrigin } from "./merge.js";
import { readPartsAhead } from "./part-readahead.js";
import {
  holdKeys,
  hideStoredRows,
  partialRowStatement,
  showIncomingKeys,
  type PartialIdentity,
} from "./partial-load.js";

const sha = async (bytes: Uint8Array) => sha256(bytes);

/**
 * The rank of a tombstone beside its stamp (`log_tombstones.rank`), as the
 * model orders them: an omission's cutoff, then an observation at that stamp,
 * then an explicit delete at that stamp.
 */
export const OMISSION_RANK = 0;
export const UPSERT_RANK = 1;
export const EXPLICIT_DELETE_RANK = 2;

/**
 * The most variables any one statement of the log code binds. SQLite before
 * 3.32 (the 3.22 this code supports) refuses a statement over 999, and the
 * limit is a build option of the host, so this code caps statements at 400
 * binds. A statement that binds a set of keys or rows takes what
 * is left after its fixed binds: `rowsPerStatement`.
 */
export const BIND_CEILING = 400;

/** The rows (or keys) of `bindsPerRow` variables a statement can hold beside `fixedBinds` other variables. */
export const rowsPerStatement = (bindsPerRow: number, fixedBinds = 0) =>
  Math.max(1, Math.floor((BIND_CEILING - fixedBinds) / bindsPerRow));

/** The survivors statement binds a connection, a stream and a cutoff pair beside its keys. */
const SURVIVOR_FIXED_BINDS = 4;

const chunks = <T>(items: readonly T[], size: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size)
    out.push(items.slice(i, i + size));
  return out;
};

/**
 * `target.push(...items)` as a loop. A spread passes every item as an argument
 * and throws a `RangeError` once there are more than the engine allows (about
 * a hundred thousand): a segment's tombstones are two statements per deletion
 * or omission, so a large refresh gets there, after the registry accepted it.
 */
export function appendAll<T>(target: T[], items: readonly T[]): void {
  for (const item of items) target.push(item);
}

/** What `stageBatch` needs of a segment or of a snapshot part. */
export interface OperationBatch {
  readonly generation: number;
  readonly observedAt: number;
  readonly streams: readonly LogStreamMeta[];
  readonly operations: readonly (WireOperation | WireEntry)[];
  readonly scope?: string;
}

/** The hash and blob a batch's stream heads name. */
export interface BatchIdentity {
  readonly dataHash: string;
  readonly blobName: string;
}

/**
 * What one batch does for a stream that loads progressively (see
 * `log-progressive.ts`). The stream's head, and with it `complete`, is written
 * only by the batch that `final` names.
 */
export interface BatchStep {
  /**
   * The load of a stream that is not a resumed one hides the stored rows with
   * the first batch of it that commits (`StagedBatch.begins`). Batches are
   * staged in any order, so which one is first is known only at the commit.
   */
  readonly begin: boolean;
  readonly final: boolean;
  /** Keys of this batch a later, fetched batch deletes or omits. */
  readonly held: readonly string[];
  /** The stream's row after this batch; absent in the final batch. */
  readonly row?: {
    readonly head: PartialIdentity;
    readonly applied: number;
    readonly total: number;
  };
}

/**
 * The canonical record key of a deletion's typed primary-key values: the key
 * `computeRecordKeyFromData` gives a record holding these values, which is how
 * an upsert's key derives. The values are already checked against the hash.
 */
export function recordKeyOfKey(
  primaryKey: readonly string[],
  key: readonly unknown[],
): string {
  return computeRecordKeyFromData(
    Object.fromEntries(primaryKey.map((field, i) => [field, key[i]])),
    [...primaryKey],
  );
}

/**
 * One operation, checked and ready to write. An upsert's body is the value's
 * canonical form (what the merge compares) with its hash; a deletion's and an
 * omission's record key derives from the typed key they carry.
 */
export type PreparedText = string | { readonly payloadId: string };

export type PreparedOperation<Text = PreparedText> =
  | {
      readonly kind: "upsert";
      readonly stream: string;
      readonly pkHash: string;
      readonly recordKey: Text;
      readonly stampO: number;
      readonly stampR: string;
      readonly body: Text;
      readonly bodySha256: string;
      readonly firstO: number | null;
      /** The intake batch of its run that wrote it; 0 when absent. */
      readonly ordinal: number;
    }
  | {
      readonly kind: "delete" | "omitted";
      readonly stream: string;
      readonly pkHash: string;
      readonly recordKey: Text;
      readonly stampO: number;
      readonly stampR: string;
    }
  | {
      readonly kind: "complete";
      readonly stream: string;
      readonly stampO: number;
      readonly stampR: string;
      readonly omitted: readonly {
        readonly pkHash: string;
        readonly recordKey: Text;
      }[];
    };

/**
 * The JS half of an apply: check a batch's operations and hash them. Nothing
 * is written. A deletion names its record by hash and by canonical key; they
 * must name the same record before anything is built or written (the hash
 * picks the row removed, the key is what a record-level reader deletes), and an
 * upsert's key must hash to the pkHash it carries.
 */
type PayloadStage = {
  readonly deps: Pick<
    LocalSyncDeps,
    | "db"
    | "newOp"
    | "blobs"
    | "keys"
    | "keyPieceBudget"
    | "streamCrypto"
    | "replication"
  >;
  readonly connectionId: string;
  readonly scope: string;
};

export function preparedText(
  value: PreparedText,
  column: "record_key" | "body",
): {
  readonly expression: string;
  readonly value: string;
} {
  return typeof value === "string"
    ? { expression: "?", value }
    : {
        expression: `(SELECT ${column} FROM ${APPLY_PAYLOADS} WHERE id=?)`,
        value: value.payloadId,
      };
}

export function releasePrepared(
  operations: readonly PreparedOperation[],
  { onlyUnheld = false }: { readonly onlyUnheld?: boolean } = {},
): SqlStatement[] {
  const ids = new Set<string>();
  for (const operation of operations) {
    const keys =
      operation.kind === "complete" ? operation.omitted : [operation];
    for (const { recordKey } of keys)
      if (typeof recordKey !== "string") ids.add(recordKey.payloadId);
  }
  return onlyUnheld
    ? [...ids].map(releaseUnheldApplyPayload)
    : releasePayloads(ids);
}

function releasePayloads(ids: ReadonlySet<string>): SqlStatement[] {
  return [...ids].map((id) => ({
    sql: `DELETE FROM ${APPLY_PAYLOADS} WHERE id=?`,
    params: [id],
  }));
}

export function prepareOperations(
  streams: readonly LogStreamMeta[],
  operations: readonly (WireOperation | WireEntry)[],
): Promise<PreparedOperation<string>[]>;
export function prepareOperations(
  streams: readonly LogStreamMeta[],
  operations: readonly (WireOperation | WireEntry)[],
  stage: PayloadStage | undefined,
): Promise<PreparedOperation[]>;
export async function prepareOperations(
  streams: readonly LogStreamMeta[],
  operations: readonly (WireOperation | WireEntry)[],
  stage?: PayloadStage,
): Promise<PreparedOperation[]> {
  const primaryKeyOf = new Map(
    streams.map((meta) => [meta.stream, meta.primaryKey]),
  );
  const readKey = stage && logKeyReader(stage.deps, stage.scope, streams);
  const ids = new Set<string>();
  const cache = async (
    recordKey: string,
    body: string | null,
  ): Promise<PreparedText> => {
    if (!stage) throw new Error("apply: key pieces require a payload stage");
    const id = `${PROCESS}:${newSession()}`;
    // A late authority error may reject after this scratch insert is durable.
    ids.add(id);
    await stage.deps.db.batch([
      {
        sql: `INSERT INTO ${APPLY_PAYLOADS} (id, connection_id, process, record_key, body)
            VALUES (?,?,?,?,?)`,
        params: [id, stage.connectionId, PROCESS, recordKey, body],
      },
    ]);
    return { payloadId: id };
  };
  const keyOf = async (
    stream: string,
    pkHash: string,
    source: WireKey,
  ): Promise<PreparedText> => {
    const primaryKey = primaryKeyOf.get(stream) ?? [];
    if (isKeyPieces(source)) {
      if (!readKey)
        throw new Error("apply: key pieces require a payload stage");
      const key = await readKey(stream, pkHash, source);
      return cache(recordKeyOfKey(primaryKey, key), null);
    }
    if (!(await deletionKeyMatchesHash(sha, primaryKey, source, pkHash)))
      throw new Error(
        `apply: log deletion key does not match its hash (${stream}/${pkHash})`,
      );
    return recordKeyOfKey(primaryKey, source);
  };

  const out: PreparedOperation[] = [];
  try {
    // Verify and stage one value at a time. Prepared operations carry SQLite
    // handles for large values, so a batch retains at most one decoded large key.
    for (const operation of operations) {
      if (operation.kind === "upsert" || operation.kind === "upsert-ref") {
        if (operation.kind === "upsert-ref" && !stage)
          throw new Error(
            "apply: an out-of-line observation requires a payload stage",
          );
        if (operation.kind === "upsert-ref" && operation.keyRef) {
          if (!readKey)
            throw new Error("apply: key pieces require a payload stage");
          await readKey(operation.stream, operation.pkHash, operation.keyRef);
        }
        const op =
          operation.kind === "upsert-ref"
            ? (await resolveBodies(stage!.deps, stage!.scope, [operation]))[0]!
            : operation;
        const primaryKey = primaryKeyOf.get(op.stream)!;
        const canonical = canonicalJson(op.value);
        if ((await pkHash(sha, op.value, primaryKey)) !== op.pkHash)
          throw new Error("apply: invalid log record key");
        const recordKey = computeRecordKeyFromData(op.value, [...primaryKey]);
        const staged =
          operation.kind === "upsert-ref"
            ? await cache(recordKey, canonical)
            : undefined;
        out.push({
          kind: "upsert",
          stream: op.stream,
          pkHash: op.pkHash,
          recordKey: staged ?? recordKey,
          stampO: op.stamp.o,
          stampR: op.stamp.r,
          body: staged ?? canonical,
          bodySha256: toHex(sha256(new TextEncoder().encode(canonical))),
          firstO: op.firstSeen,
          ordinal: op.ordinal ?? 0,
        });
      } else if (operation.kind === "complete") {
        const omitted = [];
        for (const item of operation.omitted)
          omitted.push({
            pkHash: item.pkHash,
            recordKey: await keyOf(operation.stream, item.pkHash, item.key),
          });
        out.push({
          kind: "complete",
          stream: operation.stream,
          stampO: operation.cutoff.o,
          stampR: operation.cutoff.r,
          omitted,
        });
      } else {
        out.push({
          kind: operation.kind,
          stream: operation.stream,
          pkHash: operation.pkHash,
          recordKey: await keyOf(
            operation.stream,
            operation.pkHash,
            operation.key,
          ),
          stampO: operation.stamp.o,
          stampR: operation.stamp.r,
        });
      }
    }
    return out;
  } catch (error) {
    if (stage && ids.size > 0)
      await scratchDriver(stage.deps.db).batch(releasePayloads(ids));
    throw error;
  }
}

/**
 * The tombstones of the deletes, omissions and completions among prepared
 * operations. A tombstone has a rank beside its stamp, the model's order: an
 * omission's cutoff ranks below an observation at its stamp (a pass proved a
 * key absent only before its cutoff), an explicit delete above it. A key keeps
 * the greatest (stamp, rank), which is the one that refuses the most.
 * The tombstone also keeps the deletion's canonical record key, derived from
 * the typed key the operation names (as an upsert's derives from its value),
 * so a record-level reader of this table needs no map from hash to key (a
 * key this device never held has no row to ask).
 *
 * `operationStatements` writes them for what a device applies. The publish
 * commit writes them for what a device sends: a deletion that was published
 * leaves no pending change after compaction, and without its tombstone a late
 * seed (`late-seed`) could not tell the key from one never held.
 */
export function tombstoneStatements(
  connectionId: string,
  operations: readonly PreparedOperation[],
  table:
    | "log_tombstones"
    | "log_preview_tombstones"
    | "log_final_tombstones" = "log_tombstones",
): SqlStatement[] {
  const statements: SqlStatement[] = [];
  const tombstone = (
    stream: string,
    pk: string,
    recordKey: PreparedText,
    o: number,
    r: string,
    rank: number,
  ): SqlStatement[] => {
    const key = preparedText(recordKey, "record_key");
    const statements: SqlStatement[] = [];
    // Incoming upserts enforce NOT NULL on their payload. The tombstone
    // tables allow a missing key on old rows, so require staged keys here.
    if (typeof recordKey !== "string")
      statements.push({
        sql: `INSERT INTO ${APPLY_PAYLOAD_GUARD} (available)
          SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM ${APPLY_PAYLOADS} WHERE id=?)`,
        params: [recordKey.payloadId],
      });
    statements.push(
      {
        sql: `INSERT OR IGNORE INTO ${table} (connection_id, stream, pk_hash, record_key, stamp_o, stamp_r, rank)
            VALUES (?, ?, ?, ${key.expression}, ?, ?, ?)`,
        params: [connectionId, stream, pk, key.value, o, r, rank],
      },
      {
        sql: `UPDATE ${table} SET record_key = ${key.expression}, stamp_o = ?, stamp_r = ?, rank = ?
             WHERE connection_id = ? AND stream = ? AND pk_hash = ?
               AND (stamp_o, stamp_r, rank) < (?, ?, ?)`,
        params: [key.value, o, r, rank, connectionId, stream, pk, o, r, rank],
      },
    );
    return statements;
  };
  for (const operation of operations) {
    if (operation.kind === "delete")
      statements.push(
        ...tombstone(
          operation.stream,
          operation.pkHash,
          operation.recordKey,
          operation.stampO,
          operation.stampR,
          EXPLICIT_DELETE_RANK,
        ),
      );
    else if (operation.kind === "omitted")
      statements.push(
        ...tombstone(
          operation.stream,
          operation.pkHash,
          operation.recordKey,
          operation.stampO,
          operation.stampR,
          OMISSION_RANK,
        ),
      );
    else if (operation.kind === "complete")
      for (const omission of operation.omitted)
        statements.push(
          ...tombstone(
            operation.stream,
            omission.pkHash,
            omission.recordKey,
            operation.stampO,
            operation.stampR,
            OMISSION_RANK,
          ),
        );
  }
  return statements;
}

/**
 * The statements that write prepared operations as one batch: tombstones, then
 * the deletes and omissions of rows this device holds, then the upserts
 * (staged under `op`, filtered by the tombstones, merged by stamp).
 */
const mergeTables = {
  working: { records: "records", tombstones: "log_tombstones" },
  preview: {
    records: "log_preview_records",
    tombstones: "log_preview_tombstones",
  },
  final: { records: "log_final_records", tombstones: "log_final_tombstones" },
} as const;

export function operationStatements(
  connectionId: string,
  op: string,
  operations: readonly PreparedOperation[],
  steps: ReadonlyMap<string, BatchStep> = new Map(),
  layer: "working" | "preview" | "final" = "working",
  acceptedAt?: number,
): SqlStatement[] {
  const statements: SqlStatement[] = [];
  const records = mergeTables[layer].records;

  // 1. Tombstones first, so the upserts of this very segment see them.
  appendAll(
    statements,
    tombstoneStatements(
      connectionId,
      operations,
      mergeTables[layer].tombstones,
    ),
  );

  // 2. Deletes and omissions of rows this device holds, before the upserts: a
  // resurrection that follows a deletion then merges into no row, so its row
  // has the resurrection's own first-seen checkpoint, as it does for a reader
  // that applied the two in separate segments. A row some run of this
  // device observed at or after the stamp survives, and is published again
  // under that observation (as `applyDelete` does for a head that omits it).
  const survivors = (
    stream: string,
    keys: readonly string[],
    o: number,
    r: string,
    inclusive: boolean,
  ): SqlStatement[] => {
    const out: SqlStatement[] = [];
    const cmp = inclusive ? "<=" : "<";
    for (const group of chunks(
      keys,
      rowsPerStatement(1, SURVIVOR_FIXED_BINDS),
    )) {
      const marks = group.map(() => "?").join(",");
      out.push(
        {
          sql: `UPDATE write_ctx SET origin = 'local' WHERE id = 1 AND origin = 'remote'`,
          params: [],
        },
        {
          sql: `UPDATE ${records} SET stamp_o = seen_o, stamp_r = seen_r, stamp_n = 0${layer === "preview" ? ", accepted_at = NULL" : ""}
                 WHERE connection_id = ? AND stream = ? AND pk_hash IN (${marks})
                   AND seen_o IS NOT NULL AND NOT (${seenPair()} ${cmp} (?, ?))`,
          params: [connectionId, stream, ...group, o, r],
        },
        {
          sql: `UPDATE write_ctx SET origin = 'remote' WHERE id = 1 AND origin = 'local'`,
          params: [],
        },
        {
          sql: `DELETE FROM ${records}
                 WHERE connection_id = ? AND stream = ? AND pk_hash IN (${marks})
                   AND ${seenPair()} ${cmp} (?, ?)`,
          params: [connectionId, stream, ...group, o, r],
        },
      );
    }
    return out;
  };
  for (const operation of operations) {
    if (operation.kind === "delete")
      statements.push(
        ...survivors(
          operation.stream,
          [operation.pkHash],
          operation.stampO,
          operation.stampR,
          true,
        ),
      );
    else if (operation.kind === "omitted")
      statements.push(
        ...survivors(
          operation.stream,
          [operation.pkHash],
          operation.stampO,
          operation.stampR,
          false,
        ),
      );
    else if (operation.kind === "complete")
      statements.push(
        ...survivors(
          operation.stream,
          operation.omitted.map((omission) => omission.pkHash),
          operation.stampO,
          operation.stampR,
          false,
        ),
      );
  }

  // 3. Upserts: staged, filtered by the tombstones, merged by stamp.
  let staged = 0;
  for (const operation of operations) {
    if (operation.kind !== "upsert") continue;
    const key = preparedText(operation.recordKey, "record_key");
    const body = preparedText(operation.body, "body");
    statements.push({
      sql: `INSERT OR REPLACE INTO temp.incoming (op, stream, pk_hash, record_key, stamp_o, stamp_r, body, body_sha256, first_o, stamp_n)
            VALUES (?, ?, ?, ${key.expression}, ?, ?, ${body.expression}, ?, ?, ?)`,
      params: [
        op,
        operation.stream,
        operation.pkHash,
        key.value,
        operation.stampO,
        operation.stampR,
        body.value,
        operation.bodySha256,
        operation.firstO,
        operation.ordinal,
      ],
    });
    staged++;
  }
  if (staged > 0)
    statements.push(...mergeStaged(connectionId, op, steps, layer, acceptedAt));
  return statements;
}

/**
 * The statements that merge the rows staged in `temp.incoming` under `op`:
 * filtered by the tombstones, then merged by stamp. See `mergeIncoming`.
 */
export function mergeStaged(
  connectionId: string,
  op: string,
  steps: ReadonlyMap<string, BatchStep> = new Map(),
  layer: "working" | "preview" | "final" = "working",
  acceptedAt?: number,
): SqlStatement[] {
  const statements: SqlStatement[] = [
    {
      // An upsert ranks between the two tombstone kinds at its stamp: an
      // explicit delete at the stamp refuses it, an omission there does not.
      sql: `DELETE FROM temp.incoming WHERE op = ? AND EXISTS (
                SELECT 1 FROM ${mergeTables[layer].tombstones} t
                 WHERE t.connection_id = ? AND t.stream = incoming.stream
                   AND t.pk_hash = incoming.pk_hash
                   AND (t.stamp_o, t.stamp_r, t.rank) > (incoming.stamp_o, incoming.stamp_r, ${UPSERT_RANK}))`,
      params: [op, connectionId],
    },
  ];
  // The rows this batch writes show in a progressive view, but for the keys
  // a later batch removes.
  for (const [stream, step] of steps)
    if (!step.final)
      statements.push(
        showIncomingKeys(connectionId, stream, op),
        ...holdKeys(connectionId, stream, step.held),
      );
  statements.push(
    ...mergeIncoming(op, connectionId, {
      promoteSeen: layer !== "final",
      firstSeenOfWinner: true,
      records: mergeTables[layer].records,
      acceptedAt,
    }),
  );
  return statements;
}

/**
 * Each stream a batch touched now reads from it: a local version and its
 * head columns, which hold the batch's segment name. A meta that carries the
 * stream's cursor stages it with the rows it covers.
 */
export function streamHeadStatements(
  connectionId: string,
  metas: readonly LogStreamMeta[],
  batch: { readonly generation: number; readonly observedAt: number },
  identity: BatchIdentity,
): SqlStatement[] {
  const { dataHash, blobName } = identity;
  const statements: SqlStatement[] = [];
  for (const meta of metas)
    statements.push(
      {
        sql: `INSERT OR REPLACE INTO stream_versions (connection_id, stream, version, generation,
                head_blob, head_format, record_count, observed_at, complete, kind,
                primary_key, profile_key, profile_version)
              SELECT ?, ?, MAX(s.head_version, s.last_delete_version) + 1, ?, ?, ?,
                     (SELECT COUNT(*) FROM records r WHERE r.connection_id = ? AND r.stream = ?),
                     ?, ?, 'applied', ?, ?, ?
                FROM stream_state s WHERE s.connection_id = ? AND s.stream = ?`,
        params: [
          connectionId,
          meta.stream,
          batch.generation,
          blobName,
          HEAD_FORMAT,
          connectionId,
          meta.stream,
          batch.observedAt,
          meta.complete ? 1 : 0,
          JSON.stringify(meta.primaryKey),
          meta.profile.key,
          meta.profile.version,
          connectionId,
          meta.stream,
        ],
      },
      {
        sql: `UPDATE stream_state SET primary_key = ?, profile_key = ?, profile_version = ?, complete = ?,
                head_version = MAX(head_version, last_delete_version) + 1,
                head_generation = ?, head_data_hash = ?, head_blob = ?
              WHERE connection_id = ? AND stream = ?`,
        params: [
          JSON.stringify(meta.primaryKey),
          meta.profile.key,
          meta.profile.version,
          meta.complete ? 1 : 0,
          batch.generation,
          dataHash,
          blobName,
          connectionId,
          meta.stream,
        ],
      },
      ...(meta.cursor
        ? [cursorApplied(connectionId, meta.stream, meta.cursor)]
        : []),
    );
  return statements;
}

/** The row a stream's state starts as, unless it holds one. */
export function streamStateStatement(
  connectionId: string,
  meta: Pick<LogStreamMeta, "stream" | "primaryKey">,
): SqlStatement {
  return {
    sql: `INSERT OR IGNORE INTO stream_state (connection_id, stream, primary_key, semantics, incremental)
            VALUES (?, ?, ?, 'mutable_state', 1)`,
    params: [connectionId, meta.stream, JSON.stringify(meta.primaryKey)],
  };
}

/** A batch built (checked, canonicalized, hashed) and not yet written. */
export interface StagedBatch {
  /** The id of its rows in `temp.incoming`. */
  readonly op: string;
  readonly statements: readonly SqlStatement[];
  readonly cleanup?: readonly SqlStatement[];
  /**
   * Per stream whose load begins here: the statements that hide what it
   * held. The commit writes them once per stream, ahead of the first batch
   * that carries them, in the same transaction as that batch's rows.
   */
  readonly begins?: ReadonlyMap<string, readonly SqlStatement[]>;
  /**
   * Statements that read what the pass knows when this batch commits: the
   * batch is the last of the pass, and the batches before it are all staged.
   */
  readonly after?: () => Promise<readonly SqlStatement[]>;
}

/**
 * Staging is the JS half of an apply: it reads the batch's operations, checks
 * and hashes them, and builds the statements. It does not touch the database,
 * so it runs while an earlier commit is writing (see `applyInGroups`).
 */
export async function stageBatch(
  deps: PayloadStage["deps"],
  connectionId: string,
  segment: OperationBatch,
  identity: BatchIdentity,
  state?: LogState,
  steps: ReadonlyMap<string, BatchStep> = new Map(),
  finalized?: readonly PreparedOperation[],
): Promise<StagedBatch> {
  const op = deps.newOp();
  const operations =
    finalized ??
    (await prepareOperations(
      segment.streams,
      segment.operations,
      segment.scope ? { deps, connectionId, scope: segment.scope } : undefined,
    ));
  const statements: SqlStatement[] = [];
  for (const meta of segment.streams)
    statements.push(streamStateStatement(connectionId, meta));
  // A progressive load's first batch hides what the stream held, in the same
  // transaction as its first rows (see `hideStoredRows`).
  const begins = new Map<string, readonly SqlStatement[]>();
  for (const [stream, step] of steps)
    if (step.begin) begins.set(stream, hideStoredRows(connectionId, stream));
  appendAll(
    statements,
    operationStatements(connectionId, op, operations, steps),
  );
  // A stream still loading progressively has no head yet; its last batch
  // writes it, with `complete`.
  statements.push(
    ...streamHeadStatements(
      connectionId,
      segment.streams.filter((meta) => steps.get(meta.stream)?.final !== false),
      segment,
      identity,
    ),
  );
  for (const step of steps.values())
    if (step.row)
      statements.push(
        partialRowStatement(step.row.head, step.row.applied, step.row.total, 0),
      );
  if (state) statements.push(writeLogState(connectionId, state));
  return {
    op,
    statements,
    ...(!finalized ? { cleanup: releasePrepared(operations) } : {}),
    ...(begins.size > 0 ? { begins } : {}),
  };
}

/**
 * Write staged batches in one transaction, in order. Each batch's statements
 * see the rows of the ones before it, as they do when the batches commit one
 * by one, so the rows are the same; what differs is that no state between two
 * of them is committed. A failure writes none of them.
 */
export async function commitStaged(
  deps: Pick<LocalSyncDeps, "db" | "logger">,
  batches: readonly StagedBatch[],
  /** The streams whose load has begun: this commit adds the ones it begins. */
  begun: Set<string> = new Set(),
): Promise<void> {
  try {
    const statements: SqlStatement[] = [];
    // One by one: a group's statements can outnumber what a call takes as arguments.
    const plannedBegins = new Set(begun);
    for (const batch of batches) {
      for (const [stream, hide] of batch.begins ?? [])
        if (!plannedBegins.has(stream)) {
          plannedBegins.add(stream);
          for (const statement of hide) statements.push(statement);
        }
      for (const statement of batch.statements) statements.push(statement);
      for (const statement of (await batch.after?.()) ?? [])
        statements.push(statement);
    }
    await deps.db.batch(withOrigin("remote", statements));
    for (const stream of plannedBegins) begun.add(stream);
  } finally {
    // The temp rows are scratch. Their cleanup is reported, never thrown: it
    // must not turn a committed operation into a failure, nor replace the
    // error that ended the commit.
    try {
      await scratchDriver(deps.db).batch(
        batches.flatMap((batch) => [
          { sql: "DELETE FROM temp.incoming WHERE op = ?", params: [batch.op] },
          ...(batch.cleanup ?? []),
        ]),
      );
    } catch (error) {
      // Reporting is best effort too: a throwing logger must not escape.
      try {
        deps.logger.warn(
          { error: String(error) },
          "stream sync: the temp rows of a commit were not cleaned up",
        );
      } catch {
        // Nothing left to report to.
      }
    }
  }
}

export async function applyBatch(
  deps: LocalSyncDeps,
  connectionId: string,
  segment: OperationBatch,
  identity: BatchIdentity,
  state?: LogState,
  steps: ReadonlyMap<string, BatchStep> = new Map(),
): Promise<void> {
  await commitStaged(deps, [
    await stageBatch(deps, connectionId, segment, identity, state, steps),
  ]);
}

/** One batch of a pass: what it weighs, and how it is fetched and staged. */
export interface PassItem {
  /** The clear length of the segment or snapshot part. */
  readonly bytes: number;
  /**
   * It commits as the last of its group. A progressive load sets it on the
   * batch that completes a stream, so the stream is complete when that batch
   * commits and not when the group that holds it would.
   */
  readonly closesGroup?: boolean;
  /** Fetch it (unless it is in hand), verify it and stage it. */
  readonly stage: () => Promise<StagedBatch>;
}

/**
 * Apply a pass's batches in order, fetching and staging the ones that follow
 * while the commit of an earlier one writes (`readPartsAhead`, the reader a
 * head's parts use), and committing the batches that are ready together.
 *
 * Why commit together: on a first load a batch's rows land across the whole of
 * `records` and its indexes (the keys of a log are in publish order, not key
 * order), so a commit writes about as many pages as it has rows, and a host
 * whose every page write is a call (the Web's OPFS) pays for each. Batches
 * committed together write a page once for all of them. Why it is safe: see
 * `ApplyRun` in docs/formal/log-protocol/LogProtocol.tla. The batches apply in
 * position order in one transaction, the position is written by the last of
 * them, and the reader never sees a position whose rows are not all there.
 *
 * How many go together is not a number here: the commit goes when the next
 * batch is not yet staged, so a group is the batches the reader staged during
 * the commit before it, and the store's memory budget bounds that (each batch
 * holds its bytes until its commit). With `firstAlone` the first batch commits
 * by itself, for the first screen of a progressive load.
 *
 * A batch that cannot be fetched or staged is not ready, so the commit that
 * holds the batches before it goes first, and then the error is raised.
 */
export async function applyInGroups(
  deps: LocalSyncDeps,
  items: readonly PassItem[],
  options: {
    readonly firstAlone: boolean;
    readonly serial?: boolean;
    /** Streams whose load a commit before the pass began (hidden rows included). */
    readonly begun?: Set<string>;
    /** The batches `first..last` are committed. */
    readonly onCommit?: (first: number, last: number) => void;
  },
): Promise<void> {
  const begun = options.begun ?? new Set<string>();
  if (options.serial) {
    // A staged key carries only a locator across the wire. Its wire size is
    // no longer a useful upper bound on the memory needed to apply its value.
    for (const [index, item] of items.entries()) {
      await commitStaged(deps, [await item.stage()], begun);
      options.onCommit?.(index, index);
    }
    return;
  }
  const ahead = readPartsAhead(deps.blobs, items, (item) => item.stage());
  let pending: StagedBatch[] = [];
  let first = 0;
  let began = !options.firstAlone;
  try {
    for (const [index, item] of items.entries()) {
      pending.push(await ahead.load(item, index));
      if (began && !item.closesGroup && ahead.ready(index + 1)) continue;
      await commitStaged(deps, pending, begun);
      pending = [];
      began = true;
      ahead.committed(index);
      options.onCommit?.(first, index);
      first = index + 1;
    }
  } finally {
    ahead.close();
  }
}
