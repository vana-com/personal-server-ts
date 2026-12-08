import { segmentBlobName } from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";
import { suppressionCount } from "./log-owner-suppression.js";
import { hasDeleteIntent } from "./publish.js";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import type { SqlDriver, SqlStatement } from "./driver.js";
import { PROCESS, SPOOL } from "./log-scratch.js";
import {
  openSpool,
  SPOOL_CHUNK,
  SpooledObjectGoneError,
  type SpooledObject,
} from "./log-spool.js";
import {
  logMember,
  sameHash,
  type StreamLogAcceptance,
  type StreamLogAttempt,
  type StreamLogSlot,
} from "./log-replication-evidence.js";

export const LOG_ATTEMPT_SCHEMA = [
  `CREATE TABLE log_attempts (
    connection_id TEXT PRIMARY KEY, attempt TEXT NOT NULL) WITHOUT ROWID`,
  `CREATE TABLE log_attempt_objects (
    connection_id TEXT NOT NULL, name TEXT NOT NULL, chunk INTEGER NOT NULL,
    bytes INTEGER NOT NULL, cipher BLOB NOT NULL,
    PRIMARY KEY(connection_id,name,chunk)) WITHOUT ROWID`,
  `CREATE TABLE log_attempt_completion (
    connection_id TEXT NOT NULL, ordinal INTEGER NOT NULL, statement TEXT NOT NULL,
    PRIMARY KEY(connection_id,ordinal)) WITHOUT ROWID`,
];

export function attemptId() {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(32));
  return `0x${bytesToHex(sha256(nonce))}` as const;
}

export async function readAttempt(db: SqlDriver, id: string) {
  const [row] = await db.query<{ attempt: string }>(
    "SELECT attempt FROM log_attempts WHERE connection_id=?",
    [id],
  );
  return row ? (JSON.parse(row.attempt) as StreamLogAttempt) : null;
}

/** The immutable request, its sealed object closure and the exact local
 * completion statements acquire custody in one commit before any PUT. */
export async function retainAttempt(
  db: SqlDriver,
  id: string,
  attempt: StreamLogAttempt,
  objects: readonly SpooledObject[],
  completion: readonly SqlStatement[],
) {
  await db.batch([
    {
      sql: "INSERT INTO log_attempts VALUES (?,?)",
      params: [id, JSON.stringify(attempt)],
    },
    {
      sql: "CREATE TEMP TABLE attempt_guard(valid INTEGER CHECK(valid=1))",
    },
    ...objects.flatMap((object): SqlStatement[] => [
      {
        sql: `INSERT INTO log_attempt_objects
           SELECT connection_id,name,chunk,bytes,cipher FROM ${SPOOL}
           WHERE connection_id=? AND session=? AND name=? AND process=?`,
        params: [id, object.session, object.name, PROCESS],
      },
      {
        sql: `INSERT INTO attempt_guard SELECT COUNT(*)=? AND COALESCE(SUM(LENGTH(cipher)),0)=?
           FROM log_attempt_objects WHERE connection_id=? AND name=?`,
        params: [
          Math.max(1, Math.ceil(object.bytes / SPOOL_CHUNK)),
          object.bytes,
          id,
          object.name,
        ],
      },
    ]),
    { sql: "DROP TABLE attempt_guard" },
    ...completion.map((statement, i) => ({
      sql: "INSERT INTO log_attempt_completion VALUES (?,?,?)",
      params: [id, i, JSON.stringify(statement)],
    })),
  ]);
}

export async function attemptObjects(
  db: SqlDriver,
  id: string,
): Promise<readonly SpooledObject[]> {
  const rows = await db.query<{ name: string; bytes: number; chunks: number }>(
    "SELECT name,MAX(bytes) AS bytes,COUNT(*) AS chunks FROM log_attempt_objects WHERE connection_id=? GROUP BY name",
    [id],
  );
  return rows.map(({ name, bytes, chunks }) => ({
    name,
    bytes,
    session: "",
    async read() {
      const whole = new Uint8Array(bytes);
      let at = 0;
      for (let chunk = 0; chunk < chunks; chunk++) {
        const [row] = await db.query<{ cipher: Uint8Array }>(
          "SELECT cipher FROM log_attempt_objects WHERE connection_id=? AND name=? AND chunk=?",
          [id, name, chunk],
        );
        if (!row) throw new SpooledObjectGoneError(name);
        whole.set(row.cipher, at);
        at += row.cipher.length;
      }
      if (at !== bytes) throw new SpooledObjectGoneError(name);
      return whole;
    },
  }));
}

export function clearAttempt(id: string): SqlStatement[] {
  return ["log_attempt_objects", "log_attempt_completion", "log_attempts"].map(
    (table) => ({
      sql: `DELETE FROM ${table} WHERE connection_id=?`,
      params: [id],
    }),
  );
}

export function receiptMatchesAttempt(
  receipt: StreamLogAcceptance,
  attempt: StreamLogAttempt,
) {
  return (
    sameHash(receipt.attemptId, attempt.attemptId) &&
    sameHash(receipt.owner, attempt.owner) &&
    receipt.generation === attempt.generation &&
    receipt.scope === attempt.scope &&
    receipt.position === attempt.position &&
    receipt.control.position === attempt.control.position &&
    sameHash(receipt.control.dataHash, attempt.control.dataHash) &&
    sameHash(receipt.control.metadataHash, attempt.control.metadataHash) &&
    receipt.members.length === attempt.request.rows.length &&
    attempt.request.rows.every((row, index) => {
      const member = receipt.members[index]!;
      return (
        member.scope === row.scope &&
        member.position === Number(row.expectedVersion) &&
        sameHash(member.dataHash, row.dataHash) &&
        sameHash(member.metadataHash, row.metadataHash)
      );
    })
  );
}

/** Reconcile a finalized slot under the same transaction as its rows and
 * progress. A different winner frees the attempt while leaving its local
 * record changes and run coverage queued for the next plan. */
export async function settleAttempt(
  db: SqlDriver,
  id: string,
  receipt: StreamLogAcceptance,
  applyCompletion = true,
): Promise<SqlStatement[]> {
  const attempt = await readAttempt(db, id);
  if (
    !attempt ||
    attempt.position !== receipt.position ||
    attempt.generation !== receipt.generation
  )
    return [];
  const completion =
    applyCompletion && receiptMatchesAttempt(receipt, attempt)
      ? await db.query<{ statement: string }>(
          "SELECT statement FROM log_attempt_completion WHERE connection_id=? ORDER BY ordinal",
          [id],
        )
      : [];
  return [
    ...completion.map(({ statement }) => JSON.parse(statement) as SqlStatement),
    ...clearAttempt(id),
  ];
}

/** Adopt a verified exact group already held on this device. It takes the
 * same one-attempt slot as local publication and earns no local run receipts. */
export async function adoptHeldGroup(
  deps: LocalSyncDeps,
  slot: StreamLogSlot,
  attemptId: string,
): Promise<string | null> {
  const replication = deps.replication;
  const writer = replication?.writer;
  if (
    !replication ||
    !writer?.recoverHeldGroup ||
    !sameHash(slot.owner, deps.ownerAddress)
  )
    return null;
  const result = await replication.readSlot(slot, attemptId);
  if (
    result.kind !== "receipt" ||
    !result.retryable ||
    result.receipt.disposition ||
    !sameHash(result.receipt.attemptId, attemptId) ||
    !(await replication.verifyReceipt(result.receipt))
  )
    return null;
  const member = logMember(result.receipt, slot, replication.environment);
  if (!member || !slot.scope.endsWith(".~log")) return null;
  const id = slot.scope.slice(0, -".~log".length);
  return deps.queue.run(id, "publish", async () => {
    const [connection] = await deps.db.query<{
      connector: string;
      generation: number;
    }>(
      "SELECT connector,generation FROM connections WHERE connection_id=? AND control_state='active'",
      [id],
    );
    if (
      !connection ||
      connection.generation !== slot.generation ||
      (await hasDeleteIntent(deps, connection.connector))
    )
      return null;
    const existing = await readAttempt(deps.db, id);
    if (existing) return sameHash(existing.attemptId, attemptId) ? id : null;
    const group = await writer.recoverHeldGroup!(result.receipt);
    if (!group || !receiptMatchesAttempt(result.receipt, group.attempt))
      return null;
    const attempt = {
      ...group.attempt,
      suppressionCount: await suppressionCount(deps, id),
    };
    // A host with un-reconciled local suppressions must first obtain a
    // replacement basis before it can prove an older recovered closure.
    if (attempt.suppressionCount || !(await writer.canSubmit(attempt)))
      return null;
    const spool = openSpool(deps.db, id);
    try {
      for await (const object of group.objects)
        await spool.add(object.name, object.sealed);
      if (!spool.get(segmentBlobName(member.dataHash))) return null;
      await retainAttempt(deps.db, id, attempt, spool.objects(), []);
      return id;
    } finally {
      await spool.discard();
    }
  });
}
