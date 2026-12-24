import { hasDeleteIntent } from "./source-delete-admission.js";
import {
  ciphertextLogMetadata,
  ciphertextSha256,
} from "../stream-sync/log-metadata.js";
import type { AttemptRunCoverage } from "./exact-run-publication.js";
import { segmentBlobName } from "@opendatalabs/personal-server-ts-stream-sync";
import type { SeedReplicationReport } from "./replication-host.js";
import type { LocalSyncDeps } from "./deps.js";
import { suppressionCount } from "./log-owner-suppression.js";
import { GatewayPublicationRefusedError } from "./log-publication-refusal.js";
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
  type StreamLogCommitment,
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

interface AttemptIntegrity {
  readonly v: 1;
  readonly requestSha256: string;
  readonly completionSha256: string;
  readonly objects: readonly { name: string; bytes: number; sha256: string }[];
  readonly runCoverage: readonly AttemptRunCoverage[];
  readonly seedReport?: SeedReplicationReport;
}

const hashText = (text: string) =>
  ciphertextSha256(new TextEncoder().encode(text));

function attemptBelongsToConnection(attempt: StreamLogAttempt, id: string) {
  const logScope = `${attempt.control.scope}.~log`;
  if (attempt.scope !== logScope) return false;
  const { cutover } = attempt;
  return cutover
    ? attempt.control.scope !== cutover.control.scope &&
        (id === cutover.control.scope || id === attempt.control.scope) &&
        cutover.head.scope === `${cutover.control.scope}.~log` &&
        attempt.position === 1 &&
        attempt.control.position === 0 &&
        attempt.predecessor === null
    : attempt.control.scope === id;
}

async function readJournal(db: SqlDriver, id: string) {
  const [row] = await db.query<{
    attempt: string;
    integrity: string | null;
    submitted: number;
  }>(
    "SELECT attempt,integrity,submitted FROM log_attempts WHERE connection_id=?",
    [id],
  );
  if (!row) return null;
  const attempt = JSON.parse(row.attempt) as StreamLogAttempt;
  const integrity =
    row.integrity && (JSON.parse(row.integrity) as AttemptIntegrity);
  if (
    !integrity ||
    integrity.v !== 1 ||
    hashText(row.attempt) !== integrity.requestSha256 ||
    !attemptBelongsToConnection(attempt, id) ||
    !sameHash(attempt.owner, attempt.request.ownerAddress)
  )
    throw new Error("publish: unverified durable replication attempt");
  return { attempt, integrity, submitted: row.submitted === 1 };
}

export async function readAttempt(db: SqlDriver, id: string) {
  return (await readJournal(db, id))?.attempt ?? null;
}

/** The caller holds the connection queue and the delete publication fence. */
export async function discardSuppressedUnsubmittedAttempt(
  db: SqlDriver,
  id: string,
) {
  const journal = await readJournal(db, id);
  if (!journal) return null;
  if (
    journal.submitted ||
    journal.attempt.suppressionCount === (await suppressionCount({ db }, id))
  )
    return journal.attempt;
  await db.batch(clearAttempt(id));
  return null;
}

async function markAttemptSubmitted(db: SqlDriver, id: string) {
  await db.batch([
    {
      sql: "UPDATE log_attempts SET submitted=1 WHERE connection_id=? AND submitted=0",
      params: [id],
    },
  ]);
}

export async function attemptRefusal(db: SqlDriver, id: string) {
  const [row] = await db.query<{ refused_status: number | null }>(
    "SELECT refused_status FROM log_attempts WHERE connection_id=?",
    [id],
  );
  // Old binaries stored a positive HTTP status without a proven domain
  // refusal. Only the new negative encoding records a typed terminal answer.
  const stored = row?.refused_status;
  return typeof stored === "number" && stored < 0 ? -stored : null;
}

export async function submitRetainedAttempt(
  db: SqlDriver,
  id: string,
  submit: () => Promise<void>,
) {
  const [row] = await db.query<{ refused_status: number | null }>(
    "SELECT refused_status FROM log_attempts WHERE connection_id=?",
    [id],
  );
  if (!row || (row.refused_status !== null && row.refused_status < 0)) return;
  await markAttemptSubmitted(db, id);
  try {
    await submit();
  } catch (error) {
    // A 413 says only that this request was too large for this path. Parking
    // it would stop the connection for good; the caller drops it and replans.
    if (
      error instanceof GatewayPublicationRefusedError &&
      error.code !== "request-too-large"
    )
      await db.batch([
        {
          sql: "UPDATE log_attempts SET refused_status=? WHERE connection_id=?",
          params: [-error.status, id],
        },
      ]);
    throw error;
  }
}

export async function verifyRecoveredAttempts(db: SqlDriver, owner: string) {
  const rows = await db.query<{ connection_id: string }>(
    "SELECT connection_id FROM log_attempts",
  );
  for (const { connection_id: id } of rows) {
    const journal = await readJournal(db, id);
    if (!journal || !sameHash(journal.attempt.owner, owner))
      throw new Error("publish: durable attempt belongs to another owner");
    await readCompletion(db, id, journal.integrity);
    const objects = await attemptObjects(db, id);
    for (const object of objects) await object.read();
  }
}

export async function readSeedReport(db: SqlDriver, id: string) {
  return (await readJournal(db, id))?.integrity.seedReport ?? null;
}

/** The immutable request, its sealed object closure and the exact local
 * completion statements acquire custody in one commit before any PUT. */
export async function retainAttempt(
  db: SqlDriver,
  id: string,
  attempt: StreamLogAttempt,
  objects: readonly SpooledObject[],
  completion: readonly SqlStatement[],
  evidence: {
    readonly runCoverage?: readonly AttemptRunCoverage[];
    readonly seedReport?: SeedReplicationReport;
    readonly submitted?: true;
    readonly replaceCutoverAttemptId?: string;
  } = {},
) {
  const {
    runCoverage = [],
    seedReport,
    submitted = false,
    replaceCutoverAttemptId,
  } = evidence;
  const request = JSON.stringify(attempt);
  const objectIntegrity: AttemptIntegrity["objects"][number][] = [];
  for (const object of objects) {
    const bytes = await object.read();
    objectIntegrity.push({
      name: object.name,
      bytes: bytes.length,
      sha256: ciphertextSha256(bytes),
    });
  }
  const serializedCompletion = completion.map((statement) =>
    JSON.stringify(statement),
  );
  const integrity: AttemptIntegrity = {
    v: 1,
    requestSha256: hashText(request),
    completionSha256: hashText(JSON.stringify(serializedCompletion)),
    objects: objectIntegrity,
    runCoverage,
    ...(seedReport && { seedReport }),
  };
  await db.batch([
    {
      sql: "CREATE TEMP TABLE attempt_guard(valid INTEGER CHECK(valid=1))",
    },
    ...(replaceCutoverAttemptId === undefined
      ? []
      : [
          {
            sql: `INSERT INTO attempt_guard SELECT COUNT(*)=1 FROM log_attempts
              WHERE connection_id=? AND cutover=1 AND json_extract(attempt,'$.attemptId')=?`,
            params: [id, replaceCutoverAttemptId],
          },
          ...clearAttempt(id),
        ]),
    {
      sql: "INSERT INTO log_attempts (connection_id,attempt,integrity,cutover,submitted) VALUES (?,?,?,?,?)",
      params: [
        id,
        request,
        JSON.stringify(integrity),
        Number(attempt.cutover?.control.scope === id),
        Number(submitted),
      ],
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
    ...serializedCompletion.map((statement, i) => ({
      sql: "INSERT INTO log_attempt_completion VALUES (?,?,?)",
      params: [id, i, statement],
    })),
  ]);
}

export async function attemptObjects(
  db: SqlDriver,
  id: string,
): Promise<readonly SpooledObject[]> {
  const journal = await readJournal(db, id);
  if (!journal) return [];
  const manifest = new Map(
    journal.integrity.objects.map((object) => [object.name, object]),
  );
  const rows = await db.query<{ name: string; bytes: number; chunks: number }>(
    "SELECT name,SUM(bytes) AS bytes,COUNT(*) AS chunks FROM log_attempt_objects WHERE connection_id=? GROUP BY name",
    [id],
  );
  if (rows.length !== manifest.size || !rows.length)
    throw new Error("publish: durable attempt object closure is incomplete");
  return rows.map(({ name, bytes, chunks }) => ({
    name,
    bytes,
    session: "",
    async read() {
      const expected = manifest.get(name);
      if (expected?.bytes !== bytes) throw new SpooledObjectGoneError(name);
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
      if (at !== bytes || ciphertextSha256(whole) !== expected.sha256)
        throw new SpooledObjectGoneError(name);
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

const sameCommitment = (a: StreamLogCommitment, b: StreamLogCommitment) =>
  a.scope === b.scope &&
  a.position === b.position &&
  sameHash(a.dataHash, b.dataHash) &&
  sameHash(a.metadataHash, b.metadataHash);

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
    (attempt.predecessor === null
      ? receipt.predecessor === null
      : receipt.predecessor !== null &&
        receipt.predecessor.position === attempt.predecessor.position &&
        sameHash(receipt.predecessor.dataHash, attempt.predecessor.dataHash) &&
        sameHash(
          receipt.predecessor.metadataHash,
          attempt.predecessor.metadataHash,
        )) &&
    (attempt.cutover === undefined
      ? receipt.cutover === undefined
      : receipt.cutover !== undefined &&
        sameCommitment(receipt.cutover.control, attempt.cutover.control) &&
        sameCommitment(receipt.cutover.head, attempt.cutover.head)) &&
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
  const journal = await readJournal(db, id);
  const attempt = journal?.attempt;
  if (
    !journal ||
    !attempt ||
    attempt.scope !== receipt.scope ||
    attempt.position !== receipt.position ||
    attempt.generation !== receipt.generation
  )
    return [];
  const useCompletion =
    applyCompletion && receiptMatchesAttempt(receipt, attempt);
  const completion = useCompletion
    ? await readCompletion(db, id, journal.integrity)
    : [];
  return [...completion, ...clearAttempt(id)];
}

async function readCompletion(
  db: SqlDriver,
  id: string,
  integrity: AttemptIntegrity,
) {
  const rows = await db.query<{ statement: string }>(
    "SELECT statement FROM log_attempt_completion WHERE connection_id=? ORDER BY ordinal",
    [id],
  );
  const statements = rows.map(({ statement }) => statement);
  if (hashText(JSON.stringify(statements)) !== integrity.completionSha256)
    throw new Error("publish: durable attempt completion is damaged");
  return statements.map((statement) => JSON.parse(statement) as SqlStatement);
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
      const row = attempt.request.rows.find(
        (candidate) => candidate.scope === slot.scope,
      );
      const locator = ciphertextLogMetadata(row?.metadata, slot.scope);
      const name =
        locator?.cipherSha256.slice(2) ?? segmentBlobName(member.dataHash);
      const head = spool.get(name);
      if (!head) return null;
      if (
        locator &&
        (head.bytes !== locator.sizeBytes ||
          ciphertextSha256(await head.read()) !== locator.cipherSha256)
      )
        return null;
      const wireBody = await writer.prepareBody?.(attempt, true);
      await retainAttempt(
        deps.db,
        id,
        wireBody === undefined ? attempt : { ...attempt, wireBody },
        spool.objects(),
        [],
        { submitted: true },
      );
      return id;
    } finally {
      await spool.discard();
    }
  });
}
