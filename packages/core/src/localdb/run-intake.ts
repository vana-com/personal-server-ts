import { stageBlobNames } from "./blob-names.js";
import { ConnectionEvidence } from "./log-observation.js";
import { nextRegistryObservation } from "../stream-sync/registry-observation.js";
import { SourceWriteFencedError } from "./source-delete-admission.js";
import {
  systemStreamIdentity,
  type SystemStreamDescriptor,
} from "./system-stream-descriptor.js";
import { isReservedSystemConnector } from "../policy/reserved-scopes.js";
import { keccakOf } from "../stream-sync/crypto-port.js";
import { readBeginReceipt } from "./run-receipts.js";
import { StampClockUnavailableError } from "../stream-sync/stamp-clock.js";
import {
  RegistryRefusedError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";
import { sha256 } from "@noble/hashes/sha2";
import {
  canonicalJson,
  controlHashes,
  controlScope,
  parseScope,
  deriveKeyCheck,
  isPlainObject,
  primaryKeyValues,
  streamScope,
  toHex,
  type JsonValue,
  type ControlState,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  computeRecordKeyFromData,
  keyMatchesData,
} from "../storage/pdpp-records/record-key.js";
import {
  RunIntakeError,
  type BatchRequest,
  type BatchResponse,
  type BeginRequest,
  type BeginResponse,
  type ConnectionCheckpoint,
  type IntakeDeclarations,
} from "../stream-sync/intake.js";
import { syncBeforeBegin } from "./sync-before-begin.js";
import { foldAppliedCursors } from "./cursor.js";
import {
  captureDeleteEpochs,
  DeleteEpochChanged,
  fenceApply,
} from "./delete-epoch.js";
import { compareSemver } from "../stream-sync/semver.js";
import { blockUpward } from "../stream-sync/run-finish-plan.js";
import type { ConnectionRow } from "./deps.js";
import { announceRecordsCommitted, type LocalSyncDeps } from "./deps.js";
import type { SqlReader, SqlStatement } from "./driver.js";
import {
  sameKey,
  standing,
  STANDING_COLUMNS,
  STANDING_JOIN,
  type StandingRow,
} from "./plan-inputs.js";
import { checkRunFence } from "./fence.js";
import { runOwnsConnectionState } from "./run-generation-guard.js";
import {
  guardRetainedTypedKey,
  hashTypedKey,
  mayHaveLegacyInteger,
  readTypedKeyWitnesses,
  resolveLegacyIntegerKey,
  typedKeyAddress,
} from "./legacy-typed-key.js";
import {
  ADMIT_ROW_OFFSET,
  admitUpserts,
  clampRunStart,
  heldRunStamp,
  compactTombstones,
  connectorBlockedStreams,
  guardFailureMarks,
  type AdmitRow,
} from "./admit.js";

export interface RunIntakeStore {
  begin(
    runId: string,
    req: BeginRequest,
    declarations: IntakeDeclarations,
  ): Promise<BeginResponse>;
  batch(runId: string, req: BatchRequest): Promise<BatchResponse>;
  /** The connection's saved cursors (`ConnectionCheckpoint`), or null. */
  checkpoint(connector: string): Promise<ConnectionCheckpoint | null>;
}

/**
 * What `begin` reads as a connector's START state, without a run: the
 * connection's checkpoint entry per stream, with the connector version that
 * wrote it. It takes the same basis `begin` does: the registry is read and
 * applied first (`syncBeforeBegin`, a foreign control row reported, not
 * saved), so a connection deleted or reconnected on another device is not
 * read from a stale local view, and the applied cursors are folded, as before
 * every read of the checkpoint. A connection whose control row is not this
 * owner's, is deleted, or cannot be read from the registry has none; so does
 * one with a stream flagged `needs_full`, as `begin` would read the whole
 * connection in full.
 *
 * `cursorVersion` is the version of the connector that wrote the stream's
 * entry as this device knows it (`stream_state.cursor_version`); a fold stamps
 * it with the published cursor's version, so it can be newer than the entry a
 * reader holds in between. A reader that compares it with its own connector
 * version therefore errs on the side of a full read.
 */
async function readConnectionCheckpoint(
  deps: LocalSyncDeps,
  connector: string,
): Promise<ConnectionCheckpoint | null> {
  const { db } = deps;
  const id = controlScope(connector, "");
  const epochs = await captureDeleteEpochs(db);
  const epoch = epochs.get(connector) ?? 0;
  const synced = await syncBeforeBegin(
    { ...deps, deleteEpochs: epochs },
    connector,
    { foreign: "report" },
  ).catch((error: unknown) => {
    if (error instanceof DeleteEpochChanged) return null;
    throw error;
  });
  if (
    synced === null ||
    synced.unreachable ||
    !synced.connection ||
    synced.connection.controlState === "deleted" ||
    synced.connection.controlState === "foreign" ||
    synced.control?.kind === "foreign" ||
    synced.control?.kind === "deleted"
  )
    return null;
  try {
    await foldAppliedCursors(fenceApply(deps, connector, epoch).db, id);
  } catch (error) {
    if (error instanceof DeleteEpochChanged) return null;
    throw error;
  }
  // No cursors at all while a stream is flagged `needs_full`: `begin` reads
  // the whole connection in full then.
  const [row] = await db.query<{
    checkpoint: string | null;
    control_state: string;
    needs_full: number;
  }>(
    `SELECT c.checkpoint, c.control_state,
      EXISTS(SELECT 1 FROM stream_state s WHERE s.connection_id=c.connection_id AND s.needs_full=1) AS needs_full
      FROM connections c WHERE c.connection_id=?`,
    [id],
  );
  if (
    !row ||
    row.checkpoint === null ||
    row.control_state === "deleted" ||
    row.needs_full === 1
  )
    return null;
  const stored: unknown = JSON.parse(row.checkpoint);
  if (!isPlainObject(stored)) return null;
  const heads = new Map(
    (
      await db.query<{
        stream: string;
        cursor_version: string | null;
        complete: number;
      }>(
        "SELECT stream, cursor_version, complete FROM stream_state WHERE connection_id=?",
        [id],
      )
    ).map((entry) => [entry.stream, entry]),
  );
  const owed = await owedFullRead(db, id);
  const streams: Record<
    string,
    { state: JsonValue; cursorVersion: string | null }
  > = {};
  for (const [stream, state] of Object.entries(
    stored as Record<string, JsonValue>,
  )) {
    if (state === undefined) continue;
    const head = heads.get(stream);
    // A cursor is handed out only with a complete head here to resume onto.
    // An incomplete head only a full read completes (a run resumed from the
    // cursor takes `complete` from its base, which an incomplete or reset
    // base cannot give), and a remote reader cannot choose one later, so it
    // reads that stream in full now instead of resuming from the same place
    // forever; a cursor for a stream this device holds no head of is read in
    // full the same way. Other streams' cursors still go out. (`begin` keeps
    // resuming such a stream: a retrying device run's progress cursor sits
    // on a head not yet complete.)
    if (head === undefined || head.complete !== 1 || owed.has(stream)) continue;
    streams[stream] = { state, cursorVersion: head.cursor_version };
  }
  return Object.keys(streams).length ? { connectionId: id, streams } : null;
}

/** The key each stream of a connection stands on (`standing`). */
async function standingKeys(
  db: SqlReader,
  connectionId: string,
): Promise<Map<string, string>> {
  const rows = await db.query<
    StandingRow & { stream: string; local_primary_key: string }
  >(
    `SELECT s.stream, s.primary_key AS local_primary_key,
            s.profile_key AS local_profile_key, s.profile_version AS local_profile_version,
            s.complete, s.floor_version, ${STANDING_COLUMNS}
       FROM stream_state s ${STANDING_JOIN}
      WHERE s.connection_id = ?`,
    [connectionId],
  );
  return new Map(
    rows.map((row) => [row.stream, standing(row).local_primary_key]),
  );
}

/**
 * The streams whose newest run was refused because a connector changed the
 * primary key and the run did not read the stream whole, with the streams
 * they are read through (`stateParents`). A reader of the checkpoint has not
 * said which key its connector declares, so `begin` cannot correct it: handed
 * the old cursor again, it would be refused again, for ever. A run of the
 * stream that is accepted later ends this.
 */
async function owedFullRead(
  db: SqlReader,
  connectionId: string,
): Promise<Set<string>> {
  const refused = await db.query<{
    stream: string;
    primary_key: string;
    begin_response: string | null;
  }>(
    `SELECT rs.stream, rs.primary_key, r.begin_response
       FROM runs r JOIN run_streams rs ON rs.run_id = r.run_id
      WHERE r.connection_id = ? AND r.state = 'ended'
        AND rs.decision = 'refused' AND rs.reason = 'full_read_required'
        AND NOT EXISTS (SELECT 1 FROM runs n JOIN run_streams ns ON ns.run_id = n.run_id
          WHERE n.connection_id = r.connection_id AND n.state = 'ended'
            AND ns.stream = rs.stream AND ns.decision IN ('publish', 'noop', 'deferred')
            AND (n.o, n.run_id) > (r.o, r.run_id))`,
    [connectionId],
  );
  const owed = new Set<string>();
  if (refused.length === 0) return owed;
  const keys = await standingKeys(db, connectionId);
  for (const { stream, primary_key, begin_response } of refused) {
    const key = keys.get(stream);
    if (key === undefined || sameKey(key, primary_key)) continue;
    const own = new Set([stream]);
    if (begin_response !== null)
      blockUpward(
        own,
        (JSON.parse(begin_response) as BeginResponse).streams.map(
          (d) => [d.name, d.stateParents ?? []] as const,
        ),
      );
    for (const name of own) owed.add(name);
  }
  return owed;
}

type Run = {
  connection_id: string;
  state: string;
  last_batch: number;
  o: number;
  generation: number | null;
  artifact_version: string;
  admitting: number;
  selected_streams: string | null;
};
const invalid = (message: string) =>
  new RunIntakeError("invalid_request", message);
const replay: BatchResponse = {
  applied: false,
  accepted: 0,
  deletesSkipped: 0,
};

// These transaction-local triggers close the gap between asynchronous checks
// and the write batch. RAISE aborts the WHOLE batch, including trigger creation.
// No schema or driver-specific transaction API is needed (SQLite 3.22).
const STOPPED = `EXISTS (SELECT 1 FROM connections c WHERE c.connection_id = NEW.connection_id
  AND (c.control_state='deleted' OR EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)))`;
const FENCED = `EXISTS (SELECT 1 FROM runs r LEFT JOIN connections c ON c.connection_id=r.connection_id
  WHERE r.run_id=NEW.run_id AND (c.connection_id IS NULL OR r.delete_connector IS NULL
    OR r.delete_epoch <> COALESCE((SELECT epoch FROM connector_delete_epochs e WHERE e.connector=r.delete_connector),0)
    OR c.control_state='deleted'
    OR EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)
    OR (r.generation IS NOT NULL AND c.generation > r.generation)
    OR EXISTS (SELECT 1 FROM run_streams rs JOIN stream_state s
      ON s.connection_id=r.connection_id AND s.stream=rs.stream
      WHERE rs.run_id=r.run_id AND s.last_delete_version > rs.delete_snapshot)))`;
/**
 * The two ways a staged row can share a record key with a different
 * primary-key hash: with a committed record, or with a row staged by any run of
 * the same connection. Each runs once per staged row inside the batch, so each
 * must be answered by an index search (`records_by_key`, `run_rows_by_key`).
 */
export const STAGED_KEY_CONFLICTS: readonly string[] = [
  `EXISTS (SELECT 1 FROM records x JOIN runs r ON r.connection_id=x.connection_id
      WHERE r.run_id=NEW.run_id AND x.stream=NEW.stream AND x.record_key=NEW.record_key AND x.pk_hash<>NEW.pk_hash)`,
  `EXISTS (SELECT 1 FROM run_rows x JOIN runs r ON r.run_id=x.run_id JOIN runs n ON n.run_id=NEW.run_id
      WHERE r.connection_id=n.connection_id AND x.stream=NEW.stream AND x.record_key=NEW.record_key AND x.pk_hash<>NEW.pk_hash)`,
];
const ROW_CHECK = `CREATE TEMP TRIGGER intake_rows_check BEFORE INSERT ON main.run_rows BEGIN
  SELECT RAISE(ABORT,'connection_stopped') WHERE ${FENCED};
  SELECT RAISE(ABORT,'key_type_conflict') WHERE NEW.pk_hash='' OR
    ${STAGED_KEY_CONFLICTS.join("\n    OR ")};
END`;
const BATCH_CHECK = `CREATE TEMP TRIGGER intake_batch_check BEFORE UPDATE OF last_batch ON main.runs BEGIN
  SELECT RAISE(ABORT,'connection_stopped') WHERE ${FENCED};
END`;

/** Begin and batch stage durable rows; end owns their merge into records. */
export function createRunIntakeStore(
  deps: LocalSyncDeps,
  systemStream?: SystemStreamDescriptor,
): RunIntakeStore {
  const trusted = systemStream ? systemStreamIdentity(systemStream) : null;
  const { db } = deps;
  const active = new Map<
    string,
    { request: string; response: BeginResponse }
  >();
  // Serialize a run's calls, not a connection's collector. Other runs can
  // collect while publish holds its connection queue slot for network I/O.
  const tails = new Map<string, Promise<unknown>>();
  function serial<T>(id: string, work: () => Promise<T>): Promise<T> {
    const next = (tails.get(id) ?? Promise.resolve())
      .catch(() => undefined)
      .then(work);
    tails.set(id, next);
    void next
      .finally(() => {
        if (tails.get(id) === next) tails.delete(id);
      })
      .catch(() => undefined);
    return next;
  }
  async function stopped(id: string): Promise<boolean> {
    return (
      (
        await db.query<{ n: number }>(
          `SELECT 1 AS n FROM connections c WHERE c.connection_id=?
      AND (c.control_state='deleted' OR EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector))`,
          [id],
        )
      ).length > 0
    );
  }
  async function discard(id: string) {
    await db.batch([
      { sql: "DELETE FROM run_rows WHERE run_id=?", params: [id] },
      {
        sql: "UPDATE run_streams SET decision='discarded',reason='fence',replace=0 WHERE run_id=?",
        params: [id],
      },
      // A fenced collector from an old lifetime must not reset the newer
      // generation's durable discovery and checkpoint state.
      {
        sql: `UPDATE connections SET checkpoint=NULL WHERE ${runOwnsConnectionState("connections")}`,
        params: [id],
      },
      {
        sql: `UPDATE stream_state SET needs_full=1,complete=0 WHERE ${runOwnsConnectionState("stream_state")}
          AND stream IN (SELECT stream FROM run_streams WHERE run_id=?)`,
        params: [id, id],
      },
      { sql: "UPDATE runs SET state='ended' WHERE run_id=?", params: [id] },
    ]);
    active.delete(id);
  }
  async function live(id: string): Promise<Run> {
    const [run] = await db.query<Run>(
      "SELECT connection_id,state,last_batch,o,generation,artifact_version,admitting,selected_streams FROM runs WHERE run_id=?",
      [id],
    );
    if (!run || run.state !== "collecting") {
      active.delete(id);
      throw new RunIntakeError("gone");
    }
    if (
      run.connection_id.startsWith("pdpp.vana-system-") &&
      run.connection_id !== trusted?.connectionId
    )
      throw invalid("reserved system run");
    if (
      (await stopped(run.connection_id)) ||
      (await checkRunFence(deps, id, "batch")).length > 0
    ) {
      await discard(id);
      throw new RunIntakeError("connection_stopped");
    }
    return run;
  }
  async function commitSourceBatch(
    connector: string | undefined,
    statements: readonly SqlStatement[],
  ): Promise<Awaited<ReturnType<typeof db.batch>>> {
    try {
      return deps.sourceAdmission && connector
        ? await deps.sourceAdmission.write({ connector }, () =>
            db.batch(statements),
          )
        : await db.batch(statements);
    } catch (error) {
      if (error instanceof SourceWriteFencedError)
        throw new RunIntakeError("connection_stopped");
      throw error;
    }
  }

  return {
    checkpoint: (connector) => readConnectionCheckpoint(deps, connector),
    begin: (runId, req, declarations) =>
      serial(runId, async () => {
        if (
          !/^[A-Za-z0-9._-]{1,128}$/.test(runId) ||
          !isPlainObject(req as unknown)
        )
          throw invalid("bad run or request");
        if (
          typeof req.connector !== "string" ||
          req.connector.includes("|") ||
          req.connector.includes(".")
        )
          throw invalid("invalid connector key");
        if (
          (isReservedSystemConnector(req.connector) ||
            systemStream !== undefined) &&
          (!systemStream ||
            req.connector !== systemStream.connector ||
            JSON.stringify(declarations) !==
              JSON.stringify(trusted!.declarations))
        )
          throw invalid("reserved system connector");
        if (typeof req.artifactDigest !== "string" || !req.artifactDigest)
          throw invalid("artifactDigest is required");
        if (
          !req.owner ||
          !/^0x[0-9a-fA-F]{40}$/.test(req.owner.address) ||
          !(req.owner.leaseId === null || typeof req.owner.leaseId === "string")
        )
          throw invalid("owner address and lease are required");
        if (req.owner.address.toLowerCase() !== deps.ownerAddress.toLowerCase())
          throw new RunIntakeError("owner_mismatch");
        for (const flag of [req.wantFull, req.connect])
          if (flag !== undefined && typeof flag !== "boolean")
            throw invalid("invalid run flag");
        if (
          req.observedAt !== undefined &&
          (!Number.isFinite(req.observedAt) || req.observedAt < 0)
        )
          throw invalid("invalid observedAt");
        if (
          req.expectedControlVersion !== undefined &&
          (!Number.isSafeInteger(req.expectedControlVersion) ||
            req.expectedControlVersion < 0)
        )
          throw invalid("invalid expectedControlVersion");
        const epochs = await captureDeleteEpochs(db);
        const beginEpoch = epochs.get(req.connector) ?? 0;
        const beginDeps = { ...deps, deleteEpochs: epochs };
        const receipt = await readBeginReceipt(db, runId, req);
        if (receipt) return receipt;
        // The first control read can be a 404, which is not clock authority.
        // Contact the successful preflight before acquiring any begin stamp.
        if (deps.stampClock.now() === null && deps.registry.refreshStampClock) {
          try {
            await deps.registry.refreshStampClock();
          } catch (error) {
            if (!(error instanceof RegistryUnavailableError)) throw error;
          }
        }
        if (declarations.connector !== req.connector)
          throw invalid("connector does not match artifact");
        const seen = new Set<string>();
        try {
          streamScope(req.connector, "", "s");
          for (const d of declarations.streams) {
            streamScope(req.connector, "", d.name);
            if (
              d.name.includes("|") ||
              seen.has(d.name) ||
              d.primaryKey.length === 0 ||
              d.primaryKey.some((k) => typeof k !== "string" || !k)
            )
              throw invalid("invalid stream declaration");
            seen.add(d.name);
          }
        } catch {
          throw invalid("invalid connector or stream declaration");
        }
        if (req.streams !== undefined && !Array.isArray(req.streams))
          throw invalid("streams must be an array");
        for (const entry of req.streams ?? []) {
          if (!isPlainObject(entry as unknown) || !seen.has(entry.name))
            throw invalid("stream is not declared");
          if (entry.fields != null || entry.resources != null)
            throw new RunIntakeError("restricted_scope_unsupported");
          if (entry.resumed !== undefined && typeof entry.resumed !== "boolean")
            throw invalid("invalid run flag");
        }
        if (
          req.selectedStreams !== undefined &&
          (!Array.isArray(req.selectedStreams) ||
            new Set(req.selectedStreams).size !== req.selectedStreams.length ||
            req.selectedStreams.some((name) => !seen.has(name)))
        )
          throw invalid("invalid selected streams");
        const id = controlScope(req.connector, "");
        const text = canonicalJson(JSON.parse(JSON.stringify(req)));
        // End is a separate owner. Reap its completed begin responses without
        // evicting live collectors (which must still replay idempotently).
        if (active.size >= 128) {
          const ids = [...active.keys()];
          for (let at = 0; at < ids.length; at += 256) {
            const page = ids.slice(at, at + 256);
            const ended = await db.query<{ run_id: string }>(
              `SELECT run_id FROM runs WHERE state='ended' AND run_id IN (${page.map(() => "?").join(",")})`,
              page,
            );
            for (const row of ended) active.delete(row.run_id);
          }
        }
        const held = active.get(runId);
        if (held) {
          await live(runId);
          if (text !== held.request) throw new RunIntakeError("run_conflict");
          return held.response;
        }
        if (
          (await db.query("SELECT 1 FROM runs WHERE run_id=?", [runId])).length
        )
          throw new RunIntakeError("gone");
        // An unfinished intent must finish before reconnect; never remove its
        // durable fence merely because a new collector asked to connect.
        if (
          (
            await db.query("SELECT 1 FROM delete_intents WHERE connector=?", [
              req.connector,
            ])
          ).length
        )
          throw new RunIntakeError("connection_stopped");
        // A device without a participation row must learn from the registry
        // whether the connection exists; the local connect shortcut cannot.
        const participates = async () =>
          !!systemStream ||
          (
            await db.query(
              "SELECT 1 FROM connection_participation WHERE connection_id=?",
              [id],
            )
          ).length > 0;
        const joinedBeforeSync = await participates();
        let synced = await collectionBasis(
          beginDeps,
          systemStream ? { ...req, connect: true } : req,
          !joinedBeforeSync || deps.stampClock.now() === null,
        );
        // Another key's control row: this owner cannot publish what a run
        // would collect. Nothing is written for it (`syncBeforeBegin`).
        if (synced.control?.kind === "foreign")
          throw new RunIntakeError("control_foreign");
        let observed: ControlState | undefined = synced.control ?? undefined;
        if (req.expectedControlVersion !== undefined) {
          if (synced.unreachable)
            throw new RunIntakeError("control_basis_unavailable");
          if (
            (synced.connection?.controlVersion ?? 0) !==
            req.expectedControlVersion
          )
            throw new RunIntakeError("control_basis_mismatch");
        }
        let admittedControlVersion = synced.connection?.controlVersion ?? 0;
        let reconnected = false;
        if (
          synced.connection?.controlState === "deleted" &&
          req.connect === true &&
          !synced.unreachable
        ) {
          const hashes = await controlHashes(
            keccakOf(deps.streamCrypto),
            await deriveKeyCheck((m) => deps.keys.namespaceHmac(m)),
          );
          const version = synced.connection.controlVersion + 1;
          const signature = await deps.signer.signAddData({
            ownerAddress: deps.ownerAddress,
            scope: id,
            dataHash: hashes.activeData,
            metadataHash: hashes.activeMetadata,
            expectedVersion: BigInt(version),
          });
          const started = nextRegistryObservation();
          try {
            const posted = await deps.registry.post({
              ownerAddress: deps.ownerAddress,
              scope: id,
              dataHash: hashes.activeData,
              metadataHash: hashes.activeMetadata,
              expectedVersion: String(version),
              signature,
            });
            if (posted.kind === "conflict")
              throw new RunIntakeError("control_basis_mismatch");
          } catch (error) {
            if (error instanceof RegistryRefusedError && error.status === 409)
              throw new RunIntakeError("control_basis_mismatch");
            throw error;
          }
          admittedControlVersion = version;
          reconnected = true;
          // The successful compare-and-set is the control observation. Reuse
          // it while applying the log; a second GET adds no admission safety.
          const active = {
            found: true,
            version,
            dataHash: hashes.activeData,
            metadataHash: hashes.activeMetadata,
            deleted: false,
          } as const;
          synced = await syncBeforeBegin(beginDeps, req.connector, {
            foreign: "report",
            committedControl:
              beginDeps.registry.recordCommittedControl?.(
                id,
                active,
                started,
              ) ?? active,
          });
          observed = synced.control ?? undefined;
          if (synced.unreachable)
            throw new RunIntakeError("control_basis_unavailable");
          if (synced.connection?.controlVersion !== admittedControlVersion)
            throw new RunIntakeError("control_basis_mismatch");
        }
        if (await stopped(id)) throw new RunIntakeError("connection_stopped");
        // The sync above may have ended this device's participation: it first
        // learned of a new lifetime of the connection. Judge it only now.
        const joined = await participates();
        // The join gate. An absent control row, read from the registry, means
        // this device creates the connection; an explicit reconnect of a
        // connection this device saw deleted starts a new lifetime it creates.
        // An active row is another device's connection: ask first.
        if (!joined) {
          // `unreachable` also covers a log apply that could not finish after
          // the control row was read: then the row is known, and decides.
          if (synced.control === null)
            throw new RunIntakeError("control_basis_unavailable");
          if (
            !reconnected &&
            synced.control?.kind === "active" &&
            req.join !== true
          )
            throw new RunIntakeError("join_required");
        }
        // The cursors of the segments just applied are the stream's entries.
        await foldAppliedCursors(
          fenceApply(deps, req.connector, beginEpoch).db,
          id,
        );
        const [cached] = await db.query<{
          checkpoint: string | null;
          needs_full: number;
        }>(
          `SELECT c.checkpoint,EXISTS(SELECT 1 FROM stream_state s WHERE s.connection_id=c.connection_id AND s.needs_full=1) AS needs_full FROM connections c WHERE c.connection_id=?`,
          [id],
        );
        // A connect of a live connection resumes from its cursors, as a
        // scheduled run does. Only a connect that starts a new lifetime of a
        // deleted connection (`reconnected`) reads it whole: its old cursors
        // belong to rows that are gone. A connector update or a changed
        // declaration resets per stream below.
        const full =
          !systemStream &&
          (asksFullRead(req) ||
            reconnected ||
            cached?.checkpoint == null ||
            cached.needs_full === 1);
        const collection = full ? "full_refresh" : "incremental";
        const stored: unknown = cached?.checkpoint
          ? JSON.parse(cached.checkpoint)
          : null;
        // A stream resumes only from a cursor of its own, on a stream this
        // connection has state for. Any other declared stream is read whole,
        // whatever the run's mode: a stream the connection holds no cursor
        // for (a host that writes one stream per run left the others alone)
        // would otherwise be read from nothing but labelled incremental, and
        // its head would never complete. A stream with a cursor keeps its
        // mode whatever its head: a retrying or not yet published run's
        // progress cursor is resumed as before.
        const resumable = new Set<string>();
        if (!full && isPlainObject(stored)) {
          const keys = await standingKeys(db, id);
          for (const stream of keys.keys())
            if (Object.hasOwn(stored, stream)) resumable.add(stream);
          // A connector that changed a stream's primary key starts it over:
          // the rows it reads cannot be matched to the old ones, so it needs
          // them all. The streams it is read through start over too, or their
          // cursors would skip the parents whose rows it needs.
          const rekeyed = new Set<string>();
          for (const d of declarations.streams) {
            const key = keys.get(d.name);
            if (
              key !== undefined &&
              !sameKey(key, JSON.stringify(d.primaryKey))
            )
              rekeyed.add(d.name);
          }
          blockUpward(
            rekeyed,
            declarations.streams.map(
              (d) => [d.name, d.stateParents ?? []] as const,
            ),
          );
          for (const stream of rekeyed) resumable.delete(stream);
        }
        const modes = new Map(
          declarations.streams.map((d) => [
            d.name,
            full || d.incremental === false || !resumable.has(d.name)
              ? ("full_refresh" as const)
              : ("incremental" as const),
          ]),
        );
        // Each stream's cursor carries the version of the connector that
        // wrote it, here or on another device. An older connector than that
        // may misread it: refused, before anything is written. A version
        // order that is unknown (either is not semver) reads the stream in full.
        if (!full) {
          const written = await db.query<{
            stream: string;
            cursor_version: string;
          }>(
            "SELECT stream, cursor_version FROM stream_state WHERE connection_id=? AND cursor_version IS NOT NULL",
            [id],
          );
          for (const { stream, cursor_version } of written) {
            if (
              modes.get(stream) !== "incremental" ||
              cursor_version === declarations.version
            )
              continue;
            const order = compareSemver(cursor_version, declarations.version);
            if (order === 1)
              throw new RunIntakeError(
                "connector_update_required",
                `stream ${stream}: its cursor was written by connector ${cursor_version}, newer than ${declarations.version}`,
              );
            if (order === null) modes.set(stream, "full_refresh");
          }
        }
        let state: JsonValue | null = stored as JsonValue | null;
        if (isPlainObject(state)) {
          state = Object.fromEntries(
            Object.entries(state).filter(
              ([name]) => modes.get(name) !== "full_refresh",
            ),
          );
          if (Object.keys(state).length === 0) state = null;
        }
        let estimate: number;
        try {
          estimate = await deps.stampClock.waitUntil();
        } catch (error) {
          if (error instanceof StampClockUnavailableError)
            throw new RunIntakeError(
              "control_basis_unavailable",
              error.message,
            );
          throw error;
        }
        const generation =
          synced.connection?.controlState === "active"
            ? synced.connection.generation
            : null;
        const keyCheck = await deriveKeyCheck((m) =>
          deps.keys.namespaceHmac(m),
        );
        const response: BeginResponse = {
          runId,
          status: "collecting",
          discardReason: null,
          stuck: false,
          binding: { keyCheck },
          start: { collection_mode: collection, state },
          streams: declarations.streams.map((d) => ({
            ...d,
            incremental: d.incremental !== false,
            mode: modes.get(d.name)!,
          })),
        };
        const insertRunAt = (at: number): SqlStatement => ({
          sql: "INSERT INTO runs(run_id,connection_id,o,generation,artifact_version,collection_mode,state,begin_control_version,begin_request,begin_response,selected_streams,delete_connector,delete_epoch) VALUES (?,?,?,?,?,?,'collecting',?,?,?,?,?,?)",
          params: [
            runId,
            id,
            Math.trunc(Math.min(req.observedAt ?? at, at)),
            generation,
            declarations.version,
            collection,
            admittedControlVersion,
            text,
            JSON.stringify(response),
            req.selectedStreams === undefined
              ? null
              : JSON.stringify(req.selectedStreams),
            req.connector,
            beginEpoch,
          ],
        });
        const statements: SqlStatement[] = [
          {
            sql: "INSERT OR IGNORE INTO connections(connection_id,connector,ns) VALUES (?,?,'')",
            params: [id, req.connector],
          },
          {
            sql: `CREATE TEMP TRIGGER intake_begin_check BEFORE INSERT ON main.runs BEGIN
              SELECT RAISE(ABORT,'connection_stopped') WHERE NEW.delete_epoch<>COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=NEW.delete_connector),0);
              SELECT RAISE(ABORT,'control_basis_mismatch') WHERE NEW.begin_control_version IS NOT NULL
                AND EXISTS (SELECT 1 FROM connections c WHERE c.connection_id=NEW.connection_id AND c.control_version<>NEW.begin_control_version);
              SELECT RAISE(ABORT,'connection_stopped') WHERE ${STOPPED}; END`,
          },
          insertRunAt(estimate),
        ];
        const runInsertIndex = statements.length - 1;
        for (const d of declarations.streams) {
          if (
            req.selectedStreams !== undefined &&
            !req.selectedStreams.includes(d.name)
          )
            continue;
          statements.push(
            {
              sql: "INSERT OR IGNORE INTO stream_state(connection_id,stream,primary_key,semantics,incremental) VALUES (?,?,?,?,?)",
              params: [
                id,
                d.name,
                JSON.stringify(d.primaryKey),
                d.semantics,
                d.incremental === false ? 0 : 1,
              ],
            },
            ...(d.keyTypes
              ? [
                  {
                    sql: "UPDATE stream_state SET key_types=? WHERE connection_id=? AND stream=?",
                    params: [JSON.stringify(d.keyTypes), id, d.name],
                  },
                ]
              : []),
            {
              sql: `INSERT INTO run_streams(run_id,stream,delete_snapshot,basis_version,basis_generation,basis_data_hash,primary_key,profile_key,profile_version,full_read,coverage_strategy,semantics)
            SELECT ?,stream,last_delete_version,CASE WHEN head_version>0 THEN head_version ELSE NULL END,CASE WHEN head_version>0 THEN head_generation ELSE ? END,head_data_hash,?,NULL,?,?,?,?
            FROM stream_state WHERE connection_id=? AND stream=?`,
              params: [
                runId,
                synced.unreachable
                  ? null
                  : (synced.connection?.generation ?? null),
                JSON.stringify(d.primaryKey),
                declarations.version,
                // A full read is what the stream's rows prove, not what the
                // run's mode asked for: a windowed read, or one resumed from
                // a cursor handed out before the run, is not one.
                modes.get(d.name) === "full_refresh" &&
                !(req.streams ?? []).some(
                  (s) =>
                    s.name === d.name &&
                    (s.time_range != null || s.resumed === true),
                )
                  ? 1
                  : 0,
                d.coverageStrategy ?? null,
                d.semantics,
                id,
                d.name,
              ],
            },
          );
        }
        if (!joined)
          statements.push({
            sql: "INSERT OR IGNORE INTO connection_participation(connection_id,joined_at) VALUES (?,?)",
            params: [id, deps.now()],
          });
        // The clock proposes the stamp; the stamps the device holds are its
        // lower bound, whatever the mode.
        const clampIndex = statements.length + 1;
        const clamp = clampRunStart(runId, estimate);
        statements.push(
          {
            sql: `CREATE TEMP TRIGGER intake_stamp_wait BEFORE UPDATE OF o ON main.runs
              WHEN NEW.o IS NULL BEGIN SELECT RAISE(ABORT,'stamp_clock_wait'); END`,
          },
          clamp,
          { sql: "DROP TRIGGER temp.intake_stamp_wait" },
        );
        if (deps.publishWhileCollecting === true) {
          // The run keeps this mode to its end. Compaction counts the new run.
          statements.push(
            {
              sql: "UPDATE runs SET admitting=1 WHERE run_id=?",
              params: [runId],
            },
            ...compactTombstones(id),
          );
        }
        statements.push({ sql: "DROP TRIGGER temp.intake_begin_check" });
        for (let attempt = 0; ; attempt++) {
          try {
            await commitSourceBatch(req.connector, statements);
            break;
          } catch (error) {
            if (String(error).includes("stamp_clock_wait")) {
              // Rollback includes all run rows and TEMP triggers. Nothing is
              // collecting yet. The same begin request/id can safely retry.
              if (attempt >= 3)
                throw new RunIntakeError(
                  "control_basis_unavailable",
                  "registry clock wait exceeded begin retries",
                );
              try {
                estimate = await deps.stampClock.waitUntil(
                  await heldRunStamp(deps, id, runId),
                );
              } catch (cause) {
                if (cause instanceof StampClockUnavailableError)
                  throw new RunIntakeError(
                    "control_basis_unavailable",
                    cause.message,
                  );
                throw cause;
              }
              statements[runInsertIndex] = insertRunAt(estimate);
              statements[clampIndex] = clampRunStart(runId, estimate);
              continue;
            }
            if (String(error).includes("control_basis_mismatch"))
              throw new RunIntakeError("control_basis_mismatch");
            if (String(error).includes("connection_stopped"))
              throw new RunIntakeError("connection_stopped");
            throw error;
          }
        }
        active.set(runId, { request: text, response });
        // The control row is the caller's to read once: a replay or a stored
        // receipt answers without it, and it is not saved with the run.
        return observed === undefined
          ? response
          : { ...response, control: observed };
      }).catch((error: unknown) => {
        if (error instanceof DeleteEpochChanged)
          throw new RunIntakeError("connection_stopped");
        throw error;
      }),
    batch: (runId, req) =>
      serial(runId, async () => {
        const run = await live(runId);
        if (
          !isPlainObject(req as unknown) ||
          !Number.isSafeInteger(req.batch) ||
          req.batch < 0 ||
          !Array.isArray(req.records)
        )
          throw invalid("batch and records are required");
        if (req.batch <= run.last_batch) return replay;
        if (req.batch !== run.last_batch + 1)
          throw new RunIntakeError(
            "batch_gap",
            "batch_gap",
            run.last_batch + 1,
          );
        const streams = new Map(
          (
            await db.query<{
              stream: string;
              primary_key: string;
              semantics: string | null;
              coverage_strategy: string | null;
            }>(
              "SELECT stream,primary_key,semantics,coverage_strategy FROM run_streams WHERE run_id=?",
              [runId],
            )
          ).map((s) => [
            s.stream,
            {
              primaryKey: JSON.parse(s.primary_key) as string[],
              semantics: s.semantics,
              singleton: s.coverage_strategy === "singleton_presence",
            },
          ]),
        );
        const selected: string[] | null =
          run.selected_streams === null
            ? null
            : JSON.parse(run.selected_streams);
        const staged = req.records.map((record) => {
          if (
            !isPlainObject(record as unknown) ||
            !streams.has(record.stream) ||
            (selected !== null && !selected.includes(record.stream)) ||
            !isPlainObject(record.data)
          )
            throw invalid("invalid record or stream");
          if (
            record.op !== undefined &&
            record.op !== "upsert" &&
            record.op !== "delete"
          )
            throw invalid("invalid record op");
          // spec-core §4 "Stream semantics", `append_only`: "Explicit
          // deletion is permitted." A delete row is accepted on either
          // semantics; append-only duplicates stay no-ops at ingest.
          const declaration = streams.get(record.stream)!;
          const primaryKey = declaration.primaryKey;
          const removed = record.op === "delete";
          const keyOnly = removed && Object.keys(record.data).length === 0;
          let data = record.data;
          if (keyOnly) {
            const key = record.key;
            const explicit = Array.isArray(key) ? key : [key];
            if (
              primaryKey.length > 1 !== Array.isArray(key) ||
              explicit.length !== primaryKey.length ||
              !explicit.every(
                (value) => typeof value === "string" && value.length > 0,
              ) ||
              !mayHaveLegacyInteger(explicit)
            ) {
              throw invalid("invalid record or primary key");
            }
            data = Object.fromEntries(
              primaryKey.map((field, index) => [field, explicit[index]]),
            );
          }
          try {
            const values = primaryKeyValues(data, primaryKey);
            const recordKey = computeRecordKeyFromData(data, primaryKey);
            if (
              record.key !== undefined &&
              !keyMatchesData(record.key, data, primaryKey)
            ) {
              throw invalid("record key does not match data");
            }
            return {
              stream: record.stream,
              removed,
              keyOnly,
              values,
              recordKey,
              data,
              primaryKey,
              hash: hashTypedKey(values),
              body: canonicalJson(data),
            };
          } catch {
            throw invalid("invalid record or primary key");
          }
        });
        // Do not let alias resolution coalesce two different typed keys in
        // the incoming batch, even if one matches a committed row.
        const inputHashes = new Map<string, string>();
        for (const { stream, recordKey, hash } of staged) {
          const address = typedKeyAddress(stream, recordKey);
          const prior = inputHashes.get(address);
          if (prior !== undefined && prior !== hash) {
            throw invalid("key_type_conflict");
          }
          inputHashes.set(address, hash);
        }
        // Resolve against committed identity or the same run only. The write
        // transaction rechecks its eligible witness and all conflicting runs.
        const witnesses = await readTypedKeyWitnesses(
          db,
          run.connection_id,
          runId,
          staged.filter(({ values }) => mayHaveLegacyInteger(values)),
        );
        const rows: SqlStatement[] = [];
        const upserts: AdmitRow[] = [];
        let accepted = 0;
        for (const row of staged) {
          const { stream, recordKey } = row;
          const current = witnesses.get(typedKeyAddress(stream, recordKey));
          let { values, hash, body } = row;
          const guarded = mayHaveLegacyInteger(values);
          let guardMode: Parameters<typeof guardRetainedTypedKey>[4] =
            "incoming";
          if (guarded && current?.hashes.size) {
            // A live row decides. A removal decides only when no row is live: a
            // key removed under both types has two, and can be saved again.
            const live = current.live.size > 0;
            const stored = live ? current.live : current.hashes;
            guardMode = live ? "live" : "retained";
            if (current.live.size > 1 || !stored.has(hash)) {
              const original = resolveLegacyIntegerKey(values, stored);
              if (!original) throw invalid("key_type_conflict");
              values = [...original];
              hash = hashTypedKey(values);
              // The saved body and tombstone tuple retain their original types.
              body = canonicalJson({
                ...row.data,
                ...Object.fromEntries(
                  row.primaryKey.map((field, index) => [field, values[index]]),
                ),
              });
            }
          } else if (row.keyOnly) {
            throw invalid("invalid record or primary key");
          }
          const stable = guarded
            ? guardRetainedTypedKey(
                run.connection_id,
                runId,
                row,
                hash,
                guardMode,
              )
            : { sql: "?", params: [hash] };
          const keyValues = canonicalJson(values as JsonValue);
          const bodySha256 = toHex(sha256(new TextEncoder().encode(body)));
          rows.push({
            sql: `INSERT OR REPLACE INTO run_rows(run_id,stream,pk_hash,record_key,body,body_sha256,op,pk_values)
          SELECT ?,?,${stable.sql},?,?,?,?,? WHERE EXISTS (SELECT 1 FROM runs WHERE run_id=? AND state='collecting' AND last_batch=?)`,
            params: [
              runId,
              stream,
              ...stable.params,
              recordKey,
              body,
              bodySha256,
              row.removed ? "delete" : "upsert",
              keyValues,
              runId,
              run.last_batch,
            ],
          });
          // Always: a replaced row fires no delete trigger, so a delete staged
          // over an upsert of the key must clear the upsert's names itself.
          rows.push(
            ...stageBlobNames(runId, stream, hash, row.removed ? null : body),
          );
          if (!row.removed)
            upserts.push({
              stream,
              pkHash: hash,
              recordKey,
              body,
              bodySha256,
            });
          accepted++;
        }
        const admitting = run.admitting === 1;
        // A stream whose connector the head refuses (version floor or key) has
        // its upserts staged, not admitted: run end refuses it the same way.
        // So has one whose key a newer connector changed, until run end knows
        // whether the run read it whole.
        const { blocked, rekeyed, facts } = admitting
          ? await connectorBlockedStreams(deps, runId, run)
          : {
              blocked: new Set<string>(),
              rekeyed: new Set<string>(),
              facts: new Map(),
            };
        // Keep the previous singleton snapshot visible until the run ends.
        const admitted = upserts.filter(
          (u) =>
            !blocked.has(u.stream) &&
            !rekeyed.has(u.stream) &&
            !streams.get(u.stream)!.singleton,
        );
        const admittedStreams = [...new Set(admitted.map((u) => u.stream))];
        const admission =
          admitting && admitted.length > 0
            ? admitUpserts({
                op: deps.newOp(),
                connectionId: run.connection_id,
                runId,
                o: run.o,
                batch: req.batch,
                rows: admitted,
                facts,
                guard: {
                  sql: "EXISTS (SELECT 1 FROM runs WHERE run_id=? AND state='collecting' AND last_batch=?)",
                  params: [runId, run.last_batch],
                },
              })
            : [];
        // A stream whose facts changed since the check is staged, not admitted:
        // run end merges it.
        const guardMarks =
          admission.length > 0
            ? guardFailureMarks(
                run.connection_id,
                runId,
                facts,
                admittedStreams,
              )
            : [];
        // The mark outlives the batch: run end reports `updateRequired` for it
        // even when another refusal (commit order) comes first there.
        const upserted = [...new Set(upserts.map((u) => u.stream))];
        const blockedStreams = upserted.filter((s) => blocked.has(s));
        const marks: SqlStatement[] = [
          ...blockedStreams.map((stream) => ({
            sql: "UPDATE run_streams SET reason='connector_update_required', unadmitted=1 WHERE run_id=? AND stream=?",
            params: [runId, stream],
          })),
          ...upserted
            .filter((s) => rekeyed.has(s))
            .map((stream) => ({
              sql: "UPDATE run_streams SET unadmitted=1 WHERE run_id=? AND stream=?",
              params: [runId, stream],
            })),
        ];
        let outcome: Awaited<ReturnType<typeof db.batch>>;
        try {
          outcome = await commitSourceBatch(
            parseScope(run.connection_id)?.connector,
            [
              { sql: ROW_CHECK },
              { sql: BATCH_CHECK },
              ...rows,
              ...admission,
              ...guardMarks,
              {
                sql: "UPDATE runs SET last_batch=? WHERE run_id=? AND state='collecting' AND last_batch=?",
                params: [req.batch, runId, run.last_batch],
              },
              ...marks,
              { sql: "DROP TRIGGER temp.intake_rows_check" },
              { sql: "DROP TRIGGER temp.intake_batch_check" },
            ],
          );
          if (
            outcome.changes[
              rows.length + admission.length + guardMarks.length + 2
            ] === 0
          ) {
            await live(runId);
            return replay;
          }
        } catch (error) {
          if (String(error).includes("key_type_conflict"))
            throw invalid("key_type_conflict");
          if (String(error).includes("connection_stopped")) {
            await discard(runId);
            throw new RunIntakeError("connection_stopped");
          }
          throw error;
        }
        if (!admitting) return { applied: true, accepted, deletesSkipped: 0 };
        const base = 2 + rows.length + ADMIT_ROW_OFFSET;
        const markBase = 2 + rows.length + admission.length;
        const notAdmitted = new Set(
          admittedStreams.filter((_, i) => outcome.changes[markBase + i] === 1),
        );
        // A row skipped for a remembered delete; rows of a stream whose facts
        // changed are counted as staged, not as skipped.
        const tombstoned = admitted.filter(
          (u, i) =>
            outcome.changes[base + i] === 0 && !notAdmitted.has(u.stream),
        ).length;
        const landed = admitted.filter(
          (_, i) => outcome.changes[base + i] !== 0,
        ).length;
        if (landed > 0) announceRecordsCommitted(deps);
        return {
          applied: true,
          accepted,
          deletesSkipped: 0,
          tombstoned,
          ...(blockedStreams.length > 0 ? { updateRequired: true } : {}),
        };
      }),
  };
}

/**
 * Whether a run asks to read its connection in full. `wantFull` says so; a
 * `connect` that leaves `wantFull` out keeps the meaning `connect` had before
 * it resumed: Account's embed writer sends exactly that for a stream RSS read
 * whole. A connect that sends `wantFull: false` (the desktop's Import)
 * resumes from the connection's cursors.
 */
function asksFullRead(request: BeginRequest): boolean {
  return (
    request.wantFull === true ||
    (request.connect === true && request.wantFull === undefined)
  );
}

/**
 * An explicit full collection needs no remote checkpoint. Its local head is
 * the immutable replacement basis; publish compares that log position and
 * control lifetime atomically. A competing commit applies the winner and
 * replans without replacing rows this collector never observed.
 * Retry admission, reconnect and repair still need an authoritative read, and
 * so does a device that has not joined the connection (`authoritative`). A
 * cold stamp clock also needs that contact; the local shortcut cannot anchor it.
 * A connect that resumes reads the registry as a scheduled run does: its
 * cursors hold only while the lifetime that wrote them is still the live one.
 */
async function collectionBasis(
  deps: LocalSyncDeps,
  request: BeginRequest,
  authoritative: boolean,
): Promise<Awaited<ReturnType<typeof syncBeforeBegin>>> {
  if (
    !authoritative &&
    request.connect === true &&
    asksFullRead(request) &&
    request.expectedControlVersion === undefined
  ) {
    const id = controlScope(request.connector, "");
    const local = await deps.queue.run(id, "end", async () => {
      const [row] = await deps.db.query<
        ConnectionRow & { partial: number } & Record<string, string | number>
      >(
        `SELECT connection_id AS connectionId, connector, ns, generation,
          control_state AS controlState, control_version AS controlVersion,
          apply_partial AS partial FROM connections WHERE connection_id=?`,
        [id],
      );
      if (
        row &&
        (row.partial ||
          (row.controlState !== "active" && row.controlState !== "absent"))
      )
        return null;
      const control: ControlState =
        row?.controlState === "active"
          ? { kind: "active", generation: row.generation }
          : { kind: "absent" };
      return new ConnectionEvidence(deps, id, id).settleWithoutRead(
        "local-intake",
        {
          connection: row ?? null,
          control,
          unreachable: false,
        },
      );
    });
    if (local) return local;
  }
  return syncBeforeBegin(deps, request.connector, { foreign: "report" });
}
