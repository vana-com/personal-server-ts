import { intakeConnection } from "./log-cutover.js";
import { isRetired } from "./log-cutover-state.js";
import {
  ConnectionEvidence,
  knownLogGeneration,
  observeLogGeneration,
  retryRegistryEvidence,
  type ValidatedOutcome,
} from "./log-observation.js";
import {
  classifyControl,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  parseScope,
  type ControlRead,
  type ControlHashes,
  type ControlState,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { streamSyncHashes } from "../stream-sync/crypto.js";
import {
  RegistryUnavailableBeforeWriteError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";
import { applyConnection } from "./apply.js";
import type { ConnectionRow, LocalSyncDeps } from "./deps.js";
import { installControl } from "./lifetime.js";
import { purgeConnection } from "./purge.js";
import {
  shareBackgroundWaitBudget,
  startBackgroundPhase,
} from "./save-work-admission.js";
import { insideQueue } from "./slot.js";
import { captureDeleteEpochs, fenceApply } from "./delete-epoch.js";
import { submitBatch } from "./driver.js";
import { UpdateRequiredError } from "./update-required.js";

// A connection id is its canonical control scope: pdpp.<connector>~<ns>.
function connectionId(connector: string, ns: string): string {
  return controlScope(connector, ns);
}

const SELECT_CONNECTIONS = `SELECT connection_id AS connectionId, connector, ns,
  generation, control_state AS controlState, control_version AS controlVersion
  FROM connections`;
const HAS_STREAMS = `EXISTS (SELECT 1 FROM stream_state s WHERE s.connection_id = connections.connection_id)`;

type SqlConnection = ConnectionRow & Record<string, string | number>;

async function cachedConnection(deps: LocalSyncDeps, id: string) {
  const [row] = await deps.db.query<SqlConnection>(
    `${SELECT_CONNECTIONS} WHERE connection_id = ?`,
    [id],
  );
  return row ?? null;
}

async function hashes(deps: LocalSyncDeps): Promise<ControlHashes> {
  const keyCheck = await deriveKeyCheck((message) =>
    deps.keys.namespaceHmac(message),
  );
  return controlHashes(streamSyncHashes.keccak256, keyCheck);
}

export async function saveControl(
  deps: LocalSyncDeps,
  connector: string,
  ns: string,
  read: ControlRead,
  control: ControlHashes,
  evidence = new ConnectionEvidence(
    deps,
    connectionId(connector, ns),
    controlScope(connector, ns),
  ),
  purge: "always" | "when-held" = "when-held",
): Promise<ValidatedOutcome<ConnectionRow>> {
  const id = connectionId(connector, ns);
  if (await isRetired(deps.db, id)) {
    return evidence.settleWithoutRead("retired-connection", {
      ...(await cachedConnection(deps, id))!,
      controlState: "foreign" as const,
    });
  }
  read = await evidence.control(read);
  const state = classifyControl(read, control);
  const version = read.found ? read.version : 0;
  const generation = state.kind === "active" ? state.generation : 1;
  // A fresh process still needs the stored generation on the first reconnect
  // it sees. Later control installs reuse the generation kept with the turn.
  const previous =
    generation > 1
      ? (knownLogGeneration(deps, id) ??
        (await cachedConnection(deps, id))?.generation)
      : undefined;
  const writer = deps.deleteEpochs
    ? fenceApply(deps, connector, deps.deleteEpochs.get(connector) ?? 0)
    : deps;
  const install = [
    {
      sql: `INSERT OR IGNORE INTO connections
        (connection_id, connector, ns, generation, control_state, control_version)
        VALUES (?, ?, ?, ?, ?, ?)`,
      params: [id, connector, ns, generation, state.kind, version],
    },
    ...installControl(id, state, version),
  ];
  const retiring =
    state.kind === "deleted" ? await cachedConnection(deps, id) : null;
  if (retiring && retiring.controlVersion > version)
    return evidence.settle(retiring);
  if (
    state.kind === "deleted" &&
    (purge === "always" || (await hasPurgeableRows(deps, id)))
  ) {
    await purgeConnection(
      deps,
      id,
      { controlVersion: state.version },
      evidence,
      install,
    );
  } else {
    // An absent row installs at most a local placeholder. It carries no
    // materialized state or remote cursor to roll back.
    await submitBatch(
      writer.db,
      install,
      state.kind === "absent" ? evidence.checkpoint() : evidence.batchCheck(),
    );
  }
  const saved = (await cachedConnection(deps, id))!;
  if (saved.controlState === "active")
    observeLogGeneration(deps, id, saved.generation, previous);
  evidence.continueInLifetime();
  return evidence.settle(saved);
}

async function partiallyApplied(deps: LocalSyncDeps, id: string) {
  const rows = await deps.db.query(
    "SELECT 1 FROM connections WHERE connection_id = ? AND apply_partial = 1",
    [id],
  );
  return rows.length > 0;
}

async function hasPurgeableRows(
  deps: LocalSyncDeps,
  id: string,
): Promise<boolean> {
  const present = await deps.db.query<{ present: number }>(
    `SELECT 1 AS present
      WHERE EXISTS (SELECT 1 FROM records WHERE connection_id = ?)
      OR EXISTS (SELECT 1 FROM run_rows rr JOIN runs r ON r.run_id = rr.run_id
                 WHERE r.connection_id = ?)
      OR EXISTS (SELECT 1 FROM blob_refs WHERE connection_id = ?)
      OR EXISTS (SELECT 1 FROM connections
                 WHERE connection_id = ? AND checkpoint IS NOT NULL)
      OR EXISTS (SELECT 1 FROM connection_participation WHERE connection_id = ?)`,
    Array(5).fill(id),
  );
  return present.length > 0;
}

/** Rows of one owner listing (`StreamSyncRegistry.listOwnerRows`). */
export type OwnerRows = readonly {
  readonly scope: string;
  readonly read: ControlRead;
}[];

/**
 * C.0 step 1: list the registry's control rows and upsert one `connections`
 * row per control scope (classification is `classifyControl`). A deleted
 * control row whose connection still has rows, a checkpoint or this device's
 * participation row runs the local purge (F.5).
 * Every connection is tried: one whose save or purge fails does not stop the
 * others. With `failures`, each failure is recorded there against its own
 * connection and the call returns; without it, the first failure is thrown
 * once every connection was tried.
 * Returns the connections now known. Spec: C.0.
 */
export async function bootstrapConnections(
  deps: LocalSyncDeps,
  /** The owner's rows, when the caller already listed them (`listOwnerRows`). */
  listed?: OwnerRows,
  /** Receives the failure of each connection whose save or purge threw. */
  failures?: Map<string, unknown>,
): Promise<readonly ConnectionRow[]> {
  const planned = {
    ...deps,
    deleteEpochs: deps.deleteEpochs ?? (await captureDeleteEpochs(deps.db)),
  };
  const control = await hashes(planned);
  const rows = listed ?? (await planned.registry.listControlRows());
  const failed = failures ?? new Map<string, unknown>();
  const admit = shareBackgroundWaitBudget(deps.admitBackgroundPhase);
  const controls = rows.flatMap(({ scope, read }) => {
    const parsed = parseScope(scope);
    if (parsed?.kind !== "control") return [];
    let tombstone = false;
    if (admit) {
      try {
        tombstone = classifyControl(read, control).kind === "deleted";
      } catch {
        // Leave malformed controls to the per-connection failure path below.
      }
    }
    return [{ parsed, read, tombstone }];
  });
  // Recover received deletes before any ordinary control can wait for a save.
  const ordered = admit
    ? [
        ...controls.filter((row) => row.tombstone),
        ...controls.filter((row) => !row.tombstone),
      ]
    : controls;
  for (const { parsed, read, tombstone } of ordered) {
    const id = connectionId(parsed.connector, parsed.ns);
    if (await isRetired(deps.db, id)) continue;
    try {
      await startBackgroundPhase(tombstone ? undefined : admit, () =>
        deps.queue.run(id, "end", async () => {
          const locked = insideQueue(planned, id);
          if (
            (
              await deps.db.query(
                "SELECT 1 FROM delete_intents WHERE connector=?",
                [parsed.connector],
              )
            ).length
          )
            return;
          return retryRegistryEvidence(async (fresh) => {
            const evidence = new ConnectionEvidence(locked, id, id);
            return saveControl(
              locked,
              parsed.connector,
              parsed.ns,
              await evidence.control(fresh ? undefined : read),
              control,
              evidence,
            );
          });
        }),
      );
    } catch (cause) {
      failed.set(id, cause);
    }
  }
  if (!failures && failed.size > 0) throw failed.values().next().value;
  return deps.db.query<SqlConnection>(
    `${SELECT_CONNECTIONS} ORDER BY connection_id`,
  );
}

/**
 * The connections this device already knows to be active, from its own table.
 * Reads nothing from the registry: a host that wants to publish before it
 * learns anything uses it to name what to publish.
 */
export async function knownActiveConnections(
  deps: LocalSyncDeps,
): Promise<readonly ConnectionRow[]> {
  return deps.db.query<SqlConnection>(
    `${SELECT_CONNECTIONS} WHERE control_state = 'active' ORDER BY connection_id`,
  );
}

/**
 * A connection this device has only ever seen absent, at its first generation,
 * and that holds streams: the first save of a new connection. Its control row
 * is the one the first publish creates, so the registry has nothing for the
 * publish to wait for. Reads nothing from the registry.
 */
export async function newConnectionsWithStreams(
  deps: LocalSyncDeps,
): Promise<readonly ConnectionRow[]> {
  return deps.db.query<SqlConnection>(
    `${SELECT_CONNECTIONS} WHERE control_state = 'absent' AND generation = 1
       AND ${HAS_STREAMS}
     ORDER BY connection_id`,
  );
}

/** Every connection that holds streams, whatever its control state. */
export async function connectionsWithStreams(
  deps: LocalSyncDeps,
): Promise<readonly ConnectionRow[]> {
  return deps.db.query<SqlConnection>(
    `${SELECT_CONNECTIONS} WHERE ${HAS_STREAMS} ORDER BY connection_id`,
  );
}

/**
 * C.0 step 2, inside the connection queue and before any row is staged:
 * read the control row, then apply the connection's log up to the position
 * the registry holds. `unreachable` = the registry did not answer (C.0
 * step 3); a caller with no connection stages `generation_unbound`.
 *
 * `control` is the control row as the registry answered, classified for this
 * owner's key (`null` when the registry did not answer). A row under another
 * key (`foreign`) is saved like any other, which later fences (a legacy
 * import, a seed) read; `foreign: "report"` returns it and writes nothing,
 * for a caller that refuses the connection before any local write (`begin`).
 */
export async function syncBeforeBegin(
  deps: LocalSyncDeps,
  connector: string,
  options: {
    readonly foreign?: "save" | "report";
    /** A successful reconnect write, used instead of reading control again. */
    readonly committedControl?: ControlRead;
  } = {},
): Promise<
  ValidatedOutcome<{
    readonly connection: ConnectionRow | null;
    readonly control: ControlState | null;
    readonly unreachable: boolean;
  }>
> {
  // The pinned intake contract has no account identity (R23).
  const id = await intakeConnection(deps, connector);
  const parsed = parseScope(id);
  if (parsed?.kind !== "control") throw new Error("Invalid intake scope");
  const { ns } = parsed;
  const planned = {
    ...deps,
    deleteEpochs: deps.deleteEpochs ?? (await captureDeleteEpochs(deps.db)),
  };
  return deps.queue.run(id, "end", async () => {
    const locked = insideQueue(planned, id);
    const control = await hashes(locked);
    return retryRegistryEvidence(async (fresh) => {
      const evidence = new ConnectionEvidence(locked, id, id);
      let read: ControlRead;
      try {
        read = await evidence.control(
          fresh ? undefined : options.committedControl,
        );
      } catch (error) {
        // Only an unreachable registry goes on offline. A refusal (403), an
        // unreadable answer or a control row of the wrong shape is not "offline".
        if (!(error instanceof RegistryUnavailableError)) throw error;
        // An earlier apply left this connection half applied. Going on offline
        // would start a run on it, with no way to learn what it lacks.
        if (await partiallyApplied(locked, id)) throw error;
        return evidence.settleWithoutRead("offline-intake", {
          connection: await cachedConnection(locked, id),
          control: null,
          unreachable: true,
        });
      }
      const state = classifyControl(read, control);
      if (state.kind === "foreign" && options.foreign === "report")
        return evidence.settle({
          connection: await cachedConnection(locked, id),
          control: state,
          unreachable: false,
        });
      const connection = await saveControl(
        locked,
        connector,
        ns,
        read,
        control,
        evidence,
      );
      if (connection.controlState === "active") {
        try {
          // Reuse this call's control observation; apply still reads the log.
          // Only an unreachable registry that apply met before its
          // first local write, with no earlier apply left half done, goes on
          // offline: nothing new was learned and nothing changed. Apply has no
          // rollback, so an unavailable error after a write rejects, as do
          // integrity, key and database failures.
          // This connection operation owns the one fresh retry.
          await applyConnection(locked, id, undefined, read, { retry: false });
        } catch (error) {
          // A log this build cannot read stops this connection's apply, not the
          // join: the cycle's pass for the connection applies again and reports
          // `update_required` for it (`syncConnection`).
          if (error instanceof UpdateRequiredError)
            return evidence.settle({
              connection: await cachedConnection(locked, id),
              control: state,
              unreachable: false,
            });
          if (!(error instanceof RegistryUnavailableBeforeWriteError))
            throw error;
          return evidence.settle({
            connection: await cachedConnection(locked, id),
            control: state,
            unreachable: true,
          });
        }
      }
      evidence.continueInLifetime();
      return evidence.settle({
        connection: await cachedConnection(locked, id),
        control: state,
        unreachable: false,
      });
    });
  });
}
