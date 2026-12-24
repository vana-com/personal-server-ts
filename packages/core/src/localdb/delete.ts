import { invalidateConnectorCompactions } from "./log-compact.js";
import { insideQueue } from "./slot.js";
import {
  bumpDeleteEpoch,
  whileDeleteAdmissionWaits,
  withDeletePublicationFence,
} from "./delete-epoch.js";
// A connection delete. One write per namespace ends the connection: its
// control row's tombstone (the fence). Readers follow the connection log, and
// the log's lifetimes end with the control row (`log-apply.ts`): a segment of
// an earlier generation holds nothing of a later one, and every log commit
// requires the control row active at its generation. So the fence is the
// whole of a delete on the registry. Nothing reads a per-stream row, and the
// gateway refuses a write to one once the log row exists; the delete writes
// none.
//
// The fences go in one batch request (delete-batch.ts), within the gateway's
// bounds. A fence the request did not store (it lost a race, or got no
// answer) is posted alone and confirmed by a read (`landFence`), as a resumed
// delete does.
import { keccakOf } from "../stream-sync/crypto-port.js";
import {
  classifyControl,
  controlHashes,
  controlScope,
  deriveKeyCheck,
  parseScope,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { RegistryRefusedError } from "../stream-sync/ports.js";
import { commitFences } from "./delete-batch.js";
import type { LocalSyncDeps } from "./deps.js";
import type { SqlStatement } from "./driver.js";
import { finalizedAtOrAbove } from "./log-erase.js";
import type { ErasureReport, TombstoneFinality } from "./log-erase.js";
import {
  blocked,
  PART_DONE,
  PART_PENDING,
  type ConnectionDeleteStatus,
  type DeleteBlockReason,
  type DeletePart,
} from "./delete-status.js";
import { retireLegacyOf, type LegacyDeletePorts } from "./legacy-delete.js";
import { KEEP_TOMBSTONE_CONFLICT, purgeConnection } from "./purge.js";
import {
  ConnectionLifetimeChanged,
  formatLifetime,
  holdsLifetime,
  parseLifetime,
} from "./delete-lifetime.js";
export {
  ConnectionLifetimeChanged,
  InvalidConnectionLifetime,
} from "./delete-lifetime.js";

/**
 * The storage part of a delete from one erasure report. `done` only on this
 * device's own evidence that every object of the deleted lifetime is gone: a
 * complete enumeration it made before erasing, and every delete acknowledged,
 * with no body piece left. Every other path says what stands in the way, and
 * a tombstone the report never mentions is not judged yet.
 */
function storagePartOf(
  report: ErasureReport,
  tombstones: ReadonlyMap<string, number>,
): DeletePart {
  if (report.unavailable) return blocked("needs_another_device");
  // A scan that could not list the deleted connections (`pending` with no
  // connection to show for it) has judged nothing: it is not "all erased".
  let part: DeletePart = report.pending ? PART_PENDING : PART_DONE;
  const worse = (next: DeletePart) => {
    if (rankOf(next) > rankOf(part)) part = next;
  };
  // A namespace a local connection holds (a reconnect, or another lifetime)
  // shares its log scope with the deleted one: nothing of it is erased, and
  // nothing shows it gone. The report lists these, and they are final until a
  // newer delete of the namespace.
  for (const ns of report.skipped)
    if (tombstones.has(ns)) worse(blocked("re_added"));
  // A namespace whose delete this device confirmed is either judged or listed
  // as skipped. One the report names neither way is not judged yet.
  const named = new Set([
    ...report.connections.map((c) => c.ns),
    ...report.skipped,
  ]);
  for (const ns of tombstones.keys()) if (!named.has(ns)) worse(PART_PENDING);
  for (const { outcome } of report.connections)
    worse(
      outcome.kind === "pending"
        ? PART_PENDING
        : outcome.kind === "stopped"
          ? outcome.why === "rolled-back"
            ? blocked("tombstone_rolled_back")
            : outcome.why === "head-unreadable"
              ? blocked("log_unreadable")
              : outcome.why === "storage-refused"
                ? blocked("storage_refused")
                : // A reconnect replaced the lifetime: its objects share the
                  // log scope with the new one and are not deleted.
                  blocked("re_added")
          : outcome.retained > 0
            ? blocked("body_pieces_retained")
            : outcome.witnessed
              ? PART_DONE
              : blocked("erased_elsewhere"),
    );
  return part;
}
const rankOf = (p: DeletePart) =>
  p.state === "blocked" ? 2 : p.state === "pending" ? 1 : 0;
/** Retry policy shared by delete resumption and failed discovery reads. */
export const RESUME_RETRY_FIRST_MS = 5_000;
export const RESUME_RETRY_MAX_MS = 5 * 60_000;
const DISCOVERY_FINALITY_CONCURRENCY = 4;

const KEEP_TOMBSTONE_SQL = `INSERT INTO delete_tombstones(connector, ns, version) VALUES (?, ?, ?)
   ${KEEP_TOMBSTONE_CONFLICT}`;
/** The stages of an erasure pass. */
interface Owed {
  readonly legacy: boolean;
  readonly storage: boolean;
}
const BOTH: Owed = { legacy: true, storage: true };
const NONE: Owed = { legacy: false, storage: false };
const isRolledBack = (o: ErasureReport["connections"][number]["outcome"]) =>
  o.kind === "stopped" && o.why === "rolled-back";

export class ConnectionStoppedError extends Error {
  constructor(readonly connector: string) {
    super(
      `connection of ${connector} is stopped: deleted, not reconnected; an explicit connect is required`,
    );
    this.name = "ConnectionStoppedError";
  }
}
export class ConnectionDeleteSuperseded extends Error {
  constructor(readonly connector: string) {
    super(`delete of ${connector} was superseded before it landed`);
    this.name = "ConnectionDeleteSuperseded";
  }
}

/** Persisted byte-for-byte in delete_intents before any registry write. */
export interface DeleteIntent {
  readonly id?: string;
  /** The control version seen by the plan, or zero for an absent row. */
  readonly pins: readonly { readonly ns: string; readonly version: number }[];
  /**
   * The delete named a lifetime: its purge reaches the connections of these
   * pins and no other, here or on resume. Absent: the connector's delete as it
   * always was, which ends every local connection of it.
   */
  readonly pinned?: true;
  /**
   * The control tombstones this delete confirmed, one per namespace. `version`
   * is the tombstone's registry version, always its pin + 1.
   */
  readonly fences?: readonly {
    readonly ns: string;
    readonly version: number;
  }[];
}
export interface PendingDelete {
  readonly connector: string;
  readonly why: string;
}
/**
 * What a delete request tells its caller. `fenced` is true when the control
 * tombstone is confirmed in the registry (or there is no control row to
 * tombstone): every other surface now sees the connection as deleted and
 * refuses its data. It is false while the registry has not confirmed it: other
 * surfaces still see the connection, and the landing goes on in the
 * background until it finishes.
 */
export interface ConnectionDeleteRequest {
  readonly deleteId: string;
  readonly fenced: boolean;
}
export interface ConnectionDeleter {
  /**
   * `lifetime` is what `readConnectionLifetime` answered when the person chose
   * to delete: the delete then ends that connection and no other. A connection
   * made since refuses it (`ConnectionLifetimeChanged`), and one this delete
   * already ended is done. Absent: the delete ends whatever is connected now.
   */
  requestConnectionDelete(
    connector: string,
    options?: { readonly lifetime?: string },
  ): Promise<ConnectionDeleteRequest>;
  /** The lifetime the connector's live control rows hold now (see `delete-lifetime.ts`). */
  readConnectionLifetime(connector: string): Promise<string>;
  resumeDeletes(): Promise<readonly PendingDelete[]>;
  /**
   * Whether a delete's intent row is still stored here: a delete that was
   * accepted and has not run to its end, `eraseLegacy` included. Reads no
   * registry and starts nothing.
   */
  deletesOwed(): Promise<boolean>;
  /**
   * What is left of the connector's delete here, in three parts
   * (`delete-status.ts`). A fact of this device's last pass, not a guess: a
   * part no pass has judged yet is `pending`.
   */
  deleteStatus(connector: string): Promise<ConnectionDeleteStatus>;
  /**
   * `deleteStatus` from what this device holds, with no read of the registry:
   * for an answer that must not wait on the network (the delete request's).
   * The verdict it reads is the one last compared with the registry, so it
   * can lag a delete another device made until `deleteStatus` is read.
   */
  deleteStatusSnapshot(connector: string): Promise<ConnectionDeleteStatus>;
  /**
   * Whether work is queued that can change a part now reading `pending`: an
   * erasure pass owed here (discovery, the start sweep, or unfinished work).
   * A delete still landing is not counted: its intent row is its queue.
   */
  erasureOwed(): boolean;
}
/**
 * The erasure of deleted connections' log objects, as the deleter drives it
 * (`log-erase.ts`). Never throws; `pending` says a later call still has work.
 */
export type EraseLogs = (
  connector: string,
  signal: AbortSignal,
  /** Namespaces of the connector whose delete has not settled here: not erased. */
  options?: {
    readonly skipNamespaces: ReadonlySet<string>;
    /** The delete's confirmed control tombstone by namespace (`LegacyMemory.tombstones`). */
    readonly tombstones: ReadonlyMap<string, number>;
  },
) => Promise<ErasureReport>;
/** One running landing: when its fences ended, and when all of it did. */
interface Landing {
  readonly fenced: Promise<boolean>;
  readonly done: Promise<void>;
}

/** `work`'s answer, or `false` once `ms` has passed (never: wait for `work`). */
function withinBudget(work: Promise<boolean>, ms?: number): Promise<boolean> {
  if (ms === undefined) return work;
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    void work
      .then(resolve, () => resolve(false))
      .finally(() => clearTimeout(timer));
  });
}

export function createConnectionDeleter(
  originalDeps: LocalSyncDeps,
  options: {
    readonly eraseLegacy?: (connector: string) => Promise<void>;
    /**
     * Physically erases the log objects of a deleted connection from storage.
     * It runs only once the delete is settled: no delete of the connector is
     * in flight (its intent is cleared), and per namespace: a namespace with
     * a local connection that is not purged is another lifetime and is never
     * erased, while the connector's other deleted namespaces are. It runs
     * after the delete, never inside it: a connection added again must not
     * wait for storage, and a failure leaves the delete done. An erasure that
     * is not finished is resumed by `resumeErasures` (the sync's retry loop),
     * and once at the first call after a start, for deletes settled before it.
     */
    readonly eraseLogs?: EraseLogs;
    /** Finality evidence for discovering deletes with no local purge or intent. */
    readonly erasureFinality?: () => TombstoneFinality | undefined;
    /**
     * The legacy stage's ports (`legacy-delete.ts`), read when a pass runs. It
     * runs in the same pass as `eraseLogs`, under the same settled-delete rule
     * and the same retry loop.
     */
    readonly legacy?: () => LegacyDeletePorts | undefined;
    /**
     * How long a request waits for the fence before it answers
     * `fenced: false`. The landing keeps going in the background and the
     * resume loop re-checks it. Each registry request uses the same deadline.
     * Production passes the loop's first resume
     * wait, so a delete that has not fenced by then is the one the loop would
     * pick up next. Absent: the request waits for the fence however long it
     * takes (tests only).
     */
    readonly fenceWaitMs?: number;
    /** Ceiling for retry backoff on a failed discovery finality read. */
    readonly discoveryRetryMaxMs?: number;
    /**
     * What the retry loop owes may have changed: a connector's erasure run is
     * over (its verdict read, and no longer in flight) or a landing ended.
     * Called with no argument on purpose: the host sets a "look again" flag
     * and reads `retryOwed()` when it decides, never a result computed
     * earlier. Per connector, not when every connector's run has ended, so
     * one waiting on storage never holds back another's retry.
     */
    readonly onRetryStateChange?: () => void;
    /**
     * @deprecated Shipped in v1.43.2. Use `onRetryStateChange`. Still called,
     * as before, when a connector's erasure run is over and its erasure is
     * still owed: the connector is queued again for the retry loop.
     */
    readonly onUnfinished?: () => void;
  } = {},
) {
  // Each registry request gets the same budget as the first resume wait.
  // A lost POST reply remains ambiguous; landFence confirms it with a fresh read.
  // Race the signal too, so a non-cooperating adapter cannot hold a flight.
  const stop = new AbortController();
  const bounded = async <T>(
    work: (signal: AbortSignal) => Promise<T>,
  ): Promise<T> => {
    const timeout = new AbortController();
    const timer =
      options.fenceWaitMs === undefined
        ? undefined
        : setTimeout(
            () => timeout.abort(new Error("registry deadline exceeded")),
            options.fenceWaitMs,
          );
    const signal = AbortSignal.any([stop.signal, timeout.signal]);
    try {
      signal.throwIfAborted();
      return await new Promise<T>((resolve, reject) => {
        const abort = () => reject(signal.reason);
        signal.addEventListener("abort", abort, { once: true });
        work(signal)
          .then(resolve, reject)
          .finally(() => signal.removeEventListener("abort", abort));
      });
    } finally {
      clearTimeout(timer);
    }
  };
  const registry = originalDeps.registry;
  const deps: LocalSyncDeps = {
    ...originalDeps,
    registry: {
      ...registry,
      ...(registry.batchPolicy && {
        batchPolicy: () => registry.batchPolicy!(),
      }),
      read: (scope) => bounded((signal) => registry.read(scope, signal)),
      post: (request) => bounded((signal) => registry.post(request, signal)),
      listControlRows: () =>
        bounded((signal) => registry.listControlRows(signal)),
      ...(registry.postBatch && {
        postBatch: (request) =>
          bounded((signal) => registry.postBatch!(request, signal)),
      }),
      ...(registry.readBatchPolicy && {
        readBatchPolicy: () =>
          bounded((signal) => registry.readBatchPolicy!(signal)),
      }),
    },
  };
  const keccak = keccakOf(deps.streamCrypto);
  const flights = new Map<string, Landing>();
  const requests = new Set<Promise<ConnectionDeleteRequest>>();
  /** Erasures running, by connector: one at a time per connector. */
  const erasures = new Map<string, Promise<void>>();
  /**
   * Connectors whose erasure is owed, with the stages a later pass must run:
   * fresh news (a delete settled) owes both, an unfinished pass owes only the
   * stage that can still make progress. What a part shows is a separate fact
   * (`judged`): a stage that ended `blocked` is not owed again.
   *
   * A part that reads `pending` always has a pass owed behind it: here while
   * the process runs, and after a restart in the start sweep, which reads the
   * tombstone rows with no verdict (`done_at`).
   */
  const erasing = new Map<string, Owed>();
  const owe = (connector: string, which: Owed = BOTH) => {
    const held = erasing.get(connector);
    erasing.set(connector, {
      legacy: which.legacy || !!held?.legacy,
      storage: which.storage || !!held?.storage,
    });
  };
  /** What the legacy stage keeps between this device's passes (`LegacyMemory`). */
  const refusals = new Map<string, Map<string, DeleteBlockReason>>();
  const erasedSlots = new Map<string, Set<string>>();
  /** The start sweep (deletes settled before this process) is still owed. */
  const owesErasure = options.eraseLogs !== undefined || !!options.legacy;
  let sweepOwed = owesErasure;
  let discovery: "unrequested" | "owed" | "idle" = "unrequested";
  const erasureOwed = () =>
    discovery === "owed" || sweepOwed || erasing.size > 0;
  const failedFinality = new Map<
    string,
    { version: number; retryAt: number; delay: number }
  >();
  const retryFirst = options.fenceWaitMs ?? RESUME_RETRY_FIRST_MS;
  const retryMax = options.discoveryRetryMaxMs ?? RESUME_RETRY_MAX_MS;
  /**
   * What the last pass here judged of each connector's delete. Dropped when a
   * newer delete's tombstone is learned (`learnTombstone`): the pass that
   * follows judges it again.
   */
  const judged = new Map<
    string,
    {
      legacy?: DeletePart;
      storage?: DeletePart;
      rolledBack?: true;
    }
  >();
  /**
   * The delete a connector's cached verdict belongs to: the control tombstone
   * each namespace's delete confirmed, by registry version. A tombstone moves
   * only forward, so a higher one is a newer delete. The stages judge against
   * these tombstones (`LegacyMemory.tombstones`), and so does the cache: a
   * verdict is kept only under the tombstones it was judged for. One notion of
   * "this delete" drives both.
   */
  const tombstones = new Map<string, Map<string, number>>();
  /** A copy: a pass judges the tombstones it started with, whatever is learned meanwhile. */
  const tombstonesOf = (connector: string): ReadonlyMap<string, number> =>
    new Map(tombstones.get(connector));
  const deleteKey = (connector: string) =>
    [...tombstonesOf(connector)]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([ns, version]) => `${ns}@${version}`)
      .join(",");
  /**
   * A delete confirmed this tombstone: a higher one than known is a newer
   * delete, and answers true. The same one again is news of nothing.
   */
  function learnTombstone(
    connector: string,
    ns: string,
    version: number,
  ): boolean {
    const held = tombstones.get(connector) ?? new Map<string, number>();
    if ((held.get(ns) ?? 0) >= version) return false;
    held.set(ns, version);
    tombstones.set(connector, held);
    // What an earlier pass judged, and what the gateway refused, say nothing
    // of a newer delete: this is the only place either is dropped.
    judged.delete(connector);
    refusals.delete(connector);
    return true;
  }
  /**
   * The tombstones the local database holds (`delete_tombstones`), learned
   * once before the first pass: what a restart finds of the deletes this
   * device confirmed. Written by the transactions that learn them (a fence
   * landing, a purge), so a restart never has to read the control head to
   * tell which delete it is erasing.
   */
  const loadTombstones = async () => {
    const rows = await deps.db.query<{
      connector: string;
      ns: string;
      version: number;
    }>("SELECT connector, ns, version FROM delete_tombstones");
    for (const row of rows)
      learnTombstone(row.connector, row.ns, Number(row.version));
  };
  let hydration: Promise<void> | null = null;
  const hydrated = () =>
    (hydration ??= loadTombstones().catch((error: unknown) => {
      hydration = null;
      throw error;
    }));
  const isFinal = (status: ConnectionDeleteStatus) =>
    [status.fence, status.legacy, status.storage].every(
      (part) => part.state === "done",
    );
  /**
   * The delete's three parts are all done: its verdict is final. It is kept
   * with the delete's identity (`done_at` on the tombstone rows, at the
   * versions this pass judged), so a restart reads it back and a newer
   * delete's tombstone, written meanwhile, is left without one.
   */
  async function recordVerdict(
    connector: string,
    status: ConnectionDeleteStatus,
  ) {
    if (
      stop.signal.aborted ||
      erasing.has(connector) ||
      flights.has(connector) ||
      !isFinal(status)
    )
      return;
    const held = tombstonesOf(connector);
    if (held.size === 0) return;
    await deps.db.batch(
      [...held].map(([ns, version]) => ({
        sql: "UPDATE delete_tombstones SET done_at = CAST(strftime('%s','now') AS INTEGER) * 1000 WHERE connector=? AND ns=? AND version=? AND done_at IS NULL",
        params: [connector, ns, version],
      })),
    );
  }
  /** The durable rows of a connector's delete: its identity and whether it finished. */
  const rowsOf = (connector: string) =>
    deps.db.query<{ ns: string; version: number; done_at: number | null }>(
      "SELECT ns, version, done_at FROM delete_tombstones WHERE connector=?",
      [connector],
    );
  /** Every row says the delete finished: all three parts were done at these versions. */
  const finishedIn = (
    rows: readonly { version: number; done_at: number | null }[],
  ) => rows.length > 0 && rows.every((row) => row.done_at !== null);
  /**
   * The control rows the plan listed, by delete id, then by scope. Only a
   * delete this process just planned has one; the landing takes it. Each
   * fence lands only over the head the listing showed at its pin.
   */
  const listings = new Map<string, Map<string, ControlRead>>();
  const hashesOf = async () =>
    controlHashes(
      keccak,
      await deriveKeyCheck((m) => deps.keys.namespaceHmac(m)),
    );
  type Hashes = Awaited<ReturnType<typeof hashesOf>>;
  const readIntent = async (
    connector: string,
  ): Promise<DeleteIntent | null> => {
    const [row] = await deps.db.query<{ delete_id: string; intent: string }>(
      "SELECT delete_id,intent FROM delete_intents WHERE connector=?",
      [connector],
    );
    if (!row) return null;
    const intent: DeleteIntent = JSON.parse(row.intent);
    if (
      !Array.isArray(intent.pins) ||
      intent.pins.some((p) => !Number.isSafeInteger(p.version) || p.version < 0)
    )
      throw new Error("invalid stored delete intent");
    for (const fence of intent.fences ?? []) {
      const pin = intent.pins.find((p) => p.ns === fence.ns);
      if (!pin || fence.version !== pin.version + 1)
        throw new Error("invalid stored delete intent");
    }
    for (const pin of intent.pins) controlScope(connector, pin.ns);
    return {
      pins: intent.pins,
      fences: intent.fences,
      ...(intent.pinned && { pinned: true as const }),
      id: row.delete_id,
    };
  };
  // Each fence the intent holds is a tombstone the delete confirmed: written
  // in the transaction that records the fence, so the two never part.
  const intentStatements = (
    connector: string,
    intent: DeleteIntent,
  ): SqlStatement[] => [
    {
      sql: "INSERT OR REPLACE INTO delete_intents(connector,delete_id,intent) VALUES (?,?,?)",
      params: [connector, intent.id!, JSON.stringify(intent)],
    },
    ...(intent.fences ?? []).map((fence) => ({
      sql: KEEP_TOMBSTONE_SQL,
      params: [connector, fence.ns, fence.version],
    })),
  ];
  const admit = async (
    connector: string,
    id: string,
    intent?: DeleteIntent,
  ) => {
    await withDeletePublicationFence(deps.db, connector, () =>
      deps.db.batch([
        bumpDeleteEpoch(connector, id),
        ...(intent ? intentStatements(connector, intent) : []),
      ]),
    );
    await invalidateConnectorCompactions(deps, connector);
  };
  const clear = (connector: string, id: string) =>
    deps.db.batch([
      {
        sql: "DELETE FROM delete_intents WHERE connector=? AND delete_id=?",
        params: [connector, id],
      },
    ]);
  /** Control heads in one listing, optionally scoped to a connector. */
  function* controlRowsOf(
    connector: string | undefined,
    entries: Awaited<ReturnType<LocalSyncDeps["registry"]["listControlRows"]>>,
    hashes: Hashes,
  ) {
    for (const entry of entries) {
      const parsed = parseScope(entry.scope);
      if (
        parsed?.kind !== "control" ||
        (connector !== undefined && parsed.connector !== connector)
      )
        continue;
      yield {
        entry,
        connector: parsed.connector,
        ns: parsed.ns,
        current: classifyControl(entry.read, hashes),
      };
    }
  }
  /**
   * The one comparison between a delete's verdict and the newest tombstone
   * this device can see. `ended` is what a registry listing shows of the
   * connector: a tombstone above the one held for its namespace is a newer
   * delete. It is written down (the same statement as a landed fence, which
   * clears the connector's verdicts), learned, and owed to both stages. Every
   * path that reads a verdict (a status, a request, an erasure pass, the
   * start sweep) calls this first, so none can answer for a delete the
   * registry has already moved past. A first tombstone is learned from a
   * local purge, a landed fence, or finalized account discovery.
   */
  async function adoptEnded(
    connector: string,
    ended: ReadonlyMap<string, number>,
    options: { readonly owe?: boolean; readonly discovered?: true } = {},
  ): Promise<boolean> {
    if (ended.size === 0) return false;
    await hydrated();
    const held = tombstones.get(connector);
    if (!held && !options.discovered) return false;
    const newer = [...ended].filter(
      ([ns, version]) => version > (held?.get(ns) ?? 0),
    );
    if (newer.length === 0) return false;
    await deps.db.batch([
      ...newer.map(([ns, version]) => ({
        sql: KEEP_TOMBSTONE_SQL,
        params: [connector, ns, version],
      })),
      {
        sql: "UPDATE delete_tombstones SET done_at = NULL WHERE connector=?",
        params: [connector],
      },
    ]);
    for (const [ns, version] of newer) learnTombstone(connector, ns, version);
    if (owesErasure && options.owe !== false) owe(connector);
    return true;
  }
  async function finalizedForDiscovery(
    finality: TombstoneFinality,
    scope: string,
    version: number,
  ): Promise<boolean> {
    const previous = failedFinality.get(scope);
    const failure = previous?.version === version ? previous : undefined;
    if (failure && deps.now() < failure.retryAt) {
      discovery = "owed";
      return false;
    }
    try {
      const result = await bounded((signal) =>
        finality.tombstoneState(scope, String(version), signal),
      );
      failedFinality.delete(scope);
      if (result.rolledBack) return false;
      if (finalizedAtOrAbove(result.finalized, version)) return true;
    } catch (error) {
      if (stop.signal.aborted) throw error;
      const delay = failure
        ? Math.min(failure.delay * 2, retryMax)
        : retryFirst;
      failedFinality.set(scope, {
        version,
        delay,
        retryAt: deps.now() + delay,
      });
    }
    discovery = "owed";
    return false;
  }

  /**
   * Refresh known deletes or discover account deletes from the same listing.
   * Discovery requires finality before admitting new work. A scoped refresh
   * preserves the local delete lifecycle, which already has a finality gate.
   */
  async function refreshTombstones(
    connectors: Iterable<string> | undefined,
    refresh: { readonly owe?: boolean } = {},
  ): Promise<ReadonlySet<string>> {
    const newer = new Set<string>();
    try {
      await hydrated();
      const finality =
        connectors === undefined ? options.erasureFinality?.() : undefined;
      const known = finality
        ? undefined
        : new Set(
            [...(connectors ?? tombstones.keys())].filter((c) =>
              tombstones.has(c),
            ),
          );
      if (known?.size === 0) return newer;
      const [hashes, entries] = await Promise.all([
        hashesOf(),
        deps.registry.listControlRows(),
      ]);
      const candidates = [];
      for (const { entry, connector, ns, current } of controlRowsOf(
        undefined,
        entries,
        hashes,
      )) {
        if (known && !known.has(connector)) continue;
        if (
          current.kind !== "deleted" ||
          current.version <= (tombstones.get(connector)?.get(ns) ?? 0)
        ) {
          if (finality) failedFinality.delete(entry.scope);
          continue;
        }
        candidates.push({
          scope: entry.scope,
          connector,
          ns,
          version: current.version,
        });
      }

      const ended = new Map<string, Map<string, number>>();
      for (
        let at = 0;
        at < candidates.length;
        at += DISCOVERY_FINALITY_CONCURRENCY
      ) {
        const batch = candidates.slice(at, at + DISCOVERY_FINALITY_CONCURRENCY);
        const finalized = finality
          ? await Promise.all(
              batch.map(({ scope, version }) =>
                finalizedForDiscovery(finality, scope, version),
              ),
            )
          : undefined;
        for (const [index, { connector, ns, version }] of batch.entries()) {
          if (finalized && !finalized[index]) continue;
          const versions = ended.get(connector) ?? new Map<string, number>();
          versions.set(ns, version);
          ended.set(connector, versions);
        }
      }
      stop.signal.throwIfAborted();
      for (const [connector, versions] of ended) {
        if (
          await adoptEnded(connector, versions, {
            ...refresh,
            ...(finality && { discovered: true }),
          })
        )
          newer.add(connector);
      }
    } catch (error) {
      if (stop.signal.aborted) return newer;
      if (connectors === undefined) discovery = "owed";
      deps.logger.warn(
        { error: error instanceof Error ? error.message : String(error) },
        "stream sync: the registry's newest delete tombstones could not be read",
      );
    }
    return newer;
  }
  /**
   * The pins, from one listing of the control rows. A listing is as fresh as a
   * read of the row, and taken after this call; the row may still move before
   * the delete writes, which a read could not prevent either. Each fence is a
   * compare-and-set on the version and the head the listing showed, so a pin
   * that went stale loses its write, and the per-row pass reads again.
   */
  async function plan(connector: string): Promise<{
    intent: DeleteIntent;
    listing: Map<string, ControlRead>;
    ended: Map<string, number>;
  }> {
    const [hashes, entries] = await Promise.all([
      hashesOf(),
      deps.registry.listControlRows(),
      // The gateway's batch bounds, beside the listing: the landing needs
      // them, and asks once per process. A failure here is the landing's to
      // report.
      deps.registry.readBatchPolicy?.().catch(() => undefined),
    ]);
    const pins: { ns: string; version: number }[] = [];
    const listing = new Map<string, ControlRead>();
    // The control rows already tombstoned, by namespace: the end of a lifetime.
    const ended = new Map<string, number>();
    for (const { entry, ns, current } of controlRowsOf(
      connector,
      entries,
      hashes,
    )) {
      listing.set(entry.scope, { ...entry.read });
      if (current.kind === "deleted") ended.set(ns, current.version);
      // A control row of another key ends the same way: its tombstone is the
      // same for every key.
      if (current.kind === "active" || current.kind === "foreign")
        pins.push({
          ns,
          version:
            current.kind === "active" ? current.generation : current.version,
        });
    }
    // A listing is the newest word on the delete: a tombstone newer than the
    // one held ends the verdict held, whoever asked.
    await adoptEnded(connector, ended);
    return { intent: { id: deps.newOp(), pins }, listing, ended };
  }
  async function readConnectionLifetime(connector: string): Promise<string> {
    stop.signal.throwIfAborted();
    controlScope(connector, "");
    const { intent } = await plan(connector);
    return formatLifetime(
      connector,
      new Map(intent.pins.map((p) => [p.ns, p.version])),
    );
  }
  function samePlan(a: DeleteIntent, b: DeleteIntent) {
    return (
      a.pins.length === b.pins.length &&
      a.pins.every((p) =>
        b.pins.some((q) => q.ns === p.ns && q.version === p.version),
      )
    );
  }
  /**
   * Re-list after any first save already in its connection slot has finished
   * or used up its delete grace period. Hold the slots through admission so a
   * new save cannot take the place of the one we waited for.
   */
  async function holdingConnections<T>(
    connector: string,
    work: (held: ReadonlySet<string>) => Promise<T>,
  ): Promise<T> {
    const ids = (
      await deps.db.query<{ connection_id: string }>(
        "SELECT connection_id FROM connections WHERE connector=? ORDER BY connection_id",
        [connector],
      )
    ).map((row) => row.connection_id);
    const hold = (i: number): Promise<T> =>
      i === ids.length
        ? work(new Set(ids))
        : deps.queue.run(ids[i]!, "purge", () => hold(i + 1));
    return hold(0);
  }
  function localNamespaces(connector: string) {
    return deps.db.query<{ ns: string; generation: number }>(
      "SELECT ns,generation FROM connections WHERE connector=?",
      [connector],
    );
  }
  async function purgeLocal(
    connector: string,
    intent: DeleteIntent,
    held: ReadonlySet<string> = new Set(),
    /** The tombstones the registry listing showed, by namespace. */
    ended: ReadonlyMap<string, number> = new Map(),
  ) {
    const connections = await deps.db.query<{
      connection_id: string;
      ns: string;
      generation: number;
      control_version: number;
    }>(
      "SELECT connection_id,ns,generation,control_version FROM connections WHERE connector=?",
      [connector],
    );
    for (const connection of connections) {
      const pin = intent.pins.find((p) => p.ns === connection.ns);
      // A delete that named a lifetime ends what its pins name, nothing else.
      if (!pin && intent.pinned) continue;
      // A fresh local connection starts at generation 1 before it has a row.
      const generation = pin && Math.max(1, pin.version);
      if (generation !== undefined && connection.generation > generation)
        continue;
      const inQueue = held.has(connection.connection_id)
        ? (work: () => Promise<void>) => work()
        : (work: () => Promise<void>) =>
            deps.queue.run(connection.connection_id, "purge", work);
      await inQueue(async () => {
        const [current] = await deps.db.query<{ generation: number }>(
          "SELECT generation FROM connections WHERE connection_id=?",
          [connection.connection_id],
        );
        if (
          generation !== undefined &&
          current &&
          current.generation > generation
        )
          return;
        const nested = insideQueue(deps, connection.connection_id);
        // The purge may run ahead of its fence. Only a tombstone the delete
        // confirmed is the delete's identity: a fence that landed, or one the
        // registry listing shows.
        const landed = pin
          ? (intent.fences ?? []).find((f) => f.ns === pin.ns)?.version
          : undefined;
        const listed = ended.get(connection.ns);
        await purgeConnection(
          nested,
          connection.connection_id,
          landed !== undefined
            ? { controlVersion: landed }
            : listed !== undefined && !pin
              ? { controlVersion: listed }
              : {
                  controlVersion: pin
                    ? pin.version + 1
                    : connection.control_version,
                  confirmed: false,
                },
        );
        await deps.db.batch([
          {
            sql: "UPDATE run_streams SET decision='discarded',reason='control_deleted',replace=0 WHERE run_id IN (SELECT run_id FROM runs WHERE connection_id=?)",
            params: [connection.connection_id],
          },
          {
            sql: "UPDATE runs SET state='ended' WHERE connection_id=?",
            params: [connection.connection_id],
          },
        ]);
      });
    }
  }
  const sign = (
    scope: string,
    dataHash: `0x${string}`,
    metadataHash: `0x${string}`,
    version: number,
  ) =>
    deps.signer.signAddData({
      ownerAddress: deps.ownerAddress,
      scope,
      dataHash,
      metadataHash,
      expectedVersion: BigInt(version),
    });
  async function signPost(
    scope: string,
    dataHash: `0x${string}`,
    metadataHash: `0x${string}`,
    version: number,
  ) {
    const signature = await sign(scope, dataHash, metadataHash, version);
    return deps.registry.post({
      ownerAddress: deps.ownerAddress,
      scope,
      dataHash,
      metadataHash,
      expectedVersion: String(version),
      signature,
    });
  }
  /**
   * Land the control tombstone of one namespace alone: the per-row pass, for
   * a fence the batch request did not store, and for a resumed delete.
   *
   * The post is a CAS at `pin + 1`, sent blind and then confirmed by a read:
   * a lost reply, a reply that never arrives, a conflict and a registry that
   * lags all end in the same read. Any control version at or above the
   * tombstone's proves it landed, whoever wrote it (it may already have been
   * followed by a reconnect), so a fence never lands twice (a retry resends the
   * same `pin + 1`, and the registry refuses it). A row of another key that
   * moved past the pin without a tombstone is another lifetime: the delete is
   * superseded.
   */
  async function landFence(
    connector: string,
    pin: { readonly ns: string; readonly version: number },
    hashes: Hashes,
  ) {
    const scope = controlScope(connector, pin.ns);
    const landed = async () => {
      const after = classifyControl(await deps.registry.read(scope), hashes);
      if (after.kind === "foreign" && after.version > pin.version)
        throw new ConnectionDeleteSuperseded(connector);
      return after.kind === "deleted"
        ? after.version >= pin.version + 1
        : after.kind === "active" && after.generation > pin.version;
    };
    try {
      await signPost(
        scope,
        hashes.tombstoneData,
        hashes.tombstoneMetadata,
        pin.version + 1,
      );
    } catch (error) {
      if (!(error instanceof RegistryRefusedError && error.status === 409)) {
        // Uncertain: the tombstone may have committed and only its reply
        // been lost. A read decides, so a registry that now refuses every
        // post but still answers reads does not hold the delete pending.
        // When the read cannot prove the fence either, the failure stands.
        if (
          await landed().catch((e: unknown) => {
            if (e instanceof ConnectionDeleteSuperseded) throw e;
            return false;
          })
        )
          return;
        throw error;
      }
    }
    if (!(await landed()))
      throw new Error("control fence pending without confirmed tombstone");
  }

  /** Wait for every promise; throw the first failure, a supersession only if nothing else failed. */
  async function settleAll(work: readonly Promise<unknown>[]) {
    const results = await Promise.allSettled(work);
    const failures = results.flatMap((r) =>
      r.status === "rejected" ? [r.reason] : [],
    );
    const real = failures.find(
      (e) => !(e instanceof ConnectionDeleteSuperseded),
    );
    if (real !== undefined) throw real;
    if (failures.length > 0) throw failures[0];
  }

  async function land(
    connector: string,
    fencesEnded: (fenced: boolean) => void,
  ) {
    const stored = await readIntent(connector);
    if (!stored) {
      fencesEnded(true);
      return;
    }
    let intent: DeleteIntent = stored;
    const hashes = await hashesOf();
    const listed = listings.get(stored.id!);
    listings.delete(stored.id!);
    let saved: Promise<unknown> = Promise.resolve();
    const persist = (change: (current: DeleteIntent) => DeleteIntent) => {
      const next = change(intent);
      intent = next;
      saved = saved.then(() =>
        deps.db.batch(intentStatements(connector, next)),
      );
      return saved;
    };
    const fenced = (ns: string) =>
      intent.fences?.some((f) => f.ns === ns) ?? false;
    const recordFence = (pin: {
      readonly ns: string;
      readonly version: number;
    }) =>
      persist((current) => ({
        ...current,
        fences: [
          ...(current.fences ?? []),
          { ns: pin.ns, version: pin.version + 1 },
        ],
      }));
    // The tombstone this delete confirmed: it is this delete's identity.
    const confirmed = (pin: {
      readonly ns: string;
      readonly version: number;
    }) => learnTombstone(connector, pin.ns, pin.version + 1);
    try {
      const unfenced = intent.pins.filter((p) => !fenced(p.ns));
      if (unfenced.length > 0) {
        // Every fence in one request (all or nothing): a compare-and-set on
        // each pin and, when the plan listed it, on the control head there.
        const rows = await Promise.all(
          unfenced.map(async (pin) => {
            const scope = controlScope(connector, pin.ns);
            const head = listed?.get(scope);
            return {
              scope,
              ...(pin.version === 0 && { expectedHeadAbsent: true }),
              ...(head?.found &&
                head.version === pin.version && {
                  expectedHeadDataHash: head.dataHash as `0x${string}`,
                }),
              dataHash: hashes.tombstoneData,
              metadataHash: hashes.tombstoneMetadata,
              expectedVersion: String(pin.version + 1),
              signature: await sign(
                scope,
                hashes.tombstoneData,
                hashes.tombstoneMetadata,
                pin.version + 1,
              ),
            };
          }),
        );
        const turns = await commitFences({
          registry: deps.registry,
          ownerAddress: deps.ownerAddress,
          rows,
        });
        for (const [i, pin] of unfenced.entries())
          if (turns[i] === "committed") {
            await recordFence(pin);
            confirmed(pin);
          }
      }
      // The per-row pass: each fence the request did not store.
      await settleAll(
        intent.pins
          .filter((p) => !fenced(p.ns))
          .map(async (pin) => {
            let fence = pin;
            if (pin.version === 0) {
              // The create-if-absent lost or its reply was lost. Only a
              // version-1 live row can be the first save we raced.
              const current = classifyControl(
                await deps.registry.read(controlScope(connector, pin.ns)),
                hashes,
              );
              if (current.kind === "absent")
                throw new Error("absent control fence not confirmed");
              const version =
                current.kind === "active"
                  ? current.generation
                  : current.kind === "deleted"
                    ? current.version - 1
                    : current.version;
              if (version > 1) throw new ConnectionDeleteSuperseded(connector);
              if (version === 1) {
                fence = { ...pin, version };
                await persist((state) => ({
                  ...state,
                  pins: state.pins.map((row) =>
                    row.ns === pin.ns ? fence : row,
                  ),
                }));
              }
              if (current.kind !== "deleted")
                await landFence(connector, fence, hashes);
            } else {
              await landFence(connector, fence, hashes);
            }
            await recordFence(fence);
            confirmed(fence);
          }),
      );
      fencesEnded(true);
      await saved;
      await purgeLocal(connector, intent);
      await options.eraseLegacy?.(connector);
      await clear(connector, intent.id!);
    } catch (error) {
      await saved.catch(() => undefined);
      if (error instanceof ConnectionDeleteSuperseded) {
        await purgeLocal(connector, intent);
        await clear(connector, intent.id!);
      }
      throw error;
    }
  }
  /**
   * The namespaces of `connector` whose delete has not settled here: a local
   * connection in them is not purged and is not one the delete ended (a
   * connection added again, or one registered after the tombstone, is another
   * lifetime). `null` while a delete of the connector is in flight: nothing of
   * it is settled. One namespace's live connection never holds back another's
   * erasure: a delete that names a lifetime leaves a local connection no pin
   * names, by design.
   *
   * A connection still `active` at a generation the held tombstone ended is
   * stale, not a re-add: its purge is only waiting for the next sync of the
   * control row (a status read or the start sweep can learn the tombstone
   * first). A reconnect registers a higher generation, and one that never
   * registered has no generation to compare: both still hold the namespace.
   */
  async function unsettledNamespaces(
    connector: string,
  ): Promise<ReadonlySet<string> | null> {
    const [intent] = await deps.db.query(
      "SELECT 1 FROM delete_intents WHERE connector=?",
      [connector],
    );
    if (intent) return null;
    const live = await deps.db.query<{
      ns: string;
      control_state: string;
      generation: number;
    }>(
      "SELECT ns, control_state, generation FROM connections WHERE connector=? AND control_state<>'deleted'",
      [connector],
    );
    const held = tombstonesOf(connector);
    return new Set(
      live
        .filter(
          (row) =>
            !(
              row.control_state === "active" &&
              Number(row.generation) <= (held.get(row.ns) ?? 0)
            ),
        )
        .map((row) => row.ns),
    );
  }
  /**
   * One erasure pass for `connector`; answers whether it is unfinished. The
   * caller has consumed the connector's queue entry: what is queued after
   * that is news from while the pass runs, and this does not touch it.
   */
  async function eraseSettled(connector: string, owed: Owed): Promise<Owed> {
    try {
      // What this device confirmed of the delete, before a restart too.
      await hydrated();
      if (stop.signal.aborted) return NONE;
    } catch (error) {
      deps.logger.warn(
        {
          connector,
          error: error instanceof Error ? error.message : String(error),
        },
        "stream sync: the confirmed delete tombstones could not be read",
      );
      return owed;
    }
    // The newest tombstone the registry shows, before anything is judged by
    // the one held: a newer delete is judged whole by this pass.
    if ((await refreshTombstones([connector], { owe: false })).size > 0)
      owed = BOTH;
    const held = tombstonesOf(connector);
    const key = deleteKey(connector);
    const judge = (part: JudgedPart) => judgeFor(connector, key, part);
    try {
      // A delete whose verdict is final has nothing left to judge: the same
      // tombstone read again (a sync cycle, a restart) changes nothing.
      if (finishedIn(await rowsOf(connector))) return NONE;
      const skipNamespaces = await unsettledNamespaces(connector);
      if (skipNamespaces === null) return NONE;
      // The legacy copy first: it needs no log port, so a device that cannot
      // erase storage still retires it. A stage that is not owed keeps what
      // its last pass judged and sends nothing.
      let left: Owed = NONE;
      if (options.legacy && owed.legacy) {
        const legacy = options.legacy();
        if (!legacy) {
          judge({ legacy: blocked("needs_another_device") });
        } else {
          let refused = refusals.get(connector);
          if (!refused) refusals.set(connector, (refused = new Map()));
          const outcome = await retireLegacyOf(
            {
              ...deps,
              memory: {
                refused,
                erased: erasedSlots,
                tombstones: held,
              },
            },
            legacy,
            connector,
            stop.signal,
          );
          judge({
            legacy: outcome.part,
            ...(outcome.rolledBack && { rolledBack: true as const }),
          });
          // Retry is decided by the part as well as by the stage's own flag:
          // a part that reads pending always has a pass queued behind it.
          left = {
            ...left,
            legacy: outcome.pending || outcome.part.state === "pending",
          };
        }
      }
      if (!options.eraseLogs || !owed.storage) return left;
      const report = await options.eraseLogs(connector, stop.signal, {
        skipNamespaces,
        tombstones: held,
      });
      const storage = storagePartOf(report, held);
      judge({ storage });
      if (report.connections.some((c) => isRolledBack(c.outcome)))
        judge({ rolledBack: true });
      // The same report drives the part and the retry.
      return {
        ...left,
        storage: report.pending || storage.state === "pending",
      };
    } catch (error) {
      // The eraser reports a failure as pending; this is its own bug or a
      // database that went away. Try again later, never fail the delete.
      deps.logger.warn(
        {
          connector,
          error: error instanceof Error ? error.message : String(error),
        },
        "stream sync: connection log erasure failed",
      );
      return owed;
    }
  }
  /**
   * The stages of the delete known now that no pass has given a verdict a
   * later pass cannot change: not judged yet, still pending, or waiting for
   * a device that can (`needs_another_device`).
   */
  function unfinishedStages(connector: string): Owed {
    const seen = judged.get(connector);
    const open = (part: DeletePart | undefined) =>
      part === undefined ||
      part.state === "pending" ||
      (part.state === "blocked" && part.reason === "needs_another_device");
    return { legacy: open(seen?.legacy), storage: open(seen?.storage) };
  }
  /**
   * Forget a storage verdict of `blocked(re_added)`: it says a local
   * connection held a namespace, and one was purged since.
   */
  function releaseReAdded(connector: string) {
    const seen = judged.get(connector);
    const storage = seen?.storage;
    if (storage?.state !== "blocked" || storage.reason !== "re_added") return;
    const { storage: _released, ...rest } = seen!;
    judged.set(connector, rest);
  }
  interface JudgedPart {
    legacy?: DeletePart;
    storage?: DeletePart;
    rolledBack?: true;
  }
  /** Keeps a verdict only if the delete it judged is still the connector's newest. */
  function judgeFor(connector: string, key: string, part: JudgedPart) {
    if (key !== deleteKey(connector)) return;
    judged.set(connector, { ...judged.get(connector), ...part });
  }
  /**
   * One erasure at a time per connector. A caller while one runs queues the
   * connector again, since what it knows (a delete settled) may be newer than
   * what the running pass read. A pass takes its queue entry when it starts,
   * so an entry present when it ends arrived during it: it runs again. An
   * entry the pass itself leaves (`pending`) waits for the retry loop.
   */
  function eraseLogsOf(connector: string): Promise<void> {
    if (!owesErasure) return Promise.resolve();
    const held = erasures.get(connector);
    if (held) {
      owe(connector);
      return held;
    }
    const run = (async () => {
      let again: boolean;
      do {
        const owed = erasing.get(connector) ?? BOTH;
        erasing.delete(connector);
        let unfinished: Owed;
        try {
          unfinished = await eraseSettled(connector, owed);
        } catch (error) {
          // The entry was taken when the pass started: a pass that threw has
          // not finished it, so it is owed again.
          owe(connector, owed);
          throw error;
        }
        again = erasing.has(connector) && !stop.signal.aborted;
        if (unfinished.legacy || unfinished.storage) owe(connector, unfinished);
      } while (again);
      // Settled for good: the delete's tombstones are not needed any more.
      try {
        await refreshTombstones([connector]);
        await recordVerdict(connector, await judgedStatus(connector));
      } catch (error) {
        deps.logger.warn(
          {
            connector,
            error: error instanceof Error ? error.message : String(error),
          },
          "stream sync: the settled delete's verdict could not be recorded",
        );
      }
    })().finally(() => {
      if (erasures.get(connector) === run) erasures.delete(connector);
      // The run is over: its verdict is read and the connector is no longer in
      // flight, so a retry that looks now finds any work left owed queued.
      options.onRetryStateChange?.();
      if (erasing.has(connector)) options.onUnfinished?.();
    });
    erasures.set(connector, run);
    // Handled where it is made: a caller that drops the run (`void`) or reads
    // it later must not leave a rejection unhandled. A caller that awaits the
    // run still sees it reject.
    run.catch(() => undefined);
    return run;
  }
  /**
   * The three parts of `connector`'s delete (`delete-status.ts`). While a
   * delete is landing, or before a pass has judged a part, that part is
   * `pending`: it is only `done` or `blocked` on a pass's word.
   */
  async function deleteStatus(
    connector: string,
  ): Promise<ConnectionDeleteStatus> {
    // A verdict speaks for the tombstone it was judged at: a newer one the
    // registry shows ends it before it is read.
    await refreshTombstones([connector]);
    return deleteStatusSnapshot(connector);
  }
  async function deleteStatusSnapshot(
    connector: string,
  ): Promise<ConnectionDeleteStatus> {
    const status = await judgedStatus(connector);
    // `done` in every part is final only once the run that judged it has
    // recorded it (`recordVerdict`), which it does before it ends. A verdict
    // already recorded stays done while a later run rechecks it.
    if (!isFinal(status) || !erasures.has(connector)) return status;
    return finishedIn(await rowsOf(connector))
      ? status
      : { fence: PART_DONE, legacy: PART_PENDING, storage: PART_PENDING };
  }
  async function judgedStatus(
    connector: string,
  ): Promise<ConnectionDeleteStatus> {
    const [open] = await deps.db.query(
      "SELECT 1 FROM delete_intents WHERE connector=?",
      [connector],
    );
    if (open)
      return {
        fence: PART_PENDING,
        legacy: PART_PENDING,
        storage: PART_PENDING,
      };
    // A verdict that is final is read from the rows that hold it, so a
    // restart, a reconnect or a sync cycle cannot turn it back into pending.
    if (finishedIn(await rowsOf(connector)))
      return { fence: PART_DONE, legacy: PART_DONE, storage: PART_DONE };
    const seen = judged.get(connector);
    // A host with no stage cannot do it: another device of the account must.
    // A stage no pass has judged is not done: `done` is only ever a pass's
    // word, from evidence it read.
    const unjudged = (can: boolean) =>
      !can ? blocked("needs_another_device") : PART_PENDING;
    return {
      fence: seen?.rolledBack ? blocked("tombstone_rolled_back") : PART_DONE,
      legacy: seen?.legacy ?? unjudged(!!options.legacy),
      storage: seen?.storage ?? unjudged(!!options.eraseLogs),
    };
  }
  function schedule(connector: string): Landing {
    const held = flights.get(connector);
    if (held) return held;
    let fencesEnded!: (fenced: boolean) => void;
    const fenced = new Promise<boolean>((resolve) => (fencesEnded = resolve));
    const done: Promise<void> = deps.queue
      .run(`delete:${connector}`, "purge", () => land(connector, fencesEnded))
      .finally(() => {
        fencesEnded(false); // a landing that failed before its fence says "not fenced"
        if (flights.get(connector) === landing) flights.delete(connector);
        options.onRetryStateChange?.();
      });
    const landing: Landing = { fenced, done };
    flights.set(connector, landing);
    // Owed from the start, so a status read between the landing's end and
    // the erasure's start does not call the connector settled.
    if (owesErasure) owe(connector);
    // A delete that settled is erased from storage, outside its own queue.
    void done.then(
      () => {
        void eraseLogsOf(connector);
      },
      () => undefined,
    );
    return landing;
  }
  async function resumeDelete(
    connector: string,
  ): Promise<PendingDelete | null> {
    if (stop.signal.aborted) return null;
    if (!(await readIntent(connector))) return null;
    if (stop.signal.aborted) return null;
    try {
      await schedule(connector).done;
      return null;
    } catch (error) {
      return { connector, why: error instanceof Error ? error.name : "Error" };
    }
  }
  /**
   * Start every landing the intent rows owe and return their results without
   * waiting for them: a landing stuck at the registry must not hold back what
   * the caller does next. Each result has a handler from the moment it is
   * made; a caller that reads it later still sees it reject.
   */
  async function startDeletes(): Promise<
    readonly Promise<PendingDelete | null>[]
  > {
    const rows = await deps.db.query<{ connector: string }>(
      "SELECT connector FROM delete_intents ORDER BY connector",
    );
    return rows.map(({ connector }) => {
      const result = resumeDelete(connector);
      result.catch(() => undefined);
      return result;
    });
  }
  async function requestConnectionDelete(
    connector: string,
    request: { readonly lifetime?: string } = {},
  ) {
    stop.signal.throwIfAborted();
    controlScope(connector, "");
    // A token this server did not write is refused before anything is planned.
    const named =
      request.lifetime === undefined
        ? null
        : parseLifetime(connector, request.lifetime);
    const intent = await deps.queue.run(
      `delete:${connector}`,
      "purge",
      async () => {
        const checkLifetime = (planned: Awaited<ReturnType<typeof plan>>) => {
          if (
            named &&
            !holdsLifetime(
              named,
              new Map(planned.intent.pins.map((p) => [p.ns, p.version])),
              planned.ended,
            )
          )
            throw new ConnectionLifetimeChanged(connector);
        };
        const decide = async (
          planned: Awaited<ReturnType<typeof plan>>,
          held: ReadonlySet<string>,
        ) => {
          checkLifetime(planned);
          const open = await readIntent(connector);
          // A token naming only ended lifetimes can resume their delete.
          // An empty token can delete a local connection before its first save.
          if (named && named.size > 0 && planned.intent.pins.length === 0) {
            await admit(connector, planned.intent.id!);
            return open &&
              open.pins.every((pin) => named.get(pin.ns) === pin.version)
              ? open
              : null;
          }
          const pins = [...planned.intent.pins];
          if (!named?.size) {
            for (const { ns, generation } of await localNamespaces(connector)) {
              if (
                generation === 1 &&
                !planned.listing.has(controlScope(connector, ns))
              )
                pins.push({ ns, version: 0 });
            }
          }
          const next = {
            ...planned.intent,
            pins,
            ...(named?.size && { pinned: true as const }),
          };
          if (open && (pins.length === 0 || samePlan(open, next))) {
            await admit(connector, next.id!);
            return open;
          }
          await admit(connector, next.id!, next);
          listings.set(next.id!, planned.listing);
          await purgeLocal(
            connector,
            next,
            held,
            planned.intent.pins.length === 0 ? planned.ended : undefined,
          );
          return next;
        };
        const planned = await plan(connector);
        checkLifetime(planned);
        return whileDeleteAdmissionWaits(deps.db, connector, async () => {
          const namespaces = await localNamespaces(connector);
          if (
            namespaces.some(
              ({ ns }) => !planned.intent.pins.some((p) => p.ns === ns),
            )
          )
            return holdingConnections(connector, async (held) =>
              decide(await plan(connector), held),
            );
          return decide(planned, new Set());
        });
      },
    );
    if (!intent) {
      // Nothing to fence: the connection was deleted already, or never saved.
      // Its delete is settled, and what an earlier delete left is erased.
      void eraseLogsOf(connector);
      return { deleteId: deps.newOp(), fenced: true };
    }
    const landing = schedule(connector);
    landing.done.catch((error) =>
      deps.logger.warn(
        {
          connector,
          reason: error instanceof Error ? error.name : "Error",
          // The cause an operator needs: a delete that stays pending blocks
          // every reconnect, and the name alone ("Error") does not say why.
          message: error instanceof Error ? error.message : String(error),
          ...(error instanceof Error && { stack: error.stack }),
        },
        "connection delete pending",
      ),
    );
    // The request waits for the fences only; the local purge runs after the
    // answer. A registry that is slower than the budget answers "not fenced
    // yet"; the landing is not cancelled and the resume loop re-checks it.
    return {
      deleteId: intent.id!,
      fenced: await withinBudget(landing.fenced, options.fenceWaitMs),
    };
  }
  /**
   * Start the owed erasures: first, once, every connector with a connection
   * deleted here (a delete settled before this process started, or adopted
   * from another device) or with an unfinished tombstone. Discover account
   * deletes on start and sync, then start queued connectors. Only
   * the connectors queued and not in flight start, and only their runs are
   * returned: a pass in flight is never joined, since a caller that joined it
   * would stay pending as long as that connector's storage does, and would
   * hold back what is queued behind it. That pass takes what arrives while it
   * runs (`again`) and tells the host when it is over (`onRetryStateChange`).
   * A run that throws queues its connector again.
   */
  async function startErasures({
    discover = true,
  }: { readonly discover?: boolean } = {}): Promise<readonly Promise<void>[]> {
    if (!owesErasure || stop.signal.aborted) return [];
    if (sweepOwed) {
      // Claimed before the reads: a purge that arrives while they run sets
      // it again, and a read that fails gives it back.
      sweepOwed = false;
      try {
        // A purge whose connector lookup failed wrote its tombstone all the
        // same: read the table again.
        await loadTombstones();
        // A final verdict is read against the registry too: another device
        // may have deleted again while this process was off.
        if (discovery !== "owed") await refreshTombstones(tombstones.keys());
        const rows = await deps.db.query<{ connector: string }>(
          "SELECT DISTINCT connector FROM connections WHERE control_state='deleted' ORDER BY connector",
        );
        for (const { connector } of rows) owe(connector);
        // A delete this device confirmed and has no final verdict for is
        // owed too, though a reconnect replaced its local connection: the
        // tombstone rows say it is unfinished, not the connection rows.
        const unfinished = await deps.db.query<{ connector: string }>(
          "SELECT DISTINCT connector FROM delete_tombstones WHERE done_at IS NULL ORDER BY connector",
        );
        for (const { connector } of unfinished) owe(connector);
      } catch (error) {
        sweepOwed = true;
        throw error;
      }
    }
    if (discover && discovery === "owed") {
      discovery = "idle";
      await refreshTombstones(undefined);
    }
    return [...erasing.keys()]
      .filter((connector) => !erasures.has(connector))
      .map((connector) => eraseLogsOf(connector));
  }
  function noteDiscoveryOwed(reason: "startup" | "sync") {
    if (!owesErasure || !options.erasureFinality) return;
    if (reason === "sync" || discovery === "unrequested") discovery = "owed";
  }
  return {
    requestConnectionDelete(
      connector: string,
      lifetime?: { readonly lifetime?: string },
    ) {
      const request = requestConnectionDelete(connector, lifetime);
      requests.add(request);
      void request.then(
        () => requests.delete(request),
        () => requests.delete(request),
      );
      return request;
    },
    readConnectionLifetime,
    async resumeDeletes() {
      await deps.resumeSourceDeletes?.();
      return (await Promise.all(await startDeletes())).filter(
        (p): p is PendingDelete => p !== null,
      );
    },
    resumeDelete,
    startDeletes,
    async deletesOwed() {
      return (
        (await deps.db.query("SELECT 1 FROM delete_intents LIMIT 1")).length > 0
      );
    },
    deleteStatus,
    deleteStatusSnapshot,
    /**
     * A connection of the connector was purged here: its erasure may be owed.
     * `tombstone` is the control tombstone that ended it (namespace and
     * registry version): the identity of the delete, which a delete of the
     * same connector later replaces. A purge that ran ahead of its fence has
     * none yet: it owes the stages with no verdict and learns nothing.
     */
    noteSettled(
      connector: string,
      tombstone?: { readonly ns: string; readonly version: number },
    ) {
      // A higher tombstone is a newer delete: both stages judge it afresh and
      // the gateway is asked again. The same one again (a sync cycle reads the
      // deleted control row every time) is news of nothing: a final verdict
      // and a terminal refusal stand, and only a stage with none is owed.
      // A purge that ran ahead of its fence names no tombstone: nothing is
      // learned, and the stages with no final verdict are owed.
      const newer = tombstone
        ? learnTombstone(connector, tombstone.ns, tombstone.version)
        : false;
      if (!owesErasure) return;
      // A connection held a namespace back and is gone: what held it back is
      // no longer true, so the same tombstone is judged again. A connection
      // that still holds it (or another that does) holds it back again.
      if (!newer) releaseReAdded(connector);
      const owed = newer ? BOTH : unfinishedStages(connector);
      if (owed.legacy || owed.storage) owe(connector, owed);
    },
    /**
     * A connection was purged and its connector is unknown: the sweep of
     * every deleted connection is owed again.
     */
    noteSweepOwed() {
      if (owesErasure) sweepOwed = true;
    },
    noteDiscoveryOwed,
    /** Whether the next pass has discovery, a local sweep, or erasure to run. */
    erasureOwed,
    /**
     * Whether the retry loop has work to come back to: a delete not landed (its
     * intent row is still there: the one durable fact, read now, that a landing
     * clears when it ends, supersession included), an erasure queued or left
     * unfinished, or the start sweep. The in-memory parts are read after the
     * database read, so the answer is one fact at the moment it returns. An
     * erasure that runs with nothing more owed is not work for a tick.
     */
    async retryOwed(): Promise<boolean> {
      const intents = await deps.db.query(
        "SELECT 1 FROM delete_intents LIMIT 1",
      );
      return intents.length > 0 || erasureOwed();
    },
    startErasures,
    /**
     * Start the owed erasures and wait for the ones started. Answers true while
     * one is still queued, so the caller retries. The answer is a fact at the
     * moment it returns: a timer is never decided from it, only from
     * `retryOwed()` when the timer is decided.
     */
    async resumeErasures(): Promise<boolean> {
      noteDiscoveryOwed("startup");
      await Promise.all(await startErasures());
      return (
        discovery === "owed" ||
        [...erasing.keys()].some((connector) => !erasures.has(connector))
      );
    },
    async close() {
      stop.abort(new Error("sync closed"));
      await Promise.allSettled([...requests]);
      await Promise.allSettled(
        [...flights.values()].map((flight) => flight.done),
      );
      // After the flights: a landing that ends starts its erasure, which the
      // abort above stops.
      await Promise.resolve();
      await Promise.allSettled([...erasures.values()]);
    },
  };
}
