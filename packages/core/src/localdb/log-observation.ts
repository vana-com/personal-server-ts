import {
  classifyControl,
  parseScope,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { preserveScratchDriver } from "./delete-epoch.js";
import {
  forwardBatchChecks,
  submitBatch,
  type BatchCheck,
  type CheckedBatch,
  type SqlDriver,
} from "./driver.js";
import {
  logObservationConflicts,
  markRegistryObservation,
  nextRegistryObservation,
  observationChangedSinceSelection,
  sameRegistryHead,
  registryObservation,
} from "../stream-sync/registry-observation.js";
import type { ConnectionQueue, LocalSyncDeps } from "./deps.js";
import { rootConnectionQueue } from "./slot.js";

// Hints and turns live in one process. The queue is owned by the open database,
// including its inline turns and the reader/writer wrappers used during apply.
interface ConnectionObservation {
  invalidatedBefore?: number;
  generation?: number;
}
const observations = new WeakMap<
  ConnectionQueue,
  Map<string, ConnectionObservation>
>();

function connectionObservation(
  deps: LocalSyncDeps,
  connectionId: string,
): ConnectionObservation {
  const queue = rootConnectionQueue(deps.queue);
  let connections = observations.get(queue);
  if (!connections) {
    connections = new Map();
    observations.set(queue, connections);
  }
  let observation = connections.get(connectionId);
  if (!observation) {
    observation = {};
    connections.set(connectionId, observation);
  }
  return observation;
}

export function invalidateLogHints(
  deps: LocalSyncDeps,
  connectionId: string,
): void {
  connectionObservation(deps, connectionId).invalidatedBefore =
    nextRegistryObservation();
}

export function knownLogGeneration(
  deps: LocalSyncDeps,
  connectionId: string,
): number | undefined {
  return connectionObservation(deps, connectionId).generation;
}

export function observeLogGeneration(
  deps: LocalSyncDeps,
  connectionId: string,
  generation: number,
  previous?: number,
): void {
  const observation = connectionObservation(deps, connectionId);
  if ((observation.generation ?? previous ?? generation) !== generation)
    invalidateLogHints(deps, connectionId);
  observation.generation = generation;
}

export function logHintIsStale(
  deps: LocalSyncDeps,
  connectionId: string,
  hint: ControlRead,
): boolean {
  const observed = registryObservation(hint);
  const boundary =
    connectionObservation(deps, connectionId).invalidatedBefore ?? 0;
  return (
    observed === undefined ||
    observed.started < boundary ||
    logObservationConflicts(hint)
  );
}

/** Called under the connection turn, including for ordinary non-admitted reads. */
export async function readCurrentLog(
  deps: LocalSyncDeps,
  connectionId: string,
  scope: string,
  hint?: ControlRead,
): Promise<ControlRead> {
  if (hint) {
    const received = observedRegistryHint(deps, scope, hint);
    if (!logHintIsStale(deps, connectionId, received)) return received;
  }
  const started = nextRegistryObservation();
  const read = await deps.registry.read(scope);
  const received = registryObservation(read)
    ? read
    : markRegistryObservation({ ...read }, started);
  checkObservation(deps, scope, received);
  if (
    started < (connectionObservation(deps, connectionId).invalidatedBefore ?? 0)
  )
    throw new LogObservationChanged();
  return received;
}

export class LogObservationChanged extends Error {
  constructor() {
    super("Registry log or control changed before apply could land");
  }
}

/** A point response can arrive last even when it sampled the older head. */
function checkObservation(
  deps: LocalSyncDeps,
  scope: string,
  read: ControlRead,
): void {
  const latest = deps.registry.observedHead?.(scope);
  const basis = registryObservation(read);
  if (
    logObservationConflicts(read) ||
    (basis && observationChangedSinceSelection(read, basis.received)) ||
    (latest &&
      !sameRegistryHead(latest, read) &&
      (!basis || (registryObservation(latest)?.received ?? 0) > basis.started))
  )
    throw new LogObservationChanged();
}

/** Recover the original observation of a copied reply only when the adapter
 * can attest to the same received head. Unknown hints are read again. */
export function observedRegistryHint(
  deps: LocalSyncDeps,
  scope: string,
  hint: ControlRead,
): ControlRead {
  const receipt = registryObservation(hint);
  if (receipt?.scope && receipt.scope !== scope) {
    const fact =
      parseScope(scope)?.kind === "control" ? "control row" : "log segment";
    throw new Error(
      `invalid ${fact}: registry receipt belongs to a different scope`,
    );
  }
  if (receipt) return hint;
  const current = deps.registry.observedHead?.(scope);
  return current && sameRegistryHead(current, hint) ? current : hint;
}

/** Retry only an inconclusive observation, once, while the caller retains its turn. */
export async function retryRegistryEvidence<T>(
  attempt: (fresh: boolean) => Promise<T>,
): Promise<T> {
  try {
    return await attempt(false);
  } catch (error) {
    if (!(error instanceof LogObservationChanged)) throw error;
    return attempt(true);
  }
}

const validation = Symbol("registry evidence");
export type ValidatedOutcome<T extends object> = T & {
  readonly [validation]: OutcomeValidation;
};

class OutcomeValidation {
  private constructor(private readonly check: () => void) {}

  static settle<T extends object>(
    evidence: ConnectionEvidence,
    outcome: T,
  ): ValidatedOutcome<T> {
    const check = evidence.checkpoint();
    check();
    return Object.defineProperty(outcome, validation, {
      value: new OutcomeValidation(check),
    }) as ValidatedOutcome<T>;
  }

  static current(outcomes: readonly ValidatedOutcome<object>[]): boolean {
    try {
      for (const outcome of outcomes) outcome[validation].check();
      return true;
    } catch (error) {
      if (!(error instanceof LogObservationChanged)) throw error;
      return false;
    }
  }
}

export const outcomesAreCurrent = OutcomeValidation.current;

/** The evidence owned by one connection attempt. Reads bind facts to the
 * attempt. The same validation governs SQL submission, confirmation and
 * terminal results, including a result that takes no write. */
export class ConnectionEvidence {
  readonly #reads = new Map<string, ControlRead>();
  #boundary: number | undefined;
  #controlAt?: () => void;

  constructor(
    private readonly deps: LocalSyncDeps,
    private readonly id: string,
  ) {
    this.#boundary = connectionObservation(deps, id).invalidatedBefore;
  }

  // A lifetime change established by this attempt does not invalidate the
  // control observation authorizing the change. Speculative log reads still
  // have to pass the new lifetime boundary before they can be selected.
  continueInLifetime(): void {
    this.#boundary = connectionObservation(
      this.deps,
      this.id,
    ).invalidatedBefore;
  }

  async control(hint?: ControlRead): Promise<ControlRead> {
    return this.record(
      this.id,
      hint ?? (await this.deps.registry.read(this.id)),
    );
  }

  log(scope: string, read: ControlRead): ControlRead {
    return this.record(scope, read);
  }

  private record(scope: string, read: ControlRead): ControlRead {
    let recorded = observedRegistryHint(this.deps, scope, read);
    if (scope === this.id && !registryObservation(recorded) && read.found) {
      const earlier = this.deps.registry.observedHead?.(scope);
      if (!earlier?.found || earlier.version < read.version)
        recorded = markRegistryObservation(
          { ...read },
          nextRegistryObservation(),
        );
    }
    this.#reads.set(scope, recorded);
    return recorded;
  }

  /** Some log-only plans already have an installed generation. They must
   * still reject a received retirement of that generation. */
  requireActiveControl(generation: number, hashes: LogControlHashes): void {
    if (this.#reads.has(this.id)) return;
    const picked = nextRegistryObservation();
    this.#controlAt = () => {
      const head = this.deps.registry.observedHead?.(this.id);
      if (!head || (registryObservation(head)?.received ?? 0) < picked) return;
      checkObservation(this.deps, this.id, head);
      const control = classifyControl(head, hashes);
      if (control.kind !== "active" || control.generation !== generation)
        throw new LogObservationChanged();
    };
  }

  checkpoint(): () => void {
    const reads = [...this.#reads];
    const boundary = this.#boundary;
    const control = this.#controlAt;
    return () => {
      if (
        connectionObservation(this.deps, this.id).invalidatedBefore !== boundary
      )
        throw new LogObservationChanged();
      for (const [scope, read] of reads)
        checkObservation(this.deps, scope, read);
      control?.();
    };
  }

  settle<const T extends object>(outcome: T): ValidatedOutcome<T> {
    return OutcomeValidation.settle(this, outcome);
  }

  batchCheck(): BatchCheck {
    const check = this.checkpoint();
    return Object.assign(check, { afterCommit: check });
  }

  writer(db: SqlDriver): SqlDriver {
    const dispatch: CheckedBatch = (statements, outer) => {
      const evidence = this.batchCheck();
      if (!outer) return submitBatch(db, statements, evidence);
      return submitBatch(
        db,
        statements,
        Object.assign(
          () => {
            outer();
            evidence();
          },
          {
            afterCommit: () => {
              outer.afterCommit?.();
              evidence.afterCommit?.();
            },
          },
        ),
      );
    };
    const guarded = new Proxy(db, {
      get(target, property) {
        if (property === "batch") return dispatch;
        const value = Reflect.get(target, property) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    preserveScratchDriver(guarded, db);
    return forwardBatchChecks(guarded, dispatch);
  }
}

type LogControlHashes = Parameters<typeof classifyControl>[1];
