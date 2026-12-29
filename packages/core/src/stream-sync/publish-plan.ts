/**
 * The writer's publish plan: for one stream, what each retained run will do to
 * the head, decided by the same step the writer executes when it publishes.
 *
 * The plan is a pure function of the stream's current head, the stream's
 * floor (the highest connector version that registered on it and the newest
 * commit), and the retained runs in commit order. The writer applies it one
 * step at a time against the head it reads from the registry
 * (`planStreamStep`); a reader asks for the whole plan from the head it has
 * imported (`planStream`) and shows what the plan publishes. Neither re-derives
 * the other's decision.
 *
 * Policies the step enforces:
 *
 * - **Version floor.** A run from a connector older than every version that
 *   registered on the stream is refused, whatever it changes (rows, key or
 *   profile, or nothing), and so is a changed primary key from a connector
 *   that is not newer than the head's. The floor never goes down, and the
 *   published profile never goes back.
 * - **Changed primary key.** Rows under the old key cannot be matched to rows
 *   under the new one, so the stream has to start over. A stream that was
 *   never published does, from a run that read it whole. A published one does
 *   not: every device checks each record against the stream's one current key,
 *   and a single record still under the old key (from a device with the older
 *   connector, or saved before the update) makes the connection unreadable for
 *   all of them. The run is refused (`key_changed`) and the old rows stay.
 * - **Commit order.** Runs commit in (observedAt, runId) order. A run older
 *   than the newest commit on the stream never commits; an unresolved run
 *   holds back every later run of the stream.
 * - **Re-projection.** A step that changes the primary key or the projector
 *   profile publishes, even when no row changes (`isNoop` with `next`).
 */

import {
  writerCompatibility,
  type HeadProfile,
  type VersionOrder,
} from "@opendatalabs/personal-server-ts-stream-sync";

/** Compare connector versions as dotted numbers (§2.5 compatible writer). */
export function compareConnectorVersions(a: string, b: string): VersionOrder {
  const pa = a
    .split(/[^0-9]+/)
    .filter(Boolean)
    .map(Number);
  const pb = b
    .split(/[^0-9]+/)
    .filter(Boolean)
    .map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x > y ? "higher" : "lower";
  }
  return "equal";
}

function higherVersion(a: string | null, b: string | null): string | null {
  if (a === null) return b;
  if (b === null) return a;
  return compareConnectorVersions(b, a) === "higher" ? b : a;
}

/** What the plan reads of a head. */
export interface PlanHead {
  /** null only in a prediction: a first run whose generation admission has not bound yet. */
  readonly generation: number | null;
  readonly primaryKey: readonly string[];
  readonly profile: HeadProfile;
  readonly complete: boolean;
}

/** The order commits follow on a stream. */
export interface CommitStamp {
  readonly observedAt: number;
  readonly runId: string;
}

export function stampBefore(a: CommitStamp, b: CommitStamp): boolean {
  return a.observedAt !== b.observedAt
    ? a.observedAt < b.observedAt
    : a.runId < b.runId;
}

/** What a stream remembers across publications on this writer. */
export interface StreamFloor {
  /** The highest connector version that registered on the stream; null = none. */
  readonly version: string | null;
  /** The newest run committed (or recorded as a no-op) on the stream. */
  readonly committed: CommitStamp | null;
}

/**
 * The seed of one run's stream (§2.9): none, merged into this publish, or not
 * decided yet (the run is not admitted, so its target generation is unknown).
 */
export type PlanSeed = "none" | "merged" | "unresolved";

/** A step the writer already executed for this run's stream. */
export interface ExecutedStep {
  readonly kind: "publish" | "noop";
  readonly head: PlanHead;
  /** The head's earlier rows are not in the result. */
  readonly replacesBase: boolean;
}

/** What the writer knows of one retained run's stream. */
export interface PlanRun extends CommitStamp {
  /** The run's target generation; null while it is not bound. */
  readonly generation: number | null;
  readonly primaryKey: readonly string[];
  readonly profile: HeadProfile;
  /** The run read the stream whole (`full` or a non-incremental stream). */
  readonly full: boolean;
  /** The run resumed from another namespace's checkpoint (§2.12). */
  readonly foreignCheckpoint: boolean;
  /** The run holds no intake record for the stream (exact). */
  readonly empty: boolean;
  readonly seed: PlanSeed;
  /**
   * The person deleted a record (`owner-delete.ts`). It names a key and carries
   * no projection of a connector, so no connector version refuses it, and it
   * leaves the head's key and profile as they are.
   */
  readonly ownerDelete?: boolean;
  /** Present once the writer committed or recorded a no-op for this stream. */
  readonly executed?: ExecutedStep;
  /** The writer persisted a signed request and has not recorded the registry's answer. */
  readonly inFlight?: boolean;
}

export type RefusedReason =
  /** The run's connector is too old for what the stream holds. */
  | "connector_update_required"
  /** A newer connector changed the primary key, and the stream cannot start over. */
  | "key_changed"
  | "out_of_order";

export type DeferredReason =
  /** The run is not admitted yet, so whether a seed merges is not known. */
  | "seed_unresolved"
  /** The run has no target generation yet. */
  | "generation_unbound"
  /** The stream holds a newer generation than the run's target. */
  | "stale_generation"
  /** An earlier run of the stream is not resolved; commits stay in order. */
  | "earlier_run_pending"
  /**
   * The writer sent a signed request for this run, or a later run, and the
   * registry's answer is not recorded. The request may have committed: until
   * it is reconciled, no run it would supersede or reorder has a known fate.
   */
  | "publication_in_flight";

export type StepDecision =
  /** The writer publishes `head`; the parts may turn out unchanged, then it records a no-op of the same head. */
  | {
      readonly kind: "publish";
      readonly head: PlanHead;
      readonly replacesBase: boolean;
      readonly seed: boolean;
      readonly floor: string;
    }
  /** Nothing changes: the head stays as it is. */
  | { readonly kind: "noop"; readonly head: PlanHead; readonly floor: string }
  | { readonly kind: "refused"; readonly reason: RefusedReason }
  | { readonly kind: "deferred"; readonly reason: DeferredReason };

export interface PlanState {
  /** The head the step meets; null when the stream has none. */
  readonly head: PlanHead | null;
  readonly floor: StreamFloor;
  /** No row of `head` was sent, or can be: a whole read may start it over. */
  readonly unsent?: boolean;
}

/**
 * One step: what the writer does with `run` over `state`. The writer calls
 * this with the head it read from the registry, after admission and seed
 * preparation; `planStream` calls it for every retained run in order.
 */
export function planStreamStep(state: PlanState, run: PlanRun): StepDecision {
  const { head, floor } = state;
  if (floor.committed && stampBefore(run, floor.committed)) {
    return { kind: "refused", reason: "out_of_order" };
  }
  // A known version floor applies even while admission or seed work is pending.
  if (
    !run.ownerDelete &&
    floor.version !== null &&
    compareConnectorVersions(run.profile.version, floor.version) === "lower"
  ) {
    return { kind: "refused", reason: "connector_update_required" };
  }
  // A run admission has not bound publishes over no head (a first run made
  // offline), or over the head earlier unbound runs leave; over a bound head,
  // which generation it will target is not known yet.
  if (run.generation === null && head !== null && head.generation !== null) {
    return { kind: "deferred", reason: "generation_unbound" };
  }
  if (
    head &&
    run.generation !== null &&
    head.generation !== null &&
    head.generation > run.generation
  ) {
    return { kind: "deferred", reason: "stale_generation" };
  }
  if (run.seed === "unresolved") {
    return { kind: "deferred", reason: "seed_unresolved" };
  }
  // chooseBase: a head of an older generation is no base (§2.7).
  const base = head && head.generation === run.generation ? head : null;
  const against = higherVersion(floor.version, base?.profile.version ?? null);
  if (run.ownerDelete && base) {
    const seed = run.seed === "merged";
    const next = { ...base, complete: base.complete || seed };
    const over = higherVersion(against, base.profile.version)!;
    return run.empty && !seed
      ? { kind: "noop", head: base, floor: over }
      : { kind: "publish", head: next, replacesBase: false, seed, floor: over };
  }
  const versus: VersionOrder =
    against === null || run.ownerDelete
      ? "equal"
      : compareConnectorVersions(run.profile.version, against);
  // Policy B: a run below the stream's floor is refused whatever it changes,
  // so the published profile never goes back to an older version.
  if (versus === "lower") {
    return { kind: "refused", reason: "connector_update_required" };
  }
  const compat = writerCompatibility(base, run.primaryKey, versus);
  if (compat.kind === "connector_update_required") {
    // The floor can stand above the head: a run at the floor's version is no
    // older connector, so an update would not help it.
    const newerThanHead =
      base !== null &&
      compareConnectorVersions(run.profile.version, base.profile.version) ===
        "higher";
    return {
      kind: "refused",
      reason: newerThanHead ? "key_changed" : "connector_update_required",
    };
  }
  if (compat.kind === "empty_base" && !(state.unsent && run.full)) {
    return { kind: "refused", reason: "key_changed" };
  }
  const used = compat.kind === "empty_base" ? null : base;
  const seedMerged = run.seed === "merged";
  // §2.5 complete = full || base complete || seed merged; §2.12 a run resumed
  // from another namespace's checkpoint is incomplete even over a complete base.
  const complete =
    !run.foreignCheckpoint &&
    (run.full || (used?.complete ?? false) || seedMerged);
  const next: PlanHead = {
    generation: run.generation,
    primaryKey: run.primaryKey,
    profile: run.profile,
    complete,
  };
  const nextFloor = higherVersion(against, run.profile.version)!;
  if (used && run.empty && !seedMerged && sameHead(used, next)) {
    return { kind: "noop", head: used, floor: nextFloor };
  }
  return {
    kind: "publish",
    head: next,
    replacesBase: head !== null && used === null,
    seed: seedMerged,
    floor: nextFloor,
  };
}

export function sameHead(a: PlanHead, b: PlanHead): boolean {
  return (
    a.generation === b.generation &&
    a.complete === b.complete &&
    a.profile.key === b.profile.key &&
    a.profile.version === b.profile.version &&
    a.primaryKey.length === b.primaryKey.length &&
    a.primaryKey.every((field, i) => field === b.primaryKey[i])
  );
}
