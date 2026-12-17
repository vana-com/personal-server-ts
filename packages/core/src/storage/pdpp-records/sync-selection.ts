import type {
  ChangesSinceOptions,
  PdppRecordRow,
  PdppStoredRecord,
} from "./types.js";
import { CursorExpiredError } from "./types.js";
import type { ChangesSinceCursorPayload } from "./cursor.js";
import { serveResourceRefs } from "./served-values.js";
import {
  hasResourceRefs,
  resolveReferences,
  servedReferences,
} from "./references.js";

/**
 * How one candidate's references resolve at each horizon, for a session read
 * with `ChangesSinceOptions.references` (spec-core §4 "Cross-stream
 * references", `changes_since` comparison projection).
 */
export interface SyncReferenceSelection {
  /** The record itself was written between the horizons. */
  readonly written: boolean;
  /** The previous session served it with a reference redacted after a deletion. */
  readonly forced: boolean;
  /** Resolved targets of the h0 version at h0. */
  readonly before?: ReadonlyMap<string, string>;
  /** Resolved targets of the h1 version at h1. */
  readonly after?: ReadonlyMap<string, string>;
}

/** Decide one historical change from the authorized states at both horizons. */
export function selectSyncChange(
  current: PdppRecordRow,
  previous: PdppRecordRow | undefined,
  options: ChangesSinceOptions,
  references?: SyncReferenceSelection,
): PdppRecordRow | undefined {
  const visibleNow =
    !current.deleted && (!options.isVisible || options.isVisible(current));
  const visibleBefore =
    previous &&
    !previous.deleted &&
    (!options.isVisible || options.isVisible(previous));
  if (options.isVisible && !visibleNow) {
    // Candidate removals need prior authorization. Deletion-payload fields
    // never establish visibility, and a first sync has no prior disclosure.
    if (!visibleBefore) return undefined;
    return current.deleted
      ? current
      : {
          instance: current.instance,
          stream: current.stream,
          recordKey: current.recordKey,
          version: current.version,
          emittedAt: current.emittedAt,
          deletedAt: current.emittedAt,
          deleted: true,
          // spec-core §4 "Tombstones": the record still exists but left
          // the query context; an owner tombstone says so (RS item 20).
          removal: "left_query",
        };
  }
  if (current.deleted) return current; // existing current-protocol tombstones
  // spec-core §4: the next session returns a record the previous one served
  // with a reference redacted after a deletion, even when its projection is
  // the same at both horizons.
  if (references?.forced) return current;
  // A record with no write of its own is a candidate only for its
  // references, so it is compared even without a field projection.
  const compareAll = references !== undefined && !references.written;
  if (visibleBefore && (options.fields || compareAll)) {
    // The comparison uses references as served at each horizon: resolved or
    // redacted (spec-core §4 "Cross-stream references", `changes_since`
    // comparison projection).
    const project = (
      data: Record<string, unknown>,
      resolved: ReadonlyMap<string, string> | undefined,
    ) =>
      serveResourceRefs(
        options.fields
          ? Object.fromEntries(
              options.fields
                .filter((f) => Object.hasOwn(data, f))
                .map((f) => [f, data[f]]),
            )
          : data,
        resolved && servedReferences(resolved),
      );
    if (
      !previous!.deleted &&
      JSON.stringify(project(previous!.data, references?.before)) ===
        JSON.stringify(project(current.data, references?.after))
    )
      return undefined;
  }
  return current;
}

/** What a store knows about a reference target's history. */
export interface SyncReferenceHistory<H> {
  /** The live record at `(instance, stream, key)` as of `horizon`, or undefined. */
  at(
    instance: string,
    stream: string,
    recordKey: string,
    horizon: H,
  ): PdppStoredRecord | undefined;
  /** True when the record has a deletion written after `horizon`. */
  deletedAfter(
    instance: string,
    stream: string,
    recordKey: string,
    horizon: H,
  ): boolean;
}

/**
 * Records a token can carry as redacted after a deletion. More expire the
 * next session with 410 `cursor_expired`, which spec-core §4 allows in place
 * of the retained history.
 */
export const MAX_CARRIED_REDACTIONS = 256;

type CarriedState = Pick<
  ChangesSinceCursorPayload,
  "redacted" | "redactedOverflow" | "redelivered"
>;

/**
 * One change session's reference handling, shared by the record stores
 * (spec-core §4 "Cross-stream references"; §9 RS item 23).
 *
 * The session records each row it serves with a reference redacted because
 * the target was deleted after the session horizon. The record travels in
 * the session's own sealed tokens: each page cursor carries the set so far,
 * and the terminal checkpoint carries the whole set, which the next session
 * under it returns again. Each page also recomputes the session's rows, so a
 * page cursor carries the set its checkpoint named too.
 */
export function createSyncReferences<H>(input: {
  options: ChangesSinceOptions;
  history: SyncReferenceHistory<H>;
  horizon: H;
  sinceHorizon: H | null;
  /** The page cursor this read continues, if any. */
  page?: ChangesSinceCursorPayload;
  /** The checkpoint this session starts from, if any. */
  checkpoint?: ChangesSinceCursorPayload;
}) {
  const { history, horizon, sinceHorizon } = input;
  const authorizes = input.options.references?.authorizes;
  if (input.checkpoint?.redactedOverflow) throw new CursorExpiredError();
  const identity = (instance: string, key: string) =>
    JSON.stringify([instance, key]);
  const redeliveredList =
    (input.page ? input.page.redelivered : input.checkpoint?.redacted) ?? [];
  const redelivered = new Set(
    redeliveredList.map(([instance, key]) => identity(instance, key)),
  );
  const redacted = new Map<string, [string, string]>(
    (input.page?.redacted ?? []).map(([instance, key]) => [
      identity(instance, key),
      [instance, key],
    ]),
  );
  const overflow = input.page?.redactedOverflow === true;
  const lookupAt = (at: H) => (instance: string, stream: string, key: string) =>
    history.at(instance, stream, key, at);

  function carried(): CarriedState {
    if (overflow || redacted.size > MAX_CARRIED_REDACTIONS)
      return { redactedOverflow: true };
    return redacted.size > 0 ? { redacted: [...redacted.values()] } : {};
  }

  return {
    /** True when a row with no write since h0 still needs a decision. */
    candidate(row: PdppRecordRow): boolean {
      if (row.deleted) return false;
      return (
        redelivered.has(identity(row.instance, row.recordKey)) ||
        (authorizes !== undefined && hasResourceRefs(row.data))
      );
    },

    /** The reference facts `selectSyncChange` compares for one candidate. */
    selection(
      current: PdppRecordRow,
      previous: PdppRecordRow | undefined,
      written: boolean,
    ): SyncReferenceSelection {
      return {
        written,
        forced: redelivered.has(identity(current.instance, current.recordKey)),
        ...(authorizes &&
          previous &&
          !previous.deleted &&
          sinceHorizon !== null && {
            before: resolveReferences(
              previous,
              lookupAt(sinceHorizon),
              authorizes,
            ),
          }),
        ...(authorizes &&
          !current.deleted && {
            after: resolveReferences(current, lookupAt(horizon), authorizes),
          }),
      };
    },

    /**
     * A page row as served: references resolved against the session
     * horizon, and a target deleted since then redacted and recorded.
     */
    serve(row: PdppRecordRow): PdppRecordRow {
      if (row.deleted || !authorizes) return row;
      const resolved = resolveReferences(row, lookupAt(horizon), authorizes);
      for (const [ref, instance] of resolved) {
        const [, stream, key] = JSON.parse(ref) as [string, string, string];
        if (history.deletedAfter(instance, stream, key, horizon)) {
          resolved.delete(ref);
          redacted.set(identity(row.instance, row.recordKey), [
            row.instance,
            row.recordKey,
          ]);
        }
      }
      return { ...row, references: resolved };
    },

    /** Token fields for the next page cursor of this session. */
    pageState(): CarriedState {
      return {
        ...carried(),
        ...(redeliveredList.length > 0 && { redelivered: redeliveredList }),
      };
    },

    /** Token fields for this session's checkpoint. */
    checkpointState(): CarriedState {
      return carried();
    },
  };
}
