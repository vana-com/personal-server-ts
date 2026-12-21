import {
  expandedRequestFields,
  findDeclaredView,
  validateTimeRangeBounds,
} from "./selection.js";
import {
  declaredTimeType,
  compareTime,
  compareLegacyTimeBounds,
  type TimeType,
} from "./time.js";
/**
 * PDPP Core §6→§7 resolution: turn a validated selection request into the
 * explicit grant facts that get frozen at issuance.
 *
 * Every request-only convenience dies here. Wildcards and presets expand to
 * concrete stream rows, views resolve to field lists, omitted fields become
 * the declaration's full field set, omitted instance handles resolve against
 * the owner's connection inventory, and `time_range` freezes against the
 * declaration's `consent_time_field`. §7 is explicit that none of these
 * conveniences are continuing authority in the grant — the RS must never have
 * to resolve anything, which is also what the AS→RS contract promises.
 *
 * Resolution runs against the same retained snapshot `selection.ts` validated
 * against. Passing a newer declaration here is the bug §9 AS item 16 exists to
 * prevent: it would let a later declaration widen an in-flight authorization.
 */

import {
  PDPP_DATA_ACCESS_TYPE_V02,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  usesLockedRules,
  type DeclarationSnapshot,
  type DeclaredStream,
  type RequestedStream,
  type SelectionRequest,
  type StreamGrant,
  type StreamRequest,
  type TimeConstraint,
  type TimeRange,
} from "./types.js";

/**
 * The owner's v0.2 narrowing decisions, keyed by stream name.
 *
 * Every member narrows and none widens. That is enforced by intersection
 * rather than by trust: a choice is applied against the request's own upper
 * limit, so a caller that forwards a tampered choice gets the ceiling, not an
 * escalation. Instance picks stay where they already are — overlaid onto the
 * `InstanceInventory` — because they narrow *eligibility*, which is owner
 * state rather than request shape.
 *
 * Ignored entirely for a v0.1 request: that revision defines no narrowing
 * step, and a v0.1 client's grant must be the same one it has always had.
 */
export interface OwnerChoices {
  /** Streams the owner removed. Only an `optional` stream may appear. */
  declined_streams?: string[];
  /** Candidate optional streams require affirmative approval. */
  approved_streams?: string[];
  /** Per-stream field narrowing, intersected with the requested allowlist. */
  fields?: Record<string, string[]>;
  /** Per-stream window narrowing, clamped into the requested window. */
  time_ranges?: Record<string, TimeRange>;
}

/**
 * The owner's connected instances for a source, as the AS knows them at
 * resolution time. §6 is strict that omitting `instance_ids` never means
 * fan-in: the AS resolves exactly one eligible handle or requires an explicit
 * owner choice.
 */
export interface InstanceInventory {
  /** Eligible opaque handles for a given stream, in the owner's connection state. */
  eligibleFor(streamName: string): string[];
}

export type ResolutionFailureCode =
  | "invalid_owner_choices"
  | "invalid_time_range"
  | "unknown_stream"
  | "unknown_instance"
  | "instance_choice_required"
  | "no_eligible_instance"
  | "unknown_view"
  | "empty_field_set"
  /** v0.2: a required stream's explicit minimum cannot be satisfied. */
  | "minimum_not_met"
  /** v0.2: the owner declined a stream the request marks `required`. */
  | "required_stream_declined"
  /** v0.2: nothing survived the owner's choices. No empty grants. */
  | "no_streams_approved"
  /**
   * Locked v0.1.0: a `required` stream has no eligible instance (spec-core
   * L1226, AS item 53). An owner-dependent refusal the binding reports as
   * `access_denied`, never as malformed authorization details.
   */
  | "required_stream_ineligible";

export interface ResolutionFailure {
  code: ResolutionFailureCode;
  message: string;
  /** The stream that could not be resolved, when the failure is stream-scoped. */
  stream?: string;
  /** For `instance_choice_required`: the handles the owner must choose between. */
  candidates?: string[];
  /**
   * For `no_streams_approved`: the omitted streams and requested limits, so a
   * candidate review can show an unselected proposal without issuing it.
   */
  omittedStreams?: string[];
  requestedStreams?: RequestedStream[];
}

export type ResolutionResult =
  | {
      ok: true;
      streams: StreamGrant[];
      /**
       * v0.2: optional streams the owner removed, or whose minimum their
       * narrowing could not meet. Present only when non-empty, and only for
       * v0.2 — an omitted stream is not a grant and must never read as
       * authorized, so it travels beside the approved streams rather than in
       * them.
       */
      omittedStreams?: string[];
      /**
       * v0.2: the requested upper limits, so the grant can record what was
       * asked for beside what was approved.
       */
      requestedStreams?: RequestedStream[];
    }
  | { ok: false; failure: ResolutionFailure };

function failure(
  code: ResolutionFailureCode,
  message: string,
  extra?: Partial<ResolutionFailure>,
): ResolutionResult {
  return { ok: false, failure: { code, message, ...extra } };
}

/** Stable de-duplication. Grant field and instance lists must be unique (§7). */
function unique(values: string[]): string[] {
  return Array.from(new Set(values));
}

/**
 * The requested field ceiling for one stream, before owner choices.
 *
 * Under v0.1 the declaration's `required_fields` are unioned in: §6 called
 * them the per-stream consent floor, so a client asking for fewer fields got
 * the floor rather than an error.
 *
 * Under v0.2 that union is gone. PR #1 changes the rule deliberately: the
 * record format describes a complete record, while the owner's approval
 * determines which fields the app receives. A schema can require a field of
 * every valid record and the owner can still withhold it, and the RS must not
 * add it back. Keeping the union here would make the whole withholding
 * guarantee unreachable — the AS would re-add the field before the owner ever
 * saw a choice about it.
 */
function requestedFields(
  request: StreamRequest,
  declared: DeclaredStream,
  snapshot: DeclarationSnapshot,
  revision: "0.1" | "0.2" | "candidate",
): { ok: true; fields: string[] } | { ok: false; failure: ResolutionFailure } {
  if (
    request.view !== undefined &&
    !findDeclaredView(declared, snapshot, request.view)
  ) {
    return {
      ok: false,
      failure: {
        code: "unknown_view",
        message: `view '${request.view}' is not defined for this source`,
        stream: declared.name,
      },
    };
  }
  const permitted = expandedRequestFields(
    request,
    declared,
    snapshot,
    revision === "candidate",
  );
  const fields =
    revision !== "0.2"
      ? unique([...permitted, ...declared.required_fields])
      : unique(permitted);

  if (fields.length === 0) {
    return {
      ok: false,
      failure: {
        code: "empty_field_set",
        message: `stream '${declared.name}' resolved to an empty field set`,
        stream: declared.name,
      },
    };
  }

  return { ok: true, fields };
}

/**
 * Apply the owner's field narrowing by intersection with the ceiling.
 *
 * Intersection rather than replacement is the security property: a choice
 * naming a field the request never asked for cannot add it. An *absent*
 * choice means "no narrowing", which is different from an empty one — an
 * empty choice is a real decision to share nothing from this stream, and
 * silently reading it as "all fields" would invert it.
 */
function narrowFields(
  ceiling: string[],
  chosen: string[] | undefined,
): string[] {
  if (chosen === undefined) return ceiling;
  return ceiling.filter((f) => chosen.includes(f));
}

/**
 * Clamp the owner's window into the requested window.
 *
 * The result is the intersection, so the later `since` and the earlier
 * `until` win. An owner asking for more history than the client requested
 * gets the client's limit, not their own ask.
 */
function narrowTimeRange(
  ceiling: TimeRange | undefined,
  chosen: TimeRange | undefined,
  type?: TimeType,
): TimeRange | undefined {
  if (chosen === undefined) return ceiling;
  const since = [ceiling?.since, chosen.since]
    .filter((v): v is string => v !== undefined)
    .sort((a, b) =>
      type
        ? (compareTime(b, a, type) ?? 0)
        : (compareLegacyTimeBounds(b, a) ?? 0),
    )[0];
  const until = [ceiling?.until, chosen.until]
    .filter((v): v is string => v !== undefined)
    .sort((a, b) =>
      type
        ? (compareTime(a, b, type) ?? 0)
        : (compareLegacyTimeBounds(a, b) ?? 0),
    )[0];
  if (since === undefined && until === undefined) return undefined;
  return {
    ...(since !== undefined && { since }),
    ...(until !== undefined && { until }),
  };
}

/**
 * Whether one stream's resolved shape satisfies its explicit minimum.
 *
 * This answers a permission question and nothing else. A satisfied minimum
 * says the grant *permits* those fields and that window; v0.2 is explicit
 * that it asserts nothing about record existence, freshness, completeness, or
 * suitability, and that the AS must not require records to exist to satisfy
 * one. So this function never touches a record.
 */
function minimumSatisfied(
  minimum: StreamRequest["minimum"],
  fields: string[],
  window: TimeRange | undefined,
  type?: TimeType,
): { ok: true } | { ok: false; reason: string } {
  if (!minimum) return { ok: true };

  if (minimum.fields) {
    const missing = minimum.fields.filter((f) => !fields.includes(f));
    if (missing.length > 0) {
      return {
        ok: false,
        reason: `the approved fields omit the required minimum field(s) ${missing.join(", ")}`,
      };
    }
  }

  if (minimum.time_range) {
    // The resolved window must *contain* the entire minimum window. An absent
    // resolved lower bound is negative infinity and an absent upper bound is
    // positive infinity, so an unbounded window contains every floor.
    const compare = (a: string, b: string) =>
      type ? compareTime(a, b, type)! : compareLegacyTimeBounds(a, b)!;
    if (
      (window?.since !== undefined &&
        compare(minimum.time_range.since, window.since) < 0) ||
      (window?.until !== undefined &&
        compare(minimum.time_range.until, window.until) > 0)
    ) {
      return {
        ok: false,
        reason:
          "the approved time window does not contain the required minimum window",
      };
    }
  }

  return { ok: true };
}

/**
 * Resolve instance handles for one stream.
 *
 * Three outcomes, per §6 and §7: explicit handles are verified for
 * eligibility; a single eligible handle resolves automatically; anything else
 * is an owner choice the AS must surface before the final approval surface.
 */
function resolveInstances(
  request: StreamRequest,
  streamName: string,
  inventory: InstanceInventory,
):
  | { ok: true; instanceIds: string[] }
  | { ok: false; failure: ResolutionFailure } {
  const eligible = inventory.eligibleFor(streamName);

  if (request.instance_ids !== undefined && request.instance_ids.length > 0) {
    const ineligible = request.instance_ids.filter(
      (id) => !eligible.includes(id),
    );
    if (ineligible.length > 0) {
      return {
        ok: false,
        failure: {
          code: "unknown_instance",
          message: `stream '${streamName}' requests instance handles that are not eligible: ${ineligible.join(", ")}`,
          stream: streamName,
        },
      };
    }
    // Explicitly listing more than one handle is how a client asks for
    // fan-in, and it is allowed precisely because it is explicit.
    return { ok: true, instanceIds: unique(request.instance_ids) };
  }

  if (eligible.length === 0) {
    return {
      ok: false,
      failure: {
        code: "no_eligible_instance",
        message: `stream '${streamName}' has no connected instance to authorize`,
        stream: streamName,
      },
    };
  }

  if (eligible.length > 1) {
    // Omission never means fan-in. The owner picks.
    return {
      ok: false,
      failure: {
        code: "instance_choice_required",
        message: `stream '${streamName}' has ${eligible.length} eligible instances and the request named none`,
        stream: streamName,
        candidates: eligible,
      },
    };
  }

  return { ok: true, instanceIds: [eligible[0]] };
}

/**
 * Freeze `time_range` into the grant's `time_constraint`, binding the
 * declaration's `consent_time_field` as the field the RS evaluates against.
 * Freezing the field name (not just the bounds) is what stops a later
 * declaration that renames its time field from silently re-scoping the grant.
 */
function resolveTimeConstraint(
  window: TimeRange | undefined,
  declared: DeclaredStream,
  candidate: boolean,
): TimeConstraint | undefined {
  if (!window) return undefined;
  const { since, until } = window;
  if (since === undefined && until === undefined) return undefined;
  // Validation already rejected time_range on a stream with no time field.
  const field = declared.consent_time_field;
  if (!field) return undefined;
  return {
    field,
    ...(candidate && { type: declaredTimeType(declared) }),
    ...(since !== undefined && { since }),
    ...(until !== undefined && { until }),
  };
}

/**
 * One stream's outcome. `minimum_unmet` is distinct from a hard failure
 * because what happens next depends on the stream's `necessity`, and only the
 * caller knows whether this stream is the one that must refuse the whole
 * authorization or the one that simply drops out of it.
 */
type StreamOutcome =
  | { kind: "resolved"; stream: StreamGrant }
  | { kind: "minimum_unmet"; reason: string }
  /** Locked rules: no eligible instance for an otherwise valid stream. */
  | { kind: "ineligible"; reason: string }
  | { kind: "failed"; failure: ResolutionFailure };

function resolveOneStream(
  request: StreamRequest,
  declared: DeclaredStream,
  snapshot: DeclarationSnapshot,
  inventory: InstanceInventory,
  revision: "0.1" | "0.2" | "candidate",
  choices: OwnerChoices | undefined,
): StreamOutcome {
  const ceiling = requestedFields(request, declared, snapshot, revision);
  if (!ceiling.ok) return { kind: "failed", failure: ceiling.failure };

  // v0.1 has no narrowing step, so its resolution is untouched by choices.
  const narrowedFields =
    revision !== "0.1"
      ? narrowFields(ceiling.fields, choices?.fields?.[declared.name])
      : ceiling.fields;
  // Core candidate retains the schema-required floor at issuance, unlike
  // the independent private-v0.2 proposal. The RS only sees frozen authority.
  const fields =
    revision === "candidate"
      ? unique([...narrowedFields, ...declared.required_fields])
      : narrowedFields;

  if (fields.length === 0) {
    // The resolved selection must contain at least one field per retained
    // stream, so an owner who narrowed everything away has refused the
    // stream, not asked for all of it.
    return {
      kind: "failed",
      failure: {
        code: "empty_field_set",
        message: `stream '${declared.name}' resolved to an empty field set`,
        stream: declared.name,
      },
    };
  }

  if (
    revision === "candidate" &&
    choices?.time_ranges?.[declared.name] !== undefined
  ) {
    const type = declaredTimeType(declared);
    const chosen =
      type &&
      validateTimeRangeBounds(
        choices.time_ranges[declared.name],
        `owner time range for '${declared.name}'`,
        type,
      );
    if (!chosen || !chosen.ok)
      return {
        kind: "failed",
        failure: {
          code: "invalid_time_range",
          message:
            "owner bounds must be valid values of the frozen temporal type",
          stream: declared.name,
        },
      };
  }

  const window =
    revision !== "0.1"
      ? narrowTimeRange(
          request.time_range,
          choices?.time_ranges?.[declared.name],
          revision === "candidate" ? declaredTimeType(declared) : undefined,
        )
      : request.time_range;

  if (revision === "candidate" && window) {
    const type = declaredTimeType(declared);
    const valid =
      type &&
      validateTimeRangeBounds(window, `stream '${declared.name}'`, type);
    if (!valid || !valid.ok)
      return {
        kind: "failed",
        failure: {
          code: "invalid_time_range",
          message:
            "temporal narrowing must have valid typed bounds in increasing order",
          stream: declared.name,
        },
      };
  }

  if (revision !== "0.1") {
    // Checked before instance resolution: an unsatisfiable minimum is a
    // decision about this stream that does not depend on which handle serves
    // it, and an optional stream that is about to drop out should not fail
    // the whole authorization on a missing instance it will never use.
    const satisfied = minimumSatisfied(
      request.minimum,
      fields,
      window,
      revision === "candidate" ? declaredTimeType(declared) : undefined,
    );
    if (!satisfied.ok) {
      return { kind: "minimum_unmet", reason: satisfied.reason };
    }
  }

  const instances = resolveInstances(request, declared.name, inventory);
  if (
    !instances.ok &&
    ((revision === "candidate" &&
      (instances.failure.code === "no_eligible_instance" ||
        instances.failure.code === "unknown_instance")) ||
      // v0.2 too: a stream whose connection is gone is unapproved, so a
      // required one ends the request instead of looping the owner back to
      // a review that cannot change the outcome.
      (revision === "0.2" &&
        instances.failure.code === "no_eligible_instance"))
  )
    // spec-core L1226: "The AS MUST treat an otherwise valid stream that has
    // no eligible instance as unapproved. The AS MAY omit that stream only
    // when it is optional. The AS MUST refuse the detail when a required
    // stream cannot be retained." A requested handle that is not eligible is
    // the same owner-dependent fact (L1220), so it takes the same path.
    return { kind: "ineligible", reason: instances.failure.message };
  if (!instances.ok) return { kind: "failed", failure: instances.failure };

  const timeConstraint = resolveTimeConstraint(
    window,
    declared,
    revision === "candidate",
  );

  return {
    kind: "resolved",
    stream: {
      name: declared.name,
      instance_ids: instances.instanceIds,
      fields,
      ...(revision === "candidate" && {
        required_fields: declared.required_fields.filter((f) =>
          fields.includes(f),
        ),
      }),
      ...(revision === "candidate" &&
        frozenSortField(declared, fields) !== undefined && {
          sort_field: frozenSortField(declared, fields),
        }),
      ...(timeConstraint && { time_constraint: timeConstraint }),
      ...(request.resources && { resources: unique(request.resources) }),
    },
  };
}

/**
 * AS item 13: "Freezes `cursor_field` as `sort_field` when its format is
 * `date` or `date-time` and the grant includes it; otherwise omits
 * `sort_field`."
 */
function frozenSortField(
  declared: DeclaredStream,
  fields: string[],
): string | undefined {
  const cursor = declared.cursor_field;
  if (cursor === undefined || !fields.includes(cursor)) return undefined;
  const type = declaredTimeType({
    consent_time_field: cursor,
    schema: declared.schema,
  });
  return type === undefined ? undefined : cursor;
}

/**
 * Expand the request's stream selections into the concrete list to resolve.
 *
 * A wildcard entry fans out to every declared stream, carrying its own
 * per-stream parameters with it — §6 says a wildcard's `instance_ids` apply to
 * every expanded stream, and each handle is then verified per stream by
 * `resolveInstances`. A preset expands from the snapshot instead.
 *
 * Exported because the consent surface must expand a request the same way
 * resolution does. `approval.ts` collects the owner's pending instance
 * choices over these expanded streams; when it derived its own list from
 * `request.streams` alone, a `selection_preset` expanded to nothing there and
 * to two eligible instances here, so the owner was never asked and the
 * request died as unresolvable. One expansion, two readers.
 */
export function expandSelections(
  request: SelectionRequest,
  snapshot: DeclarationSnapshot,
): StreamRequest[] {
  if (request.selection_preset !== undefined) {
    // Core L782: match on `id`; `name` is only a legacy fallback.
    const preset =
      snapshot.selection_presets?.find(
        (p) => p.id === request.selection_preset,
      ) ??
      snapshot.selection_presets?.find(
        (p) => p.name === request.selection_preset,
      );
    return !preset
      ? []
      : usesLockedRules(request.type)
        ? expandSelections(
            {
              ...request,
              selection_preset: undefined,
              streams: preset.streams,
            },
            snapshot,
          )
        : preset.streams;
  }

  const streams = request.streams ?? [];
  const wildcard = streams.find((s) => s.name === "*");
  if (wildcard) {
    return snapshot.streams.map((declared) => ({
      ...wildcard,
      name: declared.name,
      // A wildcard cannot carry a view (validation rejects that pairing), and
      // its time_range only applies to streams that can accept one. Dropping
      // it for time-incapable streams is what makes `{"name":"*"}` with a
      // time_range usable on a mixed-capability source at all.
      ...(wildcard.time_range && !declared.consent_time_field
        ? { time_range: undefined }
        : {}),
    }));
  }

  return streams;
}

/**
 * Resolve every enforcement axis for a validated selection request.
 *
 * Call this before showing the final approval surface: §7 requires the
 * approval artifact to contain the exact resolved instance handles, stream
 * names, fields, resources, and temporal bounds, which only exist once this
 * has run.
 */
export function streamIsOmitted(
  request: SelectionRequest,
  selection: StreamRequest,
  choices?: OwnerChoices,
): boolean {
  if (
    request.type !== PDPP_DATA_ACCESS_TYPE_V02 &&
    !usesLockedRules(request.type)
  )
    return false;
  if (
    Array.isArray(choices?.declined_streams) &&
    choices.declined_streams.includes(selection.name)
  )
    return true;
  // Only the candidate alias starts optional streams unselected. For the
  // locked type the spec says optional streams "are presented as user
  // choices" and "The AS MUST omit a declined optional stream": an optional
  // stream stays in unless the owner declines it (spec-core §6 necessity).
  return (
    request.type === PDPP_DATA_ACCESS_TYPE_CANDIDATE &&
    (selection.necessity ?? "optional") === "optional" &&
    !(
      Array.isArray(choices?.approved_streams) &&
      choices.approved_streams.includes(selection.name)
    )
  );
}

/** The single candidate owner-choice boundary, before choices affect consent. */
export function validateCandidateOwnerChoices(
  request: SelectionRequest,
  snapshot: DeclarationSnapshot,
  choices: unknown,
): string | undefined {
  if (choices === undefined) return undefined;
  const object = (value: unknown): value is Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value);
  const names = (value: unknown): value is string[] =>
    Array.isArray(value) &&
    value.every((name) => typeof name === "string" && name.length > 0);
  if (!object(choices)) return "owner choices must be an object";
  if (
    Object.keys(choices).some(
      (key) =>
        ![
          "approved_streams",
          "declined_streams",
          "fields",
          "time_ranges",
        ].includes(key),
    )
  )
    return "unknown owner choice member";
  const selected = new Set(
    expandSelections(request, snapshot).map((stream) => stream.name),
  );
  for (const key of ["approved_streams", "declined_streams"] as const) {
    const values = choices[key];
    if (values === undefined) continue;
    if (!names(values) || values.some((name) => !selected.has(name)))
      return `${key} must name only requested streams`;
  }
  if (
    (choices.approved_streams as string[] | undefined)?.some((name) =>
      (choices.declined_streams as string[] | undefined)?.includes(name),
    )
  )
    return "a stream cannot be both approved and declined";
  if (choices.fields !== undefined) {
    if (
      !object(choices.fields) ||
      Object.entries(choices.fields).some(
        ([name, fields]) => !selected.has(name) || !names(fields),
      )
    )
      return "fields must map requested streams to field lists";
  }
  if (choices.time_ranges !== undefined) {
    if (
      !object(choices.time_ranges) ||
      Object.entries(choices.time_ranges).some(
        ([name, range]) =>
          !selected.has(name) ||
          !object(range) ||
          Object.keys(range).length === 0 ||
          Object.entries(range).some(
            ([key, value]) =>
              !["since", "until"].includes(key) || typeof value !== "string",
          ),
      )
    )
      return "time_ranges must map requested streams to non-empty bound objects";
  }
  return undefined;
}

export function resolveSelection(
  request: SelectionRequest,
  snapshot: DeclarationSnapshot,
  inventory: InstanceInventory,
  choices?: OwnerChoices,
): ResolutionResult {
  const revision = usesLockedRules(request.type)
    ? "candidate"
    : request.type === PDPP_DATA_ACCESS_TYPE_V02
      ? "0.2"
      : "0.1";
  if (revision === "candidate") {
    const invalid = validateCandidateOwnerChoices(request, snapshot, choices);
    if (invalid) return failure("invalid_owner_choices", invalid);
  }
  const selections = expandSelections(request, snapshot);
  if (selections.length === 0) {
    return failure(
      "unknown_stream",
      "the selection resolved to no streams against the retained snapshot",
    );
  }

  const resolved: StreamGrant[] = [];
  const omitted: string[] = [];
  const requestedStreams: RequestedStream[] = [];

  for (const selection of selections) {
    const declared = snapshot.streams.find((s) => s.name === selection.name);
    if (!declared) {
      return failure(
        "unknown_stream",
        `stream '${selection.name}' is not declared by the retained snapshot`,
        { stream: selection.name },
      );
    }

    // Legacy profiles default to required; candidate streams default optional.
    const necessity =
      selection.necessity ??
      (revision === "candidate" ? "optional" : "required");

    if (revision !== "0.1") {
      const ceiling = requestedFields(selection, declared, snapshot, revision);
      requestedStreams.push({
        name: declared.name,
        necessity,
        fields: ceiling.ok ? ceiling.fields : [],
        ...(selection.time_range && { time_range: selection.time_range }),
        ...(selection.minimum && { minimum: selection.minimum }),
      });

      if (streamIsOmitted(request, selection, choices)) {
        if (necessity === "required") {
          // A required stream is retained or the authorization is refused.
          // There is no third outcome, and in particular no weaker grant.
          return failure(
            "required_stream_declined",
            `stream '${declared.name}' is required by the request and cannot be declined`,
            { stream: declared.name },
          );
        }
        omitted.push(declared.name);
        continue;
      }
    }

    const outcome = resolveOneStream(
      selection,
      declared,
      snapshot,
      inventory,
      revision,
      choices,
    );

    if (outcome.kind === "failed") {
      return { ok: false, failure: outcome.failure };
    }

    if (outcome.kind === "ineligible") {
      if (necessity === "required")
        return failure(
          "required_stream_ineligible",
          `stream '${declared.name}' is required and ${outcome.reason}`,
          { stream: declared.name },
        );
      // Optional: unapproved, so omitted like a declined stream (L1226).
      omitted.push(declared.name);
      continue;
    }

    if (outcome.kind === "minimum_unmet") {
      if (necessity === "required") {
        // Refuse issuance rather than issue a weaker grant for this stream.
        // The OAuth binding reports this as `access_denied`: the request was
        // well-formed and the owner decided: the two are simply incompatible.
        return failure(
          "minimum_not_met",
          `stream '${declared.name}' is required and ${outcome.reason}`,
          { stream: declared.name },
        );
      }
      // For an optional stream, failing its minimum permits omission of the
      // whole stream — never a retained stream with a weaker projection.
      omitted.push(declared.name);
      continue;
    }

    resolved.push(outcome.stream);
  }

  if (resolved.length === 0) {
    // No empty grants, and nothing added to compensate for a refused
    // selection. A different proposal needs a new authorization request.
    return failure(
      "no_streams_approved",
      "the owner approved no streams; a grant with no authorized stream cannot be issued",
      {
        ...(omitted.length > 0 && { omittedStreams: omitted }),
        ...(revision !== "0.1" && { requestedStreams }),
      },
    );
  }

  return {
    ok: true,
    streams: resolved,
    ...(omitted.length > 0 && { omittedStreams: omitted }),
    ...(revision !== "0.1" && { requestedStreams }),
  };
}
