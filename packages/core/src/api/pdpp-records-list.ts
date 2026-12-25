import {
  decodeBase64UrlUtf8,
  encodeBase64UrlUtf8,
} from "../encoding/base64url.js";
import { negotiatePdppVersion } from "../pdpp-version.js";
import { grantUsesLockedRules } from "../pdpp/types.js";
import type { OwnedAccountStorageMode } from "./account-storage-mode.js";
import { PdppError } from "../errors/pdpp-catalog.js";
import {
  listCursor,
  type RecordQuery,
  type StoredRecord,
} from "../localdb/query.js";
import type { PdppTokenContext, StreamGrant } from "../ports/pdpp-auth.js";
import { clientHandleFor } from "../ports/pdpp-auth.js";
import {
  recordKeyWithinGrantResources,
  recordWithinGrantTimeConstraint,
  resolveReadScope,
} from "../storage/pdpp-records/enforcement.js";
import {
  serveResourceRefs,
  withBlobFetchUrls,
  type ResourceRefResolver,
} from "../storage/pdpp-records/served-values.js";
import type {
  ChangesSinceOptions,
  ChangesSincePage,
  ListSort,
  PdppRecordRow,
  PdppStoredRecord,
} from "../storage/pdpp-records/types.js";
import { PDPP_VERSION } from "../pdpp-version.js";
import { createCursorSeal, type CursorSeal } from "./pdpp-cursor-seal.js";
import type {
  StreamDeclaration,
  StreamDeclarationRegistry,
} from "../storage/pdpp-records/stream-declaration.js";
import {
  rangeFilterBinding,
  resolveOwnerRangeFiltersForInstances,
  type OwnerRangePredicate,
} from "./pdpp-owner-range-filter.js";
import { parseRecordQuery, requestedCountGrade } from "./pdpp-record-query.js";
import {
  expandedMember,
  expansionBinding,
  recordQueryChildren,
  type ResolvedExpansion,
  resolveExpansions,
} from "./pdpp-records-expand.js";

export interface LocalRecord {
  readonly instance: string;
  readonly recordKey: string;
  readonly data: Record<string, unknown>;
  readonly emittedAt: string | null;
  readonly deleted?: boolean;
  /** Tombstones from the change history: the removal time. */
  readonly deletedAt?: string;
}

export function localRecord(
  instance: string,
  record: StoredRecord,
): LocalRecord {
  const data: unknown = JSON.parse(record.body);
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("Local record data is not an object");
  }
  return {
    instance,
    recordKey: record.recordKey,
    data: data as Record<string, unknown>,
    emittedAt: new Date(record.emittedAt).toISOString(),
  };
}

export function localRecordJson(
  stream: string,
  row: LocalRecord,
  fields: string[] | undefined,
  tokenKind: "owner" | "client",
  blobBase?: string,
) {
  return servedRecordJson(
    stream,
    { ...row, deletedAt: row.deleted ? (row.deletedAt ?? null) : undefined },
    fields,
    tokenKind,
    blobBase,
  );
}

/** Projected `data` with references rewritten as §4 requires (RS 18, 23). */
function servedData(
  row: ServedRow,
  fields: string[] | undefined,
  blobBase: string | undefined,
): Record<string, unknown> {
  const projected = serveResourceRefs(
    projectFields(row.data ?? {}, fields),
    row.resolveReference,
  );
  return blobBase === undefined
    ? projected
    : withBlobFetchUrls(projected, row.instance, blobBase);
}

/** A stored row as a §8 response record or tombstone needs it. */
export interface ServedRow {
  readonly instance: string;
  readonly recordKey: string;
  readonly data?: Record<string, unknown>;
  readonly deleted?: boolean;
  readonly emittedAt?: string | null;
  readonly deletedAt?: string | null;
  /** Owner tombstones only: why the record left the query (spec-core §4). */
  readonly removal?: "deleted" | "left_query";
  readonly confirmation?: string;
  readonly visibility?: string;
  readonly status?: string;
  /**
   * The `instance_id` each `resource_ref` resolves to for this reader, or
   * undefined to serve it redacted (spec-core §4). Absent: all redacted.
   */
  readonly resolveReference?: ResourceRefResolver;
}

/**
 * One §8 response record or tombstone, by token kind.
 *
 * spec-core §4 "Response records": every record and tombstone carries
 * `instance_id` (RS item 23); "A client-token response MUST NOT include
 * `emitted_at`; an owner-token response includes it" (RS item 26).
 * §4 "Tombstones": a client tombstone is exactly `{object, id, instance_id,
 * stream, deleted}`; an owner tombstone adds `removal`, and `deleted_at` and
 * `emitted_at` only when `removal` is `deleted` (RS item 20). The instance id
 * is the grant's handle for a client and the owner's handle for an owner:
 * both are the stored instance id on this co-located server.
 */
export function servedRecordJson(
  stream: string,
  row: ServedRow,
  fields: string[] | undefined,
  tokenKind: "owner" | "client",
  /** Base URL of this RS's blob endpoint; adds `fetch_url` when given. */
  blobBase?: string,
): Record<string, unknown> {
  const identity = {
    object: "record",
    id: row.recordKey,
    instance_id: row.instance,
    stream,
  };
  const owner = tokenKind === "owner";
  // Replica preview labels reach only an owner reader.
  const preview = owner
    ? {
        ...(row.confirmation && { confirmation: row.confirmation }),
        ...(row.status && { visibility: row.visibility, status: row.status }),
      }
    : {};
  if (row.deleted) {
    if (!owner) return { ...identity, deleted: true };
    const removal = row.removal ?? "deleted";
    return {
      ...identity,
      deleted: true,
      removal,
      ...(removal === "deleted" && {
        deleted_at: row.deletedAt ?? null,
        emitted_at: row.emittedAt ?? null,
      }),
      ...preview,
    };
  }
  return {
    ...identity,
    data: servedData(row, fields, blobBase),
    ...(owner && { emitted_at: row.emittedAt ?? null }),
    ...preview,
  };
}

/** Multi-connection continuation keeps a key per connection, including ties. */
export function localListCursors(
  cursor: string | undefined,
  stream: string,
  instances: string[],
): (string | undefined)[] {
  if (instances.length === 1) return [cursor];
  if (cursor === undefined) return instances.map(() => undefined);
  try {
    const value = JSON.parse(decodeBase64UrlUtf8(cursor));
    if (
      value.kind !== "local-records" ||
      value.stream !== stream ||
      JSON.stringify(value.instances) !== JSON.stringify(instances) ||
      !Array.isArray(value.after) ||
      value.after.length !== instances.length ||
      !value.after.every(
        (key: unknown) => key === null || typeof key === "string",
      )
    ) {
      throw new Error("invalid cursor");
    }
    return value.after.map((key: string | null) => key ?? undefined);
  } catch {
    throw new PdppError("invalid_cursor", "Cursor does not match this stream");
  }
}

/** Only authorized connection ids enter the query; projection follows filtering. */
export async function localRecordPage(
  query: RecordQuery,
  stream: string,
  instanceIds: string[],
  input: ReturnType<typeof parseRecordQuery>,
  streamGrant: StreamGrant | undefined,
  owner: boolean,
  history: RecordHistory | undefined,
  candidate: boolean,
  eligibilityFields: string[] | undefined,
  /**
   * Also state the whole stream's record count across the instances, read with
   * each instance's page. Only the owner's plain listing has one.
   */
  withTotal = false,
  /** Client listing order (spec-core §8 "Stable sort"). */
  sort?: ListSort,
  /** Owner range filters: a record outside them is not in the list. */
  ownerFilter?: OwnerRangePredicate,
): Promise<{
  data: LocalRecord[];
  hasMore: boolean;
  nextCursor: string | null;
  nextChangesSince?: string;
  total?: number;
}> {
  const instances = [...new Set(instanceIds)].sort();
  const visible = (row: LocalRecord) =>
    recordKeyWithinGrantResources(row.recordKey, streamGrant) &&
    (row.deleted || recordWithinGrantTimeConstraint(row.data, streamGrant));
  const toLocal = (row: PdppRecordRow): LocalRecord => ({
    instance: row.instance,
    recordKey: row.recordKey,
    data: row.deleted ? {} : row.data,
    emittedAt: row.emittedAt,
    deleted: row.deleted,
    ...(row.deleted && { deletedAt: row.deletedAt }),
  });
  if (input.changesSince !== undefined) {
    // Both token kinds read the frozen two-horizon history: one horizon for
    // every page of the session, a tombstone only for a record visible at
    // h0 and not at h1 (owner), `(instance_id, key)` in the `order`
    // direction (spec-core §4 "Visibility", §8; RS items 7, 20, 21).
    if (!history)
      throw new PdppError(
        "STREAM_HISTORY_UNAVAILABLE",
        "Stream change history is unavailable",
      );
    const page = await history(stream, {
      instanceIds: instances,
      // spec-core §4 "Starting a sync": `beginning` is an empty horizon on
      // every stream, for every grant (RS item 7).
      changesSince:
        input.changesSince === "beginning" ? undefined : input.changesSince,
      cursor: input.cursor,
      limit: input.limit,
      order: input.order,
      fields: eligibilityFields,
      expireOnErasure: candidate || owner,
      ...(owner
        ? { removals: true }
        : {
            isVisible: (row: PdppStoredRecord) =>
              recordKeyWithinGrantResources(row.recordKey, streamGrant) &&
              recordWithinGrantTimeConstraint(row.data, streamGrant),
          }),
    });
    return {
      data: page.data.map(toLocal),
      hasMore: page.hasMore,
      nextCursor: page.nextCursor ?? null,
      nextChangesSince: page.nextChangesSince,
    };
  }

  if (!owner || (history && sort !== undefined)) {
    if (!history)
      throw new PdppError(
        "STREAM_HISTORY_UNAVAILABLE",
        "Grant-safe stream snapshots are unavailable",
      );
    // Reuse the query module's frozen, visibility-filtered initial snapshot.
    // Hidden identities never consume a page or escape in a list cursor.
    // An owner list reads it too, so it follows the current `cursor_field`
    // (spec-core §8 "Stable sort").
    const page = await history(stream, {
      purpose: "listing",
      instanceIds: instances,
      cursor: input.cursor,
      limit: input.limit,
      order: input.order,
      sort,
      fields: eligibilityFields,
      ...(!owner && {
        isVisible: (row: PdppStoredRecord) =>
          visible({
            instance: row.instance,
            recordKey: row.recordKey,
            data: row.data,
            emittedAt: row.emittedAt,
            deleted: false,
          }),
      }),
      // An owner range filter decides on the same raw snapshot rows, so a
      // record outside it never consumes a page or escapes in a cursor.
      ...(owner &&
        ownerFilter && {
          isVisible: (row: PdppStoredRecord) => ownerFilter(row),
        }),
    });
    return {
      data: page.data.map(toLocal),
      hasMore: page.hasMore,
      nextCursor: page.nextCursor ?? null,
      ...(withTotal && page.total !== undefined && { total: page.total }),
    };
  }

  // The keyset fallback pages by key and cannot filter a page without
  // shortening it, so a filtered read needs the snapshot history.
  if (ownerFilter)
    throw new PdppError(
      "STREAM_HISTORY_UNAVAILABLE",
      "Range filters need the stream snapshot history, which is unavailable",
    );
  const after = localListCursors(input.cursor, stream, instances);
  const records: { index: number; record: StoredRecord }[] = [];
  let more = false;
  let total = 0;
  for (const [index, instance] of instances.entries()) {
    const page = await query.listRecords({
      connectionId: instance,
      stream,
      cursor: after[index],
      limit: input.limit,
      ...(withTotal && { withTotal }),
    });
    more ||= page.nextCursor !== null;
    total += page.total ?? 0;
    for (const record of page.records) records.push({ index, record });
  }
  // SQLite record_key order is binary UTF-8, independent of locale or stamp_o.
  records.sort(
    (a, b) =>
      compareBytes(
        new TextEncoder().encode(a.record.recordKey),
        new TextEncoder().encode(b.record.recordKey),
      ) || a.index - b.index,
  );
  const page = records.slice(0, input.limit);
  const hasMore = more || records.length > input.limit;
  for (const entry of page)
    after[entry.index] = listCursor(
      entry.record.recordKey,
      entry.record.pkHash,
    );
  const nextCursor = !hasMore
    ? null
    : instances.length === 1
      ? after[0]!
      : encodeBase64UrlUtf8(
          JSON.stringify({
            kind: "local-records",
            stream,
            instances,
            after: after.map((key) => key ?? null),
          }),
        );
  return {
    data: page
      .map(({ index, record }) => localRecord(instances[index]!, record))
      .filter(visible),
    hasMore,
    nextCursor,
    ...(withTotal && { total }),
  };
}

/**
 * Applies the grant's field projection to a record's data for the response
 * body. Callers MUST filter by time_constraint against the record's
 * unprojected data BEFORE calling this — projecting first would strip the
 * time_constraint field before it can be compared, silently breaking the
 * filter for any grant whose fields don't happen to include that field.
 */
export function projectFields(
  data: Record<string, unknown>,
  fields: string[] | undefined,
): Record<string, unknown> {
  if (!fields) return data;
  const projected: Record<string, unknown> = {};
  for (const field of fields) {
    if (field in data) projected[field] = data[field];
  }
  return projected;
}

/** Query-backed frozen history for grant listing and changes. */
export type RecordHistory = (
  stream: string,
  options: ChangesSinceOptions,
) => Promise<ChangesSincePage>;

/** Run a read against the host's selected, complete copy of a granted stream. */
export type ReadLinkedRecords = <T>(
  read: (reader: {
    recordQuery: RecordQuery;
    recordHistory?: RecordHistory;
  }) => Promise<T>,
) => Promise<T>;

export type GrantRecordReader = (input: {
  sourceId: string;
  stream: string;
  instanceIds: readonly string[];
}) => Promise<ReadLinkedRecords | undefined>;

/** What a validated list request resolved to, before any rows are read. */
export interface RecordListPlan {
  readonly query: ReturnType<typeof parseRecordQuery>;
  readonly stream: string;
  readonly context: PdppTokenContext;
  readonly scope: ReturnType<typeof resolveReadScope>;
  /** Connections this read may touch: authorized, owned and declaring the stream. */
  readonly instanceIds: string[];
  /** List order (spec-core §8 "Stable sort"). */
  readonly sort?: ListSort;
  /** This RS's blob endpoint, for `fetch_url`. */
  readonly blobBase?: string;
  /** Owner `expand[]` relations; every reader serves them (spec-core §8). */
  readonly expansions: readonly ResolvedExpansion[];
  /**
   * Owner range filters (spec-core §8): decides which records the list
   * contains. Absent when the request carries none.
   */
  readonly ownerFilter?: OwnerRangePredicate;
}

/**
 * Everything a host supplies to serve a PDPP record listing. The handler
 * never learns which host it runs on: the host resolves the credential
 * (before the call) and the owner's source scope (through `ownerInstances`).
 */
export interface PdppRecordListPorts {
  /** Absent reads as unknown, which refuses every read. */
  accountMode?: Pick<OwnedAccountStorageMode, "read">;
  /** The linked query a switched account reads through. */
  recordQuery?: RecordQuery;
  recordHistory?: RecordHistory;
  /** Optional host reader, selected after the client's effective scope is resolved. */
  grantRecordReader?: GrantRecordReader;
  declarations: StreamDeclarationRegistry;
  /**
   * The connections an owner context may read, with the request's optional
   * `source` already applied: narrowing only, never widening. Throws a
   * PdppError to refuse a `source` the context does not cover.
   */
  ownerInstances(
    context: PdppTokenContext,
    source: string | undefined,
  ): string[];
  /** Refuse a client read when one of its connections is unavailable. */
  requireRegisteredConnections?(instanceIds: string[]): void;
  /** The unswitched account's reader. Absent where no legacy store exists. */
  legacy?(plan: RecordListPlan): Promise<Record<string, unknown>>;
  /**
   * Seals every page cursor and `changes_since` token this read issues and
   * opens every one it receives. Hosts pass one keyed by a persisted secret.
   */
  cursorSeal?: CursorSeal;
  /**
   * Called once the request's query, scope, instances and cursors have all
   * been accepted and before any storage read. A host charges its read
   * budget here; throwing refuses the read.
   */
  admit?(): void;
}

export interface RecordListResult {
  readonly body: Record<string, unknown>;
  /** True when the read belongs in the client access feed. */
  readonly feed: boolean;
}

/**
 * The single read behind `GET /v1/streams/:stream/records`.
 *
 * Throws a PdppError for every refusal; the host frames it. The context must
 * already be authenticated and active.
 */
export async function listPdppRecords(
  ports: PdppRecordListPorts,
  input: {
    readonly url: string;
    readonly stream: string;
    readonly context: PdppTokenContext;
    /** The request's `Prefer` header, where it may ask for a `count`. */
    readonly prefer?: string | null;
    /** This RS's blob endpoint, for `fetch_url`; absent where none is served. */
    readonly blobBase?: string;
  },
): Promise<RecordListResult> {
  const { context, stream } = input;
  const owner = context.tokenKind === "owner";
  const requested = parseRecordQuery(
    input.url,
    "listRecords",
    context.tokenKind,
  );
  if (!owner && requested.source !== undefined) {
    throw new PdppError(
      "invalid_request",
      "Parameter 'source' applies to owner reads only",
      { param: "source" },
    );
  }
  if (requested.instanceId !== undefined) {
    throw new PdppError(
      "invalid_request",
      "Unsupported query parameter 'instance_id'",
      { param: "instance_id" },
    );
  }
  const localQuery = localRecordsFor(ports);

  const { declaration, ownerInstanceIds } = readDeclaration(
    ports,
    context,
    stream,
    requested.source,
  );
  const ownerProjection = owner
    ? resolveOwnerProjection({
        instanceIds: ownerInstanceIds,
        declarationFor: (instance) =>
          ports.declarations.forInstance(instance, stream),
        fallback:
          typeof declaration === "function" ? declaration() : declaration,
        fields: requested.fields,
        view: requested.view,
      })
    : undefined;
  const requestedFields = ownerProjection
    ? ownerProjection.fields
    : requested.fields;
  const scope = {
    ...resolveReadScope(context, stream, declaration, requestedFields),
    ...(ownerProjection && { fieldsFor: ownerProjection.fieldsFor }),
  };
  const instanceIds = owner ? ownerInstanceIds : scope.instanceIds;
  // spec-core §8 "Expansion": only an owner token reaches this point with
  // `expand[]` (a client token was refused by the parser, before any
  // declaration lookup); an undeclared relation is 400 `invalid_expand`.
  const expansions = owner
    ? resolveExpansions(
        typeof declaration === "function" ? declaration() : declaration,
        requested,
        (related) =>
          (instanceIds[0] !== undefined
            ? ports.declarations.forInstance(instanceIds[0], related)
            : undefined) ?? ports.declarations.get(related),
      )
    : [];
  // spec-core §8: an owner range filter is served only for what the stream's
  // current serving metadata declares; anything else is a 400.
  // Every owned instance in scope has to declare it (see the resolver).
  const ownerFilter = owner
    ? resolveOwnerRangeFiltersForInstances(
        requested.rangeFilters,
        ownerInstanceIds.length > 0
          ? ownerInstanceIds.map((instance) =>
              ports.declarations.forInstance(instance, stream),
            )
          : [typeof declaration === "function" ? declaration() : declaration],
      )
    : undefined;
  if (!owner) ports.requireRegisteredConnections?.(instanceIds);
  if (owner && instanceIds.length === 0) {
    throw new PdppError(
      "grant_stream_not_allowed",
      "Owner token is not scoped to a currently owned instance",
    );
  }

  // spec-core §8 "List records": a page cursor is bound to the grant (owner:
  // subject and effective scope), stream, `fields`, `order`, every filter,
  // any `changes_since` token and the `PDPP-Version` contract; a sync token
  // to the same context minus its input token. Mismatch → `invalid_cursor`
  // (§9 RS item 21). Tokens are sealed so they reveal no position.
  const seal = ports.cursorSeal ?? defaultCursorSeal();
  // The connections an owner's token reaches now, and the token's own fixed
  // limit. A list or `null` inside a list, so that no limit can equal a
  // resolved set as v1.77 bound it.
  const resolvedSet = owner ? [...new Set(instanceIds)].sort() : undefined;
  const tokenLimit = [
    context.instanceIds ? [...new Set(context.instanceIds)].sort() : null,
  ];
  const boundTo = (ownerScope: unknown): unknown[] => [
    PDPP_VERSION,
    owner
      ? [
          "owner",
          context.subjectId ?? null,
          context.sourceId ?? null,
          ownerScope,
        ]
      : ["grant", context.grant?.grant_id ?? null],
    stream,
    // For a `view`, the binding includes the resolved field set (§8).
    requested.view ?? null,
    requestedFields ?? null,
    requested.order,
    requested.source ?? null,
    // Appended only when expanding, so a plain read binds as it always did.
    ...(expansions.length > 0 ? [expansionBinding(expansions)] : []),
    // Likewise only when filtering: a cursor serves the filters it was
    // issued under and no other set (spec-core §8 "List records").
    ...(requested.rangeFilters.length > 0
      ? [["filter", rangeFilterBinding(requested.rangeFilters)]]
      : []),
  ];
  // A sync token, and a page cursor of a running sync, bind the token's own
  // limit outside: a token of another scope gets 400. The connections it
  // resolves to now are inside the seal: they can change under the same token
  // (one is removed, a whole store is restored), and the client must then hear
  // 410 `cursor_expired` and start again from `beginning` (RS-20b). A plain
  // page cursor binds the resolved set, as v1.77 did, and answers 400: the
  // keyset fallback's cursor over one connection names none, so a replay over
  // another set would skip rows.
  const syncRead = requested.changesSince !== undefined;
  const binding = boundTo(tokenLimit);
  const pageOf = (outer: unknown[]) => [
    ...outer,
    requested.changesSince ?? null,
  ];
  const pageBinding = pageOf(syncRead ? binding : boundTo(resolvedSet));
  // The resolved set as minted into a sync token or a sync page cursor;
  // undefined where those tokens carry none.
  const sessionSet = (kind: "sync" | "page") =>
    owner && (kind === "sync" || syncRead)
      ? JSON.stringify(resolvedSet)
      : undefined;
  const withSet = (kind: "sync" | "page", inner: string) => {
    const set = sessionSet(kind);
    return set === undefined ? inner : JSON.stringify([set, inner]);
  };
  const withoutSet = (kind: "sync" | "page", opened: string) => {
    const set = sessionSet(kind);
    if (set === undefined) return opened;
    let parts: unknown;
    try {
      parts = JSON.parse(opened);
    } catch {
      parts = undefined;
    }
    if (
      !Array.isArray(parts) ||
      parts.length !== 2 ||
      typeof parts[0] !== "string" ||
      typeof parts[1] !== "string"
    ) {
      // A sealed sync token without the set predates this format: the
      // client starts again from `beginning` (spec-core §4), as for the
      // seal's own legacy tokens.
      throw kind === "sync"
        ? new PdppError(
            "cursor_expired",
            "changes_since token predates this server's token format; start again from beginning",
          )
        : new PdppError(
            "invalid_cursor",
            "Cursor token is malformed, unrecognized, or was used with a different grant or query context",
          );
    }
    if (parts[0] !== set) {
      throw new PdppError(
        "cursor_expired",
        "changes_since token was issued for another set of connections; start again from beginning",
      );
    }
    return parts[1];
  };
  // Up to v1.77 a sync token named the resolved set in the outer binding and
  // nowhere inside. One that still opens under today's set is served, so an
  // update does not end every stored sync link.
  const openToken = async (
    kind: "sync" | "page",
    token: string,
  ): Promise<string> => {
    let opened: string;
    try {
      opened = await seal.open(
        kind,
        kind === "sync" ? binding : pageBinding,
        token,
      );
    } catch (error) {
      if (
        sessionSet(kind) === undefined ||
        !(error instanceof PdppError) ||
        error.code !== "invalid_cursor"
      )
        throw error;
      const earlier = boundTo(resolvedSet);
      return seal.open(
        kind,
        kind === "sync" ? earlier : pageOf(earlier),
        token,
      );
    }
    return withoutSet(kind, opened);
  };
  const query = {
    ...requested,
    // `beginning` is not a token: it is bound only when used (spec-core §4).
    changesSince:
      requested.changesSince === undefined ||
      requested.changesSince === "beginning"
        ? requested.changesSince
        : await openToken("sync", requested.changesSince),
    cursor:
      requested.cursor === undefined
        ? undefined
        : await openToken("page", requested.cursor),
  };
  const sealBody = async (body: Record<string, unknown>) => ({
    ...body,
    ...(typeof body.next_cursor === "string" && {
      next_cursor: await seal.seal(
        "page",
        pageBinding,
        withSet("page", body.next_cursor),
      ),
    }),
    ...(typeof body.next_changes_since === "string" && {
      next_changes_since: await seal.seal(
        "sync",
        binding,
        withSet("sync", body.next_changes_since),
      ),
    }),
  });

  // spec-core §8 "Stable sort": a client list uses the grant's frozen
  // `sort_field` when present, else `(instance_id, canonical key)` in the
  // direction `order` selects (§9 RS items 2, 33).
  // An owner list uses the current declared `cursor_field`, then
  // `(instance_id, key)`, values that are not valid RFC 3339 last (§8).
  const ownerCursorField =
    owner && typeof declaration !== "function"
      ? declaration?.cursorField
      : undefined;
  const sort: ListSort | undefined = owner
    ? ownerCursorField
      ? { by: "field", field: ownerCursorField }
      : { by: "key" }
    : scope.streamGrant?.sort_field
      ? { by: "field", field: scope.streamGrant.sort_field }
      : { by: "key" };

  ports.admit?.();

  const candidate = grantUsesLockedRules(context.grant);
  const warnings: { code: string; message: string; param?: string }[] = [];
  if (query.clamped)
    warnings.push({ code: "limit_clamped", message: "limit clamped to 100" });

  const linked =
    context.grant && !owner
      ? await ports.grantRecordReader?.({
          sourceId: context.grant.source.id,
          stream,
          instanceIds,
        })
      : undefined;
  const readLocal: ReadLinkedRecords | undefined =
    linked ??
    (localQuery &&
      ((read) =>
        read({ recordQuery: localQuery, recordHistory: ports.recordHistory })));
  if (readLocal) {
    // A count is the whole stream across the read's connections, never the
    // page. Only the owner's plain listing has that one filter to count over;
    // a grant's visibility and a change feed have no such total.
    const wantsCount = requestedCountGrade(input.prefer) !== "none";
    const countable = owner && query.changesSince === undefined;
    if (wantsCount && !countable) {
      warnings.push({
        code: "count_downgraded",
        message: "No exact count is available for this read",
        param: "count",
      });
    }
    const page = await readLocal(({ recordQuery, recordHistory }) =>
      localRecordPage(
        recordQuery,
        stream,
        instanceIds,
        query,
        scope.streamGrant,
        owner,
        recordHistory,
        candidate,
        owner ? scope.fields : scope.streamGrant?.fields,
        wantsCount && countable,
        sort,
        ownerFilter,
      ),
    );
    const count =
      page.total === undefined
        ? undefined
        : ({ kind: "exact", value: page.total } as const);
    return {
      feed: true,
      body: await sealBody({
        object: "list",
        has_more: page.hasMore,
        ...(page.nextCursor !== null && { next_cursor: page.nextCursor }),
        ...(page.nextChangesSince !== undefined && {
          next_changes_since: page.nextChangesSince,
        }),
        data: await Promise.all(
          page.data.map(async (row) => {
            const json = localRecordJson(
              stream,
              // AS item 29: a client sees its pairwise handle.
              { ...row, instance: clientHandleFor(context, row.instance) },
              scope.fieldsFor?.(row.instance) ?? scope.fields,
              owner ? "owner" : "client",
              input.blobBase,
            );
            return expansions.length > 0 && localQuery && !row.deleted
              ? {
                  ...json,
                  expanded: await expandedMember(
                    recordQueryChildren(localQuery),
                    { instance: row.instance, recordKey: row.recordKey },
                    expansions,
                    input.blobBase,
                  ),
                }
              : json;
          }),
        ),
        ...((count || warnings.length > 0) && {
          meta: {
            ...(count && { count }),
            ...(warnings.length > 0 && { warnings }),
          },
        }),
      }),
    };
  }

  if (!ports.legacy) {
    throw new PdppError(
      "STREAM_READ_UNAVAILABLE",
      "No legacy reader is available for this account",
    );
  }
  return {
    feed: query.changesSince === undefined,
    body: await sealBody(
      await ports.legacy({
        query,
        stream,
        context,
        scope,
        instanceIds,
        sort,
        blobBase: input.blobBase,
        expansions,
        ownerFilter,
      }),
    ),
  };
}

/**
 * The fields an owner `view=<id>` resolves to: the view's fields of this
 * stream plus its schema-required fields (spec-core §4 "Absent and null
 * fields"; §8 "List records" `view`). Undefined without a view. An unknown
 * view is a 400.
 */
export function ownerViewFields(
  declaration: StreamDeclaration | undefined,
  view: string | undefined,
): string[] | undefined {
  if (view === undefined) return undefined;
  const found = declaration?.views?.find((candidate) => candidate.id === view);
  if (!found) {
    throw new PdppError("invalid_request", `Unknown view '${view}'`, {
      param: "view",
    });
  }
  return [
    ...new Set([...found.fields, ...(declaration?.requiredFields ?? [])]),
  ];
}

/**
 * What an owner read serves, resolved against the declaration of each instance
 * the read covers.
 *
 * An owner token can cover instances of several sources, and each source
 * declares the stream itself, so nothing about a row's projection may come from
 * the first candidate:
 *
 * - `fieldsFor(instance)` is the request's `fields` plus the schema-required
 *   fields of the declaration that governs that instance (spec-core "Effective
 *   projection": "For an owner token, the effective projection is the read's
 *   `fields` or resolved `view` projection plus schema-required fields"; 8.L2223e).
 * - A requested field that no covered declaration declares is `unknown_field`
 *   (400): "Owner-token current-capability read requests a field absent from
 *   the current stream schema" (8.L2416a).
 * - Core is silent on a read over declarations that disagree: one declares a
 *   requested field or view and another does not, or a view resolves to
 *   different fields. Answering from either would be a guess, so that read is
 *   refused with `invalid_request` and a message naming the disagreement; the
 *   owner narrows it with `source`.
 *
 * `fields` is the request-level list that binds cursors and sync tokens.
 */
export interface OwnerProjection {
  readonly fields: string[] | undefined;
  fieldsFor(instance: string): string[] | undefined;
}

export function resolveOwnerProjection(input: {
  readonly instanceIds: readonly string[];
  readonly declarationFor: (instance: string) => StreamDeclaration | undefined;
  /** The declaration the read falls back to when no covered instance has one. */
  readonly fallback?: StreamDeclaration;
  readonly fields?: string[];
  readonly view?: string;
}): OwnerProjection {
  const covered = [...new Set(input.instanceIds)];
  const declarations = [
    ...new Set(
      covered
        .map((instance) => input.declarationFor(instance))
        .filter((d): d is StreamDeclaration => d !== undefined),
    ),
  ];
  const passThrough: OwnerProjection = {
    fields: input.fields,
    fieldsFor: () => input.fields,
  };
  if (declarations.length === 0) {
    // No covered instance: the caller refuses the read for that reason. An
    // unknown view still answers as it always has.
    if (input.view !== undefined) ownerViewFields(input.fallback, input.view);
    return passThrough;
  }

  if (input.view !== undefined) {
    const resolved = declarations.map((declaration) =>
      ownerViewFields(declaration, input.view)!,
    );
    const first = resolved[0]!;
    if (
      resolved.some(
        (fields) =>
          fields.length !== first.length ||
          fields.some((field) => !first.includes(field)),
      )
    )
      throw new PdppError(
        "invalid_request",
        `View '${input.view}' resolves to different fields for the sources this read covers; narrow the read with source`,
        { param: "view" },
      );
    return { fields: first, fieldsFor: () => first };
  }

  const requested = input.fields;
  if (requested === undefined)
    return { fields: undefined, fieldsFor: () => undefined };

  const declares = (declaration: StreamDeclaration, field: string) =>
    declaration.declaredFields === undefined ||
    declaration.declaredFields.includes(field);
  const unknown = requested.filter((field) =>
    declarations.every((declaration) => !declares(declaration, field)),
  );
  if (unknown.length > 0)
    throw new PdppError(
      "unknown_field",
      `Unknown field(s) for this stream: ${unknown.join(", ")}`,
      { param: "fields" },
    );
  const split = requested.filter((field) =>
    declarations.some((declaration) => !declares(declaration, field)),
  );
  if (split.length > 0)
    throw new PdppError(
      "invalid_request",
      `Field(s) ${split.join(", ")} are declared by some but not all of the sources this read covers; narrow the read with source`,
      { param: "fields" },
    );
  return {
    fields: requested,
    fieldsFor: (instance) => [
      ...new Set([
        ...requested,
        ...(input.declarationFor(instance)?.requiredFields ?? []),
      ]),
    ],
  };
}

let fallbackSeal: CursorSeal | undefined;
/** A process-lifetime seal for a host that wires none (tests, harnesses). */
function defaultCursorSeal(): CursorSeal {
  return (fallbackSeal ??= createCursorSeal());
}

/** Read the mode once per request. A switched read never uses legacy rows. */
function localRecordsFor(ports: PdppRecordListPorts): RecordQuery | undefined {
  const mode = ports.accountMode?.read() ?? "unknown";
  if (mode === "unknown")
    throw new PdppError(
      "ACCOUNT_MODE_UNKNOWN",
      "The account mode is not known yet",
    );
  if (mode === "unswitched") return undefined;
  if (!ports.recordQuery) {
    throw new PdppError(
      "STREAM_READ_UNAVAILABLE",
      "Local record query is unavailable for a switched account",
    );
  }
  return ports.recordQuery;
}

/**
 * The declaration a read of `stream` is measured against.
 *
 * A client reads under its grant, which names one source. An owner reads
 * only the context's currently owned connections whose source declares the
 * stream. The declaration only answers whether that stream exists; records
 * carry their own shape.
 */
function readDeclaration(
  ports: PdppRecordListPorts,
  context: PdppTokenContext,
  stream: string,
  source: string | undefined,
): {
  declaration:
    StreamDeclaration | undefined | (() => StreamDeclaration | undefined);
  ownerInstanceIds: string[];
} {
  if (context.tokenKind !== "owner") {
    // Looked up only after the grant checks (spec-core §4 "Effective
    // projection"; RS item 32).
    return {
      declaration: () =>
        ports.declarations.get(stream, context.grant?.source.id),
      ownerInstanceIds: [],
    };
  }
  const ownerInstanceIds = ports
    .ownerInstances(context, source)
    .filter((instance) => ports.declarations.forInstance(instance, stream));
  const declaration =
    ownerInstanceIds.length > 0
      ? ports.declarations.forInstance(ownerInstanceIds[0]!, stream)
      : ports.declarations.get(stream);
  return { declaration, ownerInstanceIds };
}

/**
 * `PDPP-Version` negotiation for a Core RS operation (spec-core §8 "API
 * versioning"). Returns the selected contract, or throws the 400 the spec
 * names: `invalid_request` for a malformed field, `unsupported_version` for
 * a valid identifier this server does not implement. Both carry
 * `param: "PDPP-Version"`. A failed negotiation selects no contract, so the
 * caller MUST omit `PDPP-Version` from the error response.
 */
export function assertSupportedPdppVersion(
  requested: string | null | undefined,
): string {
  const result = negotiatePdppVersion(requested);
  if (!result.ok) {
    throw new PdppError(result.code, result.message, {
      param: "PDPP-Version",
    });
  }
  return result.selected;
}

/** The connector a registered source id names: its last path segment. */
export function connectorOfSourceId(sourceId: string): string | undefined {
  return sourceId.split("/").filter(Boolean).at(-1);
}

/** What a host knows about the sources it serves. */
export interface SourceLookup {
  /** The source id a connector id stands for; absent when none is held. */
  sourceIdForConnector(connector: string): string | undefined;
}

/**
 * The source a request's `source` names: a connector id the host maps to its
 * source id, or any other string as given. A source id is never derived from
 * another string by its shape, so a string no host mapping accepts names no
 * source and the read refuses it like a source the caller may not read.
 */
export function resolveOwnerSource(
  source: string,
  lookup: SourceLookup,
): string {
  return lookup.sourceIdForConnector(source) ?? source;
}

/** SQLite BINARY collation compares unsigned UTF-8 bytes, then length. */
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}
