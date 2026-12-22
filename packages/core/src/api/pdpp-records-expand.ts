import { PdppError } from "../errors/pdpp-catalog.js";
import type { RecordQuery } from "../localdb/query.js";
import type { StreamDeclaration } from "../storage/pdpp-records/stream-declaration.js";
import {
  type LocalRecord,
  localRecord,
  localRecordJson,
} from "./pdpp-records-list.js";

/**
 * Owner-token `expand[]` (spec-core §8 "List records", "Get a single record").
 *
 * Core fixes only that expanded relations appear under the `expanded` key on
 * the parent record. The value shape is the PDPP reference implementation's
 * (data-connect reference-implementation/server records.ts
 * `assignExpansionToParentRow`): `has_many` is
 * `{ object: "list", data: [records], has_more }`, `has_one` is one record or
 * `null`. Children are the related stream's records of the parent's own
 * instance whose foreign key equals the parent key, ordered by the child
 * stream's cursor field (absent last) then key, so expansion never widens the
 * owner's read scope.
 */
export interface ResolvedExpansion {
  readonly name: string;
  readonly stream: string;
  readonly foreignKey: string;
  readonly cardinality: "has_many" | "has_one";
  readonly limit: number;
  readonly cursorField?: string;
}

const DEFAULT_EXPAND_LIMIT = 10;
const DEFAULT_EXPAND_MAX_LIMIT = 50;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const invalidExpand = (message: string, param = "expand[]") =>
  new PdppError("invalid_expand", message, { param });

/** A positive safe integer from a number or integer string, else null. */
function integerOf(value: unknown): number | null {
  const n =
    typeof value === "number"
      ? value
      : typeof value === "string" && /^[0-9]+$/.test(value.trim())
        ? Number(value.trim())
        : NaN;
  return Number.isSafeInteger(n) ? n : null;
}

/**
 * The limits a declared capability applies, or null when a declared limit is
 * not a positive integer or the default exceeds the maximum (reference
 * `resolveConfiguredExpandLimits`).
 */
function configuredLimits(capability: Record<string, unknown>) {
  const declaredDefault =
    capability.default_limit === undefined
      ? undefined
      : integerOf(capability.default_limit);
  const declaredMax =
    capability.max_limit === undefined
      ? undefined
      : integerOf(capability.max_limit);
  if (declaredDefault === null || declaredMax === null) return null;
  const max =
    declaredMax ??
    Math.max(DEFAULT_EXPAND_MAX_LIMIT, declaredDefault ?? DEFAULT_EXPAND_LIMIT);
  const def = declaredDefault ?? Math.min(DEFAULT_EXPAND_LIMIT, max);
  return def > 0 && max > 0 && def <= max ? { def, max } : null;
}

/**
 * The relations a request expands, each checked against the stream's current
 * declaration (reference `normalizeExpandRequest`): expandable only if listed
 * under both `relationships` and `query.expand`, and only when the related
 * stream is declared. Every refusal is 400 `invalid_expand`.
 */
export function resolveExpansions(
  declaration: StreamDeclaration | undefined,
  request: {
    readonly expand: readonly string[];
    readonly expandLimits: Readonly<Record<string, string>>;
  },
  relatedDeclaration: (stream: string) => StreamDeclaration | undefined,
): ResolvedExpansion[] {
  const limitNames = Object.keys(request.expandLimits);
  if (request.expand.length === 0) {
    if (limitNames.length === 0) return [];
    throw invalidExpand(
      "expand_limit requires a matching expand relation",
      `expand_limit[${limitNames[0]}]`,
    );
  }
  const expandable = isRecord(declaration?.query)
    ? declaration.query.expand
    : undefined;
  const capabilities = Array.isArray(expandable)
    ? expandable.filter(isRecord)
    : [];
  const relationships = (declaration?.relationships ?? []).filter(isRecord);
  const resolved = request.expand.map((name): ResolvedExpansion => {
    const capability = capabilities.find((c) => c.name === name);
    const relation = relationships.find((r) => r.name === name);
    if (
      name.includes(".") ||
      !capability ||
      !relation ||
      typeof relation.stream !== "string" ||
      typeof relation.foreign_key !== "string" ||
      relation.foreign_key === "" ||
      (relation.cardinality !== "has_many" &&
        relation.cardinality !== "has_one")
    ) {
      throw invalidExpand(`Unsupported expand relation '${name}'`);
    }
    const related = relatedDeclaration(relation.stream);
    if (!related) {
      throw invalidExpand(
        `Expand relation '${name}' targets unknown stream '${relation.stream}'`,
      );
    }
    const limits = configuredLimits(capability);
    if (!limits) {
      throw invalidExpand(
        `Expand relation '${name}' has invalid configured limits`,
      );
    }
    let limit = limits.def;
    const asked = request.expandLimits[name];
    if (asked !== undefined) {
      const param = `expand_limit[${name}]`;
      if (relation.cardinality !== "has_many") {
        throw invalidExpand(
          `expand_limit is only valid for has_many relations; '${name}' is has_one`,
          param,
        );
      }
      const parsed = integerOf(asked);
      if (parsed === null || parsed <= 0) {
        throw invalidExpand(`${param} must be a positive integer`, param);
      }
      if (parsed > limits.max) {
        throw invalidExpand(`${param} exceeds max_limit ${limits.max}`, param);
      }
      limit = parsed;
    }
    return {
      name,
      stream: relation.stream,
      foreignKey: relation.foreign_key,
      cardinality: relation.cardinality,
      limit,
      ...(related.cursorField && { cursorField: related.cursorField }),
    };
  });
  for (const name of limitNames) {
    if (!request.expand.includes(name)) {
      throw invalidExpand(
        `expand_limit[${name}] requires a matching expand relation`,
        `expand_limit[${name}]`,
      );
    }
  }
  return resolved;
}

/** Stable key under which a cursor binds the expansion it was issued for. */
export function expansionBinding(
  expansions: readonly ResolvedExpansion[],
): unknown[] {
  return expansions.map((e) => [e.name, e.limit]);
}

const compareCodePoints = (a: string, b: string) => {
  const x = [...a];
  const y = [...b];
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i]!.codePointAt(0)! - y[i]!.codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
};

/**
 * Every live record of `stream` in one instance. Each reader the account can
 * be on supplies one, so expansion means the same on all of them.
 */
export type ChildRecords = (
  instance: string,
  stream: string,
) => Promise<LocalRecord[]>;

/** Create once per request; share a complete scan, including its failure. */
export function memoizeChildRecords(load: ChildRecords): ChildRecords {
  const scans = new Map<string, Map<string, ReturnType<ChildRecords>>>();
  return (instance, stream) => {
    let byStream = scans.get(instance);
    if (!byStream) {
      byStream = new Map();
      scans.set(instance, byStream);
    }
    const previous = byStream.get(stream);
    if (previous) return previous;
    // The async wrapper also converts a synchronous reader throw to rejection.
    const pending = (async () => load(instance, stream))();
    byStream.set(stream, pending);
    return pending;
  };
}

/** The children a switched account's linked record query holds. */
export function recordQueryChildren(recordQuery: RecordQuery): ChildRecords {
  return async (instance, stream) => {
    const rows: LocalRecord[] = [];
    let cursor: string | undefined;
    do {
      const page = await recordQuery.listRecords({
        connectionId: instance,
        stream,
        cursor,
        limit: 100,
      });
      for (const stored of page.records)
        rows.push(localRecord(instance, stored));
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined);
    return rows;
  };
}

/** Cursor-field value first (absent last), then the record key. */
function childOrder(cursorField: string | undefined) {
  const cursor = (row: LocalRecord) => {
    const value = cursorField ? row.data[cursorField] : undefined;
    return typeof value === "string" || typeof value === "number"
      ? String(value)
      : undefined;
  };
  return (a: LocalRecord, b: LocalRecord) => {
    const x = cursor(a);
    const y = cursor(b);
    if (x !== y) {
      if (x === undefined) return 1;
      if (y === undefined) return -1;
      return compareCodePoints(x, y);
    }
    return compareCodePoints(a.recordKey, b.recordKey);
  };
}

/** The related records of one parent, as the `expanded` member. */
export async function expandedMember(
  children: ChildRecords,
  parent: { readonly instance: string; readonly recordKey: string },
  expansions: readonly ResolvedExpansion[],
  blobBase: string | undefined,
): Promise<Record<string, unknown>> {
  const member: Record<string, unknown> = {};
  for (const relation of expansions) {
    const matches = (await children(parent.instance, relation.stream)).filter(
      (row) => {
        const link = row.data[relation.foreignKey];
        return (
          (typeof link === "string" || typeof link === "number") &&
          String(link) === parent.recordKey
        );
      },
    );
    matches.sort(childOrder(relation.cursorField));
    const serve = (row: (typeof matches)[number]) =>
      localRecordJson(relation.stream, row, undefined, "owner", blobBase);
    member[relation.name] =
      relation.cardinality === "has_one"
        ? matches[0]
          ? serve(matches[0])
          : null
        : {
            object: "list",
            data: matches.slice(0, relation.limit).map(serve),
            has_more: matches.length > relation.limit,
          };
  }
  return member;
}
