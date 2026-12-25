import { PdppError } from "../errors/pdpp-catalog.js";
import { parseTime, type ParsedTime, type TimeType } from "../pdpp/time.js";
import type { StreamDeclaration } from "../storage/pdpp-records/stream-declaration.js";

/**
 * Owner range filters (spec-core §8 "List records"): "Owner-token
 * current-capability reads MAY accept ... range filters explicitly declared by
 * current serving metadata", and "range filters (`gte`, `gt`, `lte`, `lt`)
 * apply only to fields declared in `query.range_filters`. On a `date` or
 * `date-time` field, they use the validity and comparison rules in Time
 * constraint semantics, and an invalid value returns 400 `invalid_request`."
 *
 * The owner's stream metadata reports `query.range_filters` whole (§8 "Get
 * stream metadata"); this module serves exactly that and nothing else. An
 * exact filter stays refused by the query parser, because the signed
 * declaration says this server does not offer it.
 */

export const RANGE_OPERATORS = ["gte", "gt", "lte", "lt"] as const;
export type RangeOperator = (typeof RANGE_OPERATORS)[number];

/** One `filter[{field}][{op}]={value}` parameter, before any declaration is read. */
export interface RangeFilterRequest {
  readonly field: string;
  readonly op: RangeOperator;
  readonly value: string;
}

/** A record's data, as the read paths hand it to a visibility predicate. */
export type OwnerRangePredicate = (row: {
  readonly data: Record<string, unknown>;
}) => boolean;

/** The key a `filter[...]` parameter makes: `filter[{field}][{op}]`. */
const RANGE_KEY = /^filter\[([^\][]+)\]\[([^\][]+)\]$/;

/**
 * The range filter a query key names, or `undefined` when the key is not the
 * `filter[{field}][{op}]` shape with a range operator. Everything else that
 * starts with `filter` (the exact form, an unknown operator, nested brackets)
 * is not a range filter and is refused as an unsupported parameter.
 */
export function rangeFilterKey(
  key: string,
): { field: string; op: RangeOperator } | undefined {
  const match = RANGE_KEY.exec(key);
  if (!match) return undefined;
  const op = match[2]!;
  return (RANGE_OPERATORS as readonly string[]).includes(op)
    ? { field: match[1]!, op: op as RangeOperator }
    : undefined;
}

const invalid = (message: string, field: string, op: string) =>
  new PdppError("invalid_request", message, {
    param: `filter[${field}][${op}]`,
  });

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The operators the declaration lists for `field`, or `undefined` when none. */
function declaredOperators(
  declaration: StreamDeclaration,
  field: string,
): readonly unknown[] | undefined {
  const filters = declaration.query?.range_filters;
  if (!isRecord(filters) || !Object.hasOwn(filters, field)) return undefined;
  const operators = filters[field];
  return Array.isArray(operators) ? operators : undefined;
}

/** What a declared field compares as: a time of one type, or a number. */
type FieldKind = TimeType | "number";

/**
 * How a declared field compares, from the stream's schema: `date` or
 * `date-time` for a (nullable) string with that format (spec-core §8, Time
 * constraint semantics), `number` for a (nullable) integer or number, else
 * `undefined`. A plain string, a boolean or a composite has no comparison
 * the spec defines, so it is not served.
 */
function fieldKind(
  declaration: StreamDeclaration,
  field: string,
): FieldKind | undefined {
  const properties = declaration.schema?.properties;
  const property = isRecord(properties) ? properties[field] : undefined;
  if (!isRecord(property)) return undefined;
  const types = (
    typeof property.type === "string" ? [property.type] : property.type
  ) as unknown;
  if (!Array.isArray(types)) return undefined;
  const present = types.filter((t) => t !== "null");
  if (present.length !== 1) return undefined;
  if (present[0] === "integer" || present[0] === "number") return "number";
  if (present[0] !== "string") return undefined;
  return property.format === "date" || property.format === "date-time"
    ? property.format
    : undefined;
}

const NUMBER = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/;

/** A filter bound as a finite number, or `null`. */
function parseNumber(value: string): number | null {
  if (!NUMBER.test(value)) return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

/** How a stored value orders against a bound: -1, 0, 1, or null when it cannot. */
type Compare = (stored: unknown) => -1 | 0 | 1 | null;

/**
 * The comparison of one condition, with the bound parsed once (the predicate
 * runs on every record a page examines), or `null` when the bound is not a
 * valid value of the field's kind.
 */
function comparisonFor(kind: FieldKind, value: string): Compare | null {
  if (kind === "number") {
    const bound = parseNumber(value);
    if (bound === null) return null;
    return (stored) =>
      typeof stored === "number" && Number.isFinite(stored)
        ? stored < bound
          ? -1
          : stored > bound
            ? 1
            : 0
        : null;
  }
  const bound = parseTime(value, kind);
  if (bound === null) return null;
  return (stored) => {
    const parsed = parseTime(stored, kind);
    return parsed === null ? null : compareParsed(parsed, bound);
  };
}

/**
 * Validates the requested filters against the stream's current serving
 * metadata and returns the one predicate that decides every record, or
 * `undefined` when no filter was requested. Every refusal is the spec's 400:
 * `unknown_field` for a field the stream does not have, `invalid_request` for
 * a field or operator the metadata does not offer and for a value that is not
 * valid for the field's kind. Conditions combine with AND.
 *
 * A stored value that is absent, null or not valid for the field's kind never
 * matches (it stays in the unfiltered list).
 */
export function resolveOwnerRangeFilters(
  requested: readonly RangeFilterRequest[],
  declaration: StreamDeclaration | undefined,
): OwnerRangePredicate | undefined {
  if (requested.length === 0) return undefined;
  const conditions: { field: string; op: RangeOperator; compare: Compare }[] =
    [];
  for (const { field, op, value } of requested) {
    if (!declaration) {
      throw invalid("Stream declares no range filters", field, op);
    }
    const operators = declaredOperators(declaration, field);
    if (operators === undefined) {
      const known = declaration.schema?.properties;
      if (isRecord(known) && !Object.hasOwn(known, field)) {
        throw new PdppError(
          "unknown_field",
          `Unknown field '${field}' for stream '${declaration.name}'`,
          { param: `filter[${field}][${op}]` },
        );
      }
      throw invalid(
        `Field '${field}' is not declared in query.range_filters of stream '${declaration.name}'`,
        field,
        op,
      );
    }
    if (!operators.includes(op)) {
      throw invalid(
        `Operator '${op}' is not declared for field '${field}' in query.range_filters`,
        field,
        op,
      );
    }
    const kind = fieldKind(declaration, field);
    if (kind === undefined) {
      throw invalid(
        `Field '${field}' is not a date, date-time, integer or number field, so no range comparison is defined for it`,
        field,
        op,
      );
    }
    const compare = comparisonFor(kind, value);
    if (compare === null) {
      throw invalid(
        `filter[${field}][${op}] must be ${kind === "number" ? "a finite number" : kind === "date" ? "a valid RFC 3339 full-date" : "a valid RFC 3339 date-time with an offset"}`,
        field,
        op,
      );
    }
    conditions.push({ field, op, compare });
  }
  return (row) =>
    conditions.every(({ field, op, compare }) => {
      const order = compare(row.data[field]);
      if (order === null) return false;
      switch (op) {
        case "gte":
          return order >= 0;
        case "gt":
          return order > 0;
        case "lte":
          return order <= 0;
        case "lt":
          return order < 0;
      }
    });
}

/**
 * The same, for a read that spans several owned instances of one stream, each
 * with its own declaration. spec-core §8: range filters "apply only to fields
 * declared in `query.range_filters`" of the metadata that serves the records,
 * and one instance's metadata cannot declare a field for another's records.
 * So every instance in scope must accept every filter, else the read is
 * refused with that instance's refusal.
 *
 * Accepting a value means parsing it as the field's kind in that instance, and
 * no string is both a number, a `date` and a `date-time`; so the instances
 * that all accept the filter agree on its kind, and one predicate decides the
 * records of all of them.
 */
export function resolveOwnerRangeFiltersForInstances(
  requested: readonly RangeFilterRequest[],
  declarations: readonly (StreamDeclaration | undefined)[],
): OwnerRangePredicate | undefined {
  if (declarations.length === 0) {
    return resolveOwnerRangeFilters(requested, undefined);
  }
  const predicates = declarations.map((declaration) =>
    resolveOwnerRangeFilters(requested, declaration),
  );
  return predicates[0];
}

/** The order of two parsed times, as `compareTime` decides it. */
function compareParsed(a: ParsedTime, b: ParsedTime): -1 | 0 | 1 {
  if (a.seconds !== b.seconds) return a.seconds < b.seconds ? -1 : 1;
  const width = Math.max(a.fraction.length, b.fraction.length);
  const left = a.fraction.padEnd(width, "0");
  const right = b.fraction.padEnd(width, "0");
  return left === right ? 0 : left < right ? -1 : 1;
}

/**
 * What a page cursor binds of the filters (§8: "every `filter[...]`"): the
 * conditions, sorted, so the same set in another order is the same context.
 */
export function rangeFilterBinding(
  requested: readonly RangeFilterRequest[],
): string[][] {
  return requested
    .map(({ field, op, value }) => [field, op, value])
    .sort((a, b) => (a.join("\u0000") < b.join("\u0000") ? -1 : 1));
}
