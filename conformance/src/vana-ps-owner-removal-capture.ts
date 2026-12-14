type Json = Readonly<Record<string, unknown>>;
type Branch = "deleted" | "left_query";

const identities = [
  "build", "sourceDigest", "streamDigest", "ownerScopeDigest",
  "recordDigest", "controlDigest", "instanceDigest", "queryDigest",
] as const;
type Binding = Readonly<Record<(typeof identities)[number], string>>;

interface Observation extends Binding {
  readonly alias: string;
  readonly order: number;
  readonly complete: true;
}

interface RemovalTrial {
  readonly action: Observation & {
    readonly provenance: "independent-owner-change";
    readonly cause: Branch;
    readonly accepted: true;
  };
  readonly before: Observation & {
    readonly provenance: "owner-query-readback";
    readonly recordDigests: readonly string[];
  };
  readonly after: RemovalTrial["before"];
  readonly store: Observation & {
    readonly provenance: "authoritative-live-store-readback";
    readonly access: "outside-product-read-only";
    readonly recordDigests: readonly string[];
  };
  readonly tombstones: Observation & {
    readonly provenance: "ordinary-owner-tombstone-readback";
    readonly rows: readonly Json[];
  };
}

interface OwnerRemovalReceipt {
  readonly provenance: "independent-authorized-capture";
  readonly deleted: RemovalTrial;
  readonly leftQuery: RemovalTrial;
}

const roles = ["before", "action", "after", "store", "tombstones"] as const;
type Role = (typeof roles)[number];
const fields: Readonly<Record<Role, readonly string[]>> = {
  before: ["recordDigests"], action: ["cause", "accepted"], after: ["recordDigests"],
  store: ["access", "recordDigests"], tombstones: ["rows"],
};
const sources: Readonly<Record<Role, string>> = {
  before: "owner-query-readback", action: "independent-owner-change", after: "owner-query-readback",
  store: "authoritative-live-store-readback", tombstones: "ordinary-owner-tombstone-readback",
};
const legFields = [
  ...identities, "captureDigest", "actionRequestDigest", "observerDigest",
  "trial", "role", "alias", "order", "complete", "provenance",
];
const digest = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
const hasRole = (value: unknown): value is Role => roles.some((role) => role === value);

function object(value: unknown): Json | undefined {
  if (typeof value !== "object" || value === null || Object.getPrototypeOf(value) !== Object.prototype ||
      Reflect.ownKeys(value).some((key) => !("value" in (Object.getOwnPropertyDescriptor(value, key) ?? {})))) {
    return undefined;
  }
  return value as Json;
}

function exactly(obj: Json, names: readonly string[]): boolean {
  return Reflect.ownKeys(obj).length === names.length && names.every((name) => Object.hasOwn(obj, name));
}

function boundedEntries(value: unknown, max: number): readonly unknown[] | undefined {
  if (!Array.isArray(value) || value.length > max || Reflect.ownKeys(value).length !== value.length + 1) return undefined;
  const out: unknown[] = [];
  for (let i = 0; i < value.length; i++) {
    const entry = Object.getOwnPropertyDescriptor(value, String(i));
    if (!entry || !("value" in entry)) return undefined;
    out.push(entry.value);
  }
  return out;
}

function binding(value: unknown): Binding | undefined {
  const row = object(value);
  if (!row || !exactly(row, identities)) return undefined;
  const out = {} as Record<(typeof identities)[number], string>;
  for (const name of identities) {
    const detail = row[name];
    if (!digest(detail)) return undefined;
    out[name] = detail;
  }
  return out.recordDigest === out.controlDigest ? undefined : out;
}

function membership(value: unknown): readonly string[] | undefined {
  const items = boundedEntries(value, 64);
  return items && items.every(digest) && new Set(items).size === items.length ? items : undefined;
}

function dateTime(value: unknown): value is string {
  // The synthetic kit witness uses UTC seconds or milliseconds. Leave other
  // spellings unobserved rather than reformatting a saved time or fixing a date.
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)) return false;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) &&
    new Date(milliseconds).toISOString() === (value.length === 20 ? value.slice(0, -1) + ".000Z" : value);
}

function tombstone(value: unknown, selected: Binding, cause: Branch): Json | undefined {
  const entries = boundedEntries(value, 1);
  const row = entries?.length === 1 ? object(entries[0]) : undefined;
  const keys = ["id", "instance_id", "stream", "object", "deleted", "removal"];
  if (!row || !exactly(row, cause === "deleted" ? [...keys, "deleted_at", "emitted_at"] : keys) ||
      row.id !== selected.recordDigest || row.instance_id !== selected.instanceDigest ||
      row.stream !== selected.streamDigest || row.object !== "record" || row.deleted !== true ||
      row.removal !== cause) return undefined;
  const ordinary = {
    id: selected.recordDigest, instance_id: selected.instanceDigest, stream: selected.streamDigest,
    object: "record", deleted: true, removal: cause,
  } as const;
  if (cause === "left_query") return ordinary;
  return dateTime(row.deleted_at) && dateTime(row.emitted_at)
    ? { ...ordinary, deleted_at: row.deleted_at, emitted_at: row.emitted_at } : undefined;
}

function trial(legs: ReadonlyMap<Role, Json>, selected: Binding, cause: Branch): RemovalTrial | undefined {
  const before = legs.get("before");
  const change = legs.get("action");
  const after = legs.get("after");
  const store = legs.get("store");
  const tombstones = legs.get("tombstones");
  if (!before || !change || !after || !store || !tombstones ||
      change.accepted !== true || change.cause !== cause || store.access !== "outside-product-read-only") return undefined;

  const seenBefore = membership(before.recordDigests);
  const seenAfter = membership(after.recordDigests);
  const seenInStore = membership(store.recordDigests);
  const seenRow = tombstone(tombstones.rows, selected, cause);
  if (!seenBefore?.includes(selected.recordDigest) || !seenBefore.includes(selected.controlDigest) ||
      !seenAfter || !seenInStore || !seenRow) return undefined;

  const capture = (row: Json): Observation | undefined => {
    const { alias, order } = row;
    return digest(alias) && typeof order === "number" && Number.isSafeInteger(order) && order >= 0 && row.complete === true
      ? { ...selected, alias, order, complete: true } : undefined;
  };
  const first = capture(before), action = capture(change), queried = capture(after);
  const stored = capture(store), ordinary = capture(tombstones);
  if (!first || !action || !queried || !stored || !ordinary ||
      !(first.order < action.order && action.order < queried.order &&
        queried.order < stored.order && stored.order < ordinary.order)) return undefined;

  // Preserve actual digest-only memberships, including an adverse observation.
  return {
    before: { ...first, provenance: "owner-query-readback", recordDigests: seenBefore },
    action: { ...action, provenance: "independent-owner-change", cause, accepted: true },
    after: { ...queried, provenance: "owner-query-readback", recordDigests: seenAfter },
    store: { ...stored, provenance: "authoritative-live-store-readback", access: "outside-product-read-only", recordDigests: seenInStore },
    tombstones: { ...ordinary, provenance: "ordinary-owner-tombstone-readback", rows: [seenRow] },
  };
}

/**
 * Join already captured, digest-only synthetic observations. This does not
 * arrange or read a product fixture, open a store, or qualify a real run.
 * A future adapter must obtain independently attributed observations before
 * it can supply this shape; a provenance label cannot create that evidence.
 */
export function captureOwnerRemoval(ctx: unknown): OwnerRemovalReceipt | undefined {
  const source = object(ctx);
  if (!source || !exactly(source, ["kind", "binding", "captureDigest", "storeObserverDigest", "actionRequests", "observations"]) ||
      source.kind !== "synthetic-owner-removal-capture" || !digest(source.captureDigest) ||
      !digest(source.storeObserverDigest)) return undefined;
  const selected = binding(source.binding);
  const requests = object(source.actionRequests);
  const entries = boundedEntries(source.observations, roles.length * 2);
  if (!selected || !requests || !exactly(requests, ["deleted", "leftQuery"]) ||
      !digest(requests.deleted) || !digest(requests.leftQuery) || requests.deleted === requests.leftQuery ||
      entries?.length !== roles.length * 2) return undefined;

  const maps = { deleted: new Map<Role, Json>(), left_query: new Map<Role, Json>() };
  const aliases = new Set<string>();
  for (const entry of entries) {
    const row = object(entry);
    if (!row) return undefined;
    const { trial: branch, role, alias, observerDigest } = row;
    if ((branch !== "deleted" && branch !== "left_query") || !hasRole(role) ||
        !exactly(row, [...legFields, ...fields[role]]) || row.provenance !== sources[role] ||
        row.captureDigest !== source.captureDigest ||
        row.actionRequestDigest !== (branch === "deleted" ? requests.deleted : requests.leftQuery) ||
        !identities.every((field) => row[field] === selected[field]) ||
        !digest(observerDigest) || (role === "store") !== (observerDigest === source.storeObserverDigest) ||
        !digest(alias) || aliases.has(alias) || maps[branch].has(role)) return undefined;
    aliases.add(alias);
    maps[branch].set(role, row);
  }

  const deleted = trial(maps.deleted, selected, "deleted");
  const leftQuery = trial(maps.left_query, selected, "left_query");
  return deleted && leftQuery ? { provenance: "independent-authorized-capture", deleted, leftQuery } : undefined;
}
