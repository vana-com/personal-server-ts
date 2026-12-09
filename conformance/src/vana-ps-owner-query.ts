// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import type { ResourcesFamily } from "@pdpp/conformance-suite";
import { stop } from "@pdpp/conformance-suite";

type Json = Record<string, unknown>;
/** The suite's owner-query fixture; the package does not export the name. */
type OwnerQueryFixture = NonNullable<ResourcesFamily["fixture"]["ownerQuery"]>;

/** The one named view the resources source declares, and the primary stream field it names (the key is added by the server). */
export const VANA_OWNER_QUERY_VIEW = "title";
const VIEW_FIELDS: readonly string[] = ["title"];

/** The source-level view list the boot declaration carries. The server applies it to each stream that declares the field. */
export function vanaOwnerQueryViews(): { name: string; fields: string[] }[] {
  return [{ name: VANA_OWNER_QUERY_VIEW, fields: [...VIEW_FIELDS] }];
}

/** The fixture parts the owner-query cases read that come from the cast, not from the server. */
interface OwnerQueryCast {
  readonly records: readonly { stream: string; instance_id: string; id: string; data: Json }[];
  readonly primary: string;
  readonly keyOnly: string;
  readonly cursorField: string;
}

const object = (value: unknown): Json | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : undefined;

const compareCodePoints = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

// A full RFC 3339 date-time; the server orders only values that denote an exact instant. Anything else sorts after them.
const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/u;
const instant = (value: unknown): number | undefined => {
  if (typeof value !== "string" || !RFC3339.test(value)) return undefined;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? undefined : parsed;
};

/**
 * The ids a case should read an owner list in, derived from the values the kit wrote (Core §8 "Stable sort"):
 * ascending is the instants in order, then `instance_id`, then key, with a value that is absent, null or not an RFC 3339
 * instant after every valid one; descending reverses each of those two groups in place and keeps the invalid group last.
 * The list is the stream's whole cast across the stored instances.
 */
export function vanaOwnerOrder(cast: OwnerQueryCast): NonNullable<OwnerQueryFixture["order"]> {
  const rows = cast.records
    .filter(({ stream }) => stream === cast.primary)
    .map((row) => ({ key: `${row.instance_id}/${row.id}`, instance: row.instance_id, id: row.id, at: instant(row.data[cast.cursorField]) }));
  const byTie = (a: (typeof rows)[number], b: (typeof rows)[number]) =>
    compareCodePoints(a.instance, b.instance) || compareCodePoints(a.id, b.id);
  const valid = rows.filter(({ at }) => at !== undefined).sort((a, b) => (a.at as number) - (b.at as number) || byTie(a, b));
  const invalid = rows.filter(({ at }) => at === undefined).sort(byTie);
  const keys = (list: typeof rows) => list.map(({ key }) => key);
  const keyOnly = cast.records
    .filter(({ stream }) => stream === cast.keyOnly)
    .map((row) => ({ instance: row.instance_id, id: row.id }))
    .sort((a, b) => compareCodePoints(b.instance, a.instance) || compareCodePoints(b.id, a.id))
    .map(({ instance, id }) => `${instance}/${id}`);
  return {
    stream: cast.primary,
    field: cast.cursorField,
    ascending: [...keys(valid), ...keys(invalid)],
    descending: [...keys([...valid].reverse()), ...keys([...invalid].reverse())],
    keyOnly: { stream: cast.keyOnly, descending: keyOnly },
  };
}

export interface ViewChangeConfig {
  readonly baseUrl: string;
  readonly http: typeof fetch;
  /** The operator credential for POST /pdpp/declarations. Without it the view cannot be republished. */
  readonly operatorToken: string | undefined;
  /** The boot declaration, fresh on each call. */
  readonly boot: () => Json;
}

/**
 * Republish the same view under another field set as a new revision of the source, through the operator's own
 * admission route (POST /pdpp/declarations). Undefined without the operator credential: the product then has no
 * ordinary route to change a view, and the case that needs it stays not run.
 */
export function vanaViewChange(config: ViewChangeConfig): ((fields: readonly string[]) => Promise<void>) | undefined {
  const { operatorToken } = config;
  if (!operatorToken) return undefined;
  let revisions = 0;
  return async (fields) => {
    const boot = config.boot();
    const version = `${String(boot.declaration_version)}-view-${++revisions}`;
    const document: Json = {
      ...boot,
      declaration_version: version,
      views: (Array.isArray(boot.views) ? boot.views : []).map((row) =>
        object(row)?.name === VANA_OWNER_QUERY_VIEW ? { ...object(row), fields: [...fields] } : row
      ),
    };
    const response = await config.http(`${config.baseUrl}/pdpp/declarations`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify(document),
      redirect: "error",
    });
    const accepted = response.status === 200 ? object(await response.json().catch(() => undefined)) : undefined;
    // The product's 200 must name the revision just sent; otherwise the view did not change.
    if (accepted?.version !== version || typeof accepted.digest !== "string") {
      throw stop.control(
        "resources.ownerQuery.changeView",
        "An operator-token POST /pdpp/declarations that the product answers 200 with the new version and a digest"
      );
    }
  };
}
