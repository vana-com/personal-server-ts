import { sha256 } from "@noble/hashes/sha2";
import {
  canonicalJson,
  toHex,
  type JsonValue,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { SqlReader, SqlStatement } from "./driver.js";

function legacyInteger(value: unknown): number | undefined {
  if (typeof value !== "string") return;
  const number = Number(value);
  if (Number.isSafeInteger(number) && String(number) === value) return number;
}

export function mayHaveLegacyInteger(values: readonly unknown[]): boolean {
  return values.some((value) => legacyInteger(value) !== undefined);
}

export function hashTypedKey(values: readonly unknown[]): string {
  return toHex(
    sha256(new TextEncoder().encode(canonicalJson(values as JsonValue))),
  );
}

/**
 * Match a proven legacy typed hash, not just the public record key. Bound the
 * search over compound-key components: an unproved match keeps the conflict.
 */
export function resolveLegacyIntegerKey(
  values: readonly unknown[],
  existing: ReadonlySet<string>,
): readonly unknown[] | null {
  if (existing.size !== 1) return null;
  const expected = existing.values().next().value;
  const candidates = values.flatMap((value, index) => {
    const numeric = legacyInteger(value);
    return numeric === undefined ? [] : [{ index, numeric }];
  });
  if (candidates.length === 0 || candidates.length > 8) return null;
  for (let mask = 1; mask < 2 ** candidates.length; mask++) {
    const original = [...values];
    for (const [index, candidate] of candidates.entries()) {
      if (mask & (1 << index)) original[candidate.index] = candidate.numeric;
    }
    if (hashTypedKey(original) === expected) return original;
  }
  return null;
}

interface KeyScope {
  readonly stream: string;
  readonly recordKey: string;
}

type WitnessKind = "live" | "staged_delete" | "retained";
type Witness = {
  stream: string;
  record_key: string;
  pk_hash: string;
  kind: WitnessKind;
};
interface TypedKeyWitnesses {
  readonly live: Set<string>;
  readonly hashes: Set<string>;
}
type GuardMode = "exact-live" | "retained" | "incoming";
export const typedKeyAddress = (stream: string, key: string): string =>
  JSON.stringify([stream, key]);

// Scope by connection, stream and canonical key using existing indexes. Read
// no bodies. Keep the witness kind so an exact live row cannot be vetoed
// by a stale, differently typed historical removal.
function witnessRows(sameRun: boolean): string {
  return `
  SELECT w.stream, w.record_key, r.pk_hash, 'live' AS kind FROM wanted w
    JOIN records r ON r.connection_id=w.connection_id AND r.stream=w.stream AND r.record_key=w.record_key
  UNION
  SELECT w.stream, w.record_key, r.pk_hash,
    CASE WHEN r.op='upsert' THEN 'live' ELSE 'staged_delete' END AS kind FROM wanted w
    JOIN run_rows r ON r.stream=w.stream AND r.record_key=w.record_key
    JOIN runs n ON n.run_id=r.run_id AND n.connection_id=w.connection_id${sameRun ? " AND n.run_id=w.run_id" : ""}
  UNION
  SELECT w.stream, w.record_key, t.pk_hash, 'retained' AS kind FROM wanted w
    JOIN log_tombstones t ON t.connection_id=w.connection_id AND t.stream=w.stream AND t.record_key=w.record_key
  UNION
  SELECT w.stream, w.record_key, c.pk_hash, 'retained' AS kind FROM wanted w
    JOIN record_changes c ON c.connection_id=w.connection_id AND c.stream=w.stream AND c.record_key=w.record_key
      AND c.op='remove' AND c.explicit_delete=1`;
}

export async function readTypedKeyWitnesses(
  db: SqlReader,
  connectionId: string,
  runId: string,
  keys: readonly KeyScope[],
): Promise<Map<string, TypedKeyWitnesses>> {
  const distinct = [
    ...new Map(
      keys.map((key) => [typedKeyAddress(key.stream, key.recordKey), key]),
    ).values(),
  ];
  const out = new Map<string, TypedKeyWitnesses>();
  for (let start = 0; start < distinct.length; start += 100) {
    const batch = distinct.slice(start, start + 100);
    const rows = await db.query<Witness>(
      `WITH wanted(connection_id,stream,record_key,run_id) AS (VALUES ${batch.map(() => "(?,?,?,?)").join(",")})
       ${witnessRows(true)}`,
      batch.flatMap(({ stream, recordKey }) => [
        connectionId,
        stream,
        recordKey,
        runId,
      ]),
    );
    for (const row of rows) {
      const address = typedKeyAddress(row.stream, row.record_key);
      const witnesses = out.get(address) ?? {
        live: new Set<string>(),
        hashes: new Set<string>(),
      };
      witnesses.hashes.add(row.pk_hash);
      if (row.kind === "live") witnesses.live.add(row.pk_hash);
      out.set(address, witnesses);
    }
  }
  return out;
}

/**
 * Repeat the identity decision inside the staging transaction. Another run's
 * staged row can block, but only a committed or same-run row can justify it.
 * For a new spelling, do not permit a competing staged or retained spelling
 * that appeared after the first read.
 */
export function guardRetainedTypedKey(
  connectionId: string,
  runId: string,
  { stream, recordKey }: KeyScope,
  hash: string,
  mode: GuardMode,
): { sql: string; params: NonNullable<SqlStatement["params"]> } {
  const usable =
    mode === "incoming"
      ? "1"
      : `EXISTS (SELECT 1 FROM (${witnessRows(true)}) WHERE pk_hash=?${mode === "exact-live" ? " AND kind='live'" : ""})`;
  return {
    sql: `CASE WHEN (
      WITH wanted(connection_id,stream,record_key,run_id) AS (VALUES (?,?,?,?))
      SELECT ${usable} AND NOT EXISTS (
        SELECT 1 FROM (${witnessRows(false)}) WHERE pk_hash<>?${mode === "exact-live" ? " AND kind<>'retained'" : ""}
      )
    ) THEN ? ELSE '' END`,
    params: [
      connectionId,
      stream,
      recordKey,
      runId,
      ...(mode === "incoming" ? [] : [hash]),
      hash,
      hash,
    ],
  };
}
