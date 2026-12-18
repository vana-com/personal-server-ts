/**
 * How far each person's sources were read, kept for the next sandbox: it then
 * refuses a Gateway that shows less. In memory, by identity and epoch.
 */

import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";

import { POSITION_PAGE_SIZE, type PositionPage } from "../contracts/person.js";

const MAX_PEOPLE = 10_000;
const MAX_SOURCES = 500;
export interface PositionSave {
  /** Prior checkpoint for the conditional save, even when covered by a snapshot. */
  previousLogHash?: string;
  /** Snapshot covers all positions through this height. Never persisted. */
  logBase?: number;
  signal?: AbortSignal;
  checkLive?(): void;
}

export class PositionConflict extends Error {
  constructor() {
    super("Conflicting source histories");
  }
}

export interface Positions {
  list(
    key: string,
    cursor: string | null,
    signal?: AbortSignal,
  ): Promise<PositionPage>;
  load(
    key: string,
    source: HostedSourceId,
    signal?: AbortSignal,
  ): HostedSourcePosition | null | Promise<HostedSourcePosition | null>;
  /** Rejects stale or conflicting saves. Identical retries succeed. */
  save(
    key: string,
    position: HostedSourcePosition,
    options?: PositionSave,
  ): void | Promise<void>;
}

export class PositionLimit extends Error {
  constructor() {
    super("Source position limit reached");
  }
}

export function createPositions(): Positions {
  const people = new Map<string, Map<string, HostedSourcePosition>>();
  return {
    async list(key, cursor) {
      const offset = Number(cursor);
      if (!Number.isSafeInteger(offset) || offset < 0)
        throw new Error("Invalid cursor");
      const all = [...(people.get(key)?.values() ?? [])];
      const end = offset + POSITION_PAGE_SIZE;
      return {
        sources: all
          .slice(offset, end)
          .map(({ connector, namespace }) => ({ connector, namespace })),
        next: end < all.length ? String(end) : null,
      };
    },
    load: (key, { connector, namespace }) =>
      people.get(key)?.get(JSON.stringify([connector, namespace])) ?? null,
    save(key, position, options) {
      options?.checkLive?.();
      options?.signal?.throwIfAborted();
      const sources = people.get(key) ?? new Map();
      const source = JSON.stringify([position.connector, position.namespace]);
      const known = sources.get(source);
      if (known && !isFurther(position, known, options)) return;
      if (
        (!known && sources.size >= MAX_SOURCES) ||
        (!people.has(key) && people.size >= MAX_PEOPLE)
      )
        throw new PositionLimit();
      sources.set(source, position);
      people.set(key, sources);
    },
  };
}

/** The same order the reader has: the control version, then the log. */
export function isFurther(
  next: HostedSourcePosition,
  known: HostedSourcePosition,
  options?: PositionSave,
): boolean {
  if (next.controlVersion < known.controlVersion) throw new PositionConflict();
  if (next.controlVersion > known.controlVersion) return true;
  if (next.logPosition < known.logPosition) throw new PositionConflict();
  if (next.logPosition > known.logPosition) {
    if (
      known.logHash &&
      (!next.logHash ||
        (known.logPosition > (options?.logBase ?? 0) &&
          options?.previousLogHash !== known.logHash))
    )
      throw new PositionConflict();
    return true;
  }
  if (known.logHash && next.logHash && known.logHash !== next.logHash)
    throw new PositionConflict();
  return known.logHash === undefined && next.logHash !== undefined;
}
