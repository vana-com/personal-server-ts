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
export interface Positions {
  list(key: string, cursor: string | null): Promise<PositionPage>;
  load(
    key: string,
    source: HostedSourceId,
  ): HostedSourcePosition | null | Promise<HostedSourcePosition | null>;
  /** Keeps the furthest one. */
  save(key: string, position: HostedSourcePosition): void | Promise<void>;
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
    save(key, position) {
      const sources = people.get(key) ?? new Map();
      const source = JSON.stringify([position.connector, position.namespace]);
      const known = sources.get(source);
      if (known && !isFurther(position, known)) return;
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
): boolean {
  if (next.controlVersion !== known.controlVersion)
    return next.controlVersion > known.controlVersion;
  if (next.logPosition !== known.logPosition)
    return next.logPosition > known.logPosition;
  if (known.logHash && next.logHash && known.logHash !== next.logHash)
    throw new Error("Conflicting source histories");
  return known.logHash === undefined && next.logHash !== undefined;
}
