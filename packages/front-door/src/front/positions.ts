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
  signal?: AbortSignal;
  checkLive?(): void;
}

export type SaveResult =
  | { status: "ok" }
  | { status: "behind"; position: HostedSourcePosition }
  | { status: "conflict" };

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
  /** Advances monotonically within an identity and epoch. */
  save(
    key: string,
    position: HostedSourcePosition,
    options?: PositionSave,
  ): SaveResult | Promise<SaveResult>;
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
      const result = known && unchanged(position, known);
      if (result) return result;
      if (
        (!known && sources.size >= MAX_SOURCES) ||
        (!people.has(key) && people.size >= MAX_PEOPLE)
      )
        throw new PositionLimit();
      sources.set(source, position);
      people.set(key, sources);
      return { status: "ok" };
    },
  };
}

/** Fixed-width decimal fields preserve the reader's lifetime-then-log order
 * for every nonnegative safe integer, including in DynamoDB string comparisons. */
export function rank({
  controlVersion,
  logPosition,
}: HostedSourcePosition): string {
  return (
    String(controlVersion).padStart(16, "0") +
    String(logPosition).padStart(16, "0")
  );
}

export function unchanged(
  next: HostedSourcePosition,
  stored: HostedSourcePosition,
): SaveResult | undefined {
  const current = rank(stored),
    proposed = rank(next);
  if (current > proposed) return { status: "behind", position: stored };
  if (current < proposed) return;
  return { status: stored.logHash === next.logHash ? "ok" : "conflict" };
}
