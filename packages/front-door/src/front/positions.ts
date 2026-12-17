/**
 * How far each person's sources were read, kept for the next sandbox: it then
 * refuses a Gateway that shows less. In memory, by identity and epoch.
 */

import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";

const MAX_PEOPLE = 10_000;
const MAX_SOURCES = 500;
/** As stream-sync writes them (names.ts), its length limit included. */
const CONNECTOR = /^[^~]{1,256}$/;
const NAMESPACE = /^([0-9a-f]{16})?$/;
const HASH = /^0x[0-9a-f]{64}$/;

export interface Positions {
  of(key: string): HostedSourcePosition[] | Promise<HostedSourcePosition[]>;
  /** Keeps the furthest one. */
  save(key: string, position: HostedSourcePosition): void | Promise<void>;
}

export function createPositions(): Positions {
  const people = new Map<string, Map<string, HostedSourcePosition>>();
  return {
    of: (key) => [...(people.get(key)?.values() ?? [])],
    save(key, position) {
      const sources = people.get(key) ?? new Map();
      const source = JSON.stringify([position.connector, position.namespace]);
      const known = sources.get(source);
      if (known && !isFurther(position, known)) return;
      if (!known && sources.size >= MAX_SOURCES) return;
      sources.set(source, position);
      // The person read last is the last to be forgotten.
      people.delete(key);
      people.set(key, sources);
      if (people.size > MAX_PEOPLE)
        people.delete(people.keys().next().value as string);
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
  return known.logHash === undefined && next.logHash !== undefined;
}

/** Exactly the fields of a position, or null. */
export function parsePosition(value: unknown): HostedSourcePosition | null {
  if (typeof value !== "object" || value === null) return null;
  const {
    connector,
    namespace,
    controlVersion,
    logPosition,
    logHash,
    ...rest
  } = value as Record<string, unknown>;
  const isCount = (n: unknown): n is number =>
    Number.isSafeInteger(n) && (n as number) >= 0;
  if (
    Object.keys(rest).length > 0 ||
    typeof connector !== "string" ||
    !CONNECTOR.test(connector) ||
    typeof namespace !== "string" ||
    !NAMESPACE.test(namespace) ||
    !isCount(controlVersion) ||
    !isCount(logPosition) ||
    (logHash !== undefined &&
      (typeof logHash !== "string" || !HASH.test(logHash)))
  )
    return null;
  return {
    connector,
    namespace,
    controlVersion,
    logPosition,
    ...(logHash === undefined ? {} : { logHash }),
  };
}
