import { randomUUID } from "node:crypto";

const kinds = [
  "record",
  "stream",
  "grant",
  "connection",
  "blob",
  "authorization-state",
  "replica",
  "other",
] as const;
export type PdppLookupKind = (typeof kinds)[number];
type Decision = "refused" | "proceeded";
export type PdppLookupEvent =
  | Readonly<{ sequence: number; kind: PdppLookupKind }>
  | Readonly<{ sequence: number; decided: Decision; status: number }>
  | Readonly<{ sequence: number; complete: true }>;

const KNOWN_KINDS: ReadonlySet<string> = new Set(kinds);
const MAX_REQUESTS = 1_000;
const MAX_EVENTS = 2_048;

/** An explicit seam observation, not a claim that the storage engine performed I/O. */
export interface PdppLookupObservation {
  readonly requestId: string;
  readonly lookup: (kind: PdppLookupKind) => void;
  readonly decide: (decision: Decision, status: number) => void;
  readonly complete: () => void;
}

/**
 * In-process, opt-in buffer. Store only closed request transcripts. A missing
 * decision, overlong trace, or dropped ID must not look like observed zero.
 * No route, request fields, authorization, or identifiers from storage enter it.
 */
export function createPdppLookupRecorder(enabled: boolean) {
  if (!enabled) return undefined;
  const retained = new Map<string, readonly PdppLookupEvent[]>();

  function start(): PdppLookupObservation {
    const requestId = randomUUID();
    const events: PdppLookupEvent[] = [];
    let decided = false;
    let complete = false;
    let invalid = false;
    return {
      requestId,
      lookup(kind) {
        if (complete || invalid) return;
        if (!KNOWN_KINDS.has(kind) || events.length >= MAX_EVENTS - 2) {
          invalid = true;
          return;
        }
        events.push(Object.freeze({ sequence: events.length, kind }));
      },
      decide(decision, status) {
        if (complete || invalid) return;
        if (decided || (decision !== "refused" && decision !== "proceeded") ||
          !Number.isInteger(status) || status < 100 || status > 599) {
          invalid = true;
          return;
        }
        decided = true;
        events.push(Object.freeze({ sequence: events.length, decided: decision, status }));
      },
      complete() {
        if (complete) return;
        complete = true;
        if (invalid || !decided) return;
        events.push(Object.freeze({ sequence: events.length, complete: true }));
        retained.set(requestId, Object.freeze([...events]));
        if (retained.size > MAX_REQUESTS) {
          const oldest = retained.keys().next().value;
          if (oldest !== undefined) retained.delete(oldest);
        }
      },
    };
  }

  return {
    start,
    /** Must be invoked only behind the deployment's operator-only read gate. */
    completed(requestId: string): readonly PdppLookupEvent[] | undefined {
      return retained.get(requestId);
    },
  };
}
