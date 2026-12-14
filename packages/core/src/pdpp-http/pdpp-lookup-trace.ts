import { randomUUID } from "node:crypto";
import { FIELD_STEPS, type PdppFieldStep } from "./pdpp-field-step-hook.js";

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
  | Readonly<{ sequence: number; field: PdppFieldStep }>
  | Readonly<{ sequence: number; decided: Decision; status: number }>
  | Readonly<{ sequence: number; complete: true }>;

const KNOWN_KINDS: ReadonlySet<string> = new Set(kinds);
const MAX_REQUESTS = 1_000;
const MAX_EVENTS = 2_048;

/** An explicit seam observation, not a claim that the storage engine performed I/O. */
export interface PdppLookupObservation {
  readonly requestId: string;
  readonly lookup: (kind: PdppLookupKind) => void;
  readonly field: (step: PdppFieldStep) => void;
  readonly recordContractAttempt: (digest: string) => void;
  readonly recordNoContractSelected: () => void;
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
  const retained = new Map<
    string,
    Readonly<{
      requestId: string;
      events: readonly PdppLookupEvent[];
      contractAttempts?: readonly string[];
    }>
  >();

  function start(): PdppLookupObservation {
    const requestId = randomUUID();
    const events: PdppLookupEvent[] = [];
    let decided = false;
    let complete = false;
    let invalid = false;
    let seenContract = false;
    let contractDisputed = false;
    let contractAttempts: readonly string[] | undefined;
    function recordContract(digest: string | null) {
      if (complete || invalid || contractDisputed) return;
      if (
        decided ||
        seenContract ||
        (digest !== null && !/^[a-f0-9]{64}$/u.test(digest))
      ) {
        contractDisputed = true;
        contractAttempts = undefined;
        return;
      }
      seenContract = true;
      contractAttempts = Object.freeze(digest === null ? [] : [digest]);
    }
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
      field(step) {
        if (complete || invalid) return;
        if (
          !(FIELD_STEPS as readonly string[]).includes(step) ||
          events.length >= MAX_EVENTS - 2
        ) {
          invalid = true;
          return;
        }
        events.push(Object.freeze({ sequence: events.length, field: step }));
      },
      recordContractAttempt(digest) {
        recordContract(digest);
      },
      recordNoContractSelected() {
        recordContract(null);
      },
      decide(decision, status) {
        if (complete || invalid) return;
        if (
          decided ||
          (decision !== "refused" && decision !== "proceeded") ||
          !Number.isInteger(status) ||
          status < 100 ||
          status > 599
        ) {
          invalid = true;
          return;
        }
        decided = true;
        events.push(
          Object.freeze({ sequence: events.length, decided: decision, status }),
        );
      },
      complete() {
        if (complete) return;
        complete = true;
        if (invalid || !decided) return;
        events.push(Object.freeze({ sequence: events.length, complete: true }));
        retained.set(
          requestId,
          Object.freeze({
            requestId,
            events: Object.freeze([...events]),
            ...(contractAttempts !== undefined && { contractAttempts }),
          }),
        );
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
      return retained.get(requestId)?.events;
    },
    /** Empty requires an explicit no-selection observation; missing is not empty. */
    completedReceipt(requestId: string) {
      return retained.get(requestId);
    },
  };
}
