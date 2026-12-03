import {
  isLogStream,
  parseScope,
  type ControlRead,
} from "@opendatalabs/personal-server-ts-stream-sync";

// Sequence numbers identify overlapping requests in this process. Authority
// comes from registry facts, since a restore can reuse a log position.
let sequence = 0;
interface RegistryObservation {
  started: number;
  received: number;
  scope?: string;
  heads?: ReadonlyMap<string, ReceivedHead>;
}
interface ReceivedHead {
  head: ControlRead;
  received: number;
  conflict: number;
}
const observed = new WeakMap<ControlRead, RegistryObservation>();

export function nextRegistryObservation(): number {
  return ++sequence;
}

export function markRegistryObservation(
  read: ControlRead,
  started: number,
): ControlRead {
  observed.set(read, { started, received: nextRegistryObservation() });
  return read;
}

export function sameRegistryHead(a: ControlRead, b: ControlRead): boolean {
  if (!a.found || !b.found) return a.found === b.found;
  return (
    a.version === b.version &&
    a.deleted === b.deleted &&
    a.dataHash.toLowerCase() === b.dataHash.toLowerCase() &&
    a.metadataHash.toLowerCase() === b.metadataHash.toLowerCase()
  );
}

/** The registry adapter is bound to one owner and endpoint. All of its listing,
 * point-read and change-feed replies update the same per-log observations. */
export function createRegistryObservationTracker() {
  const heads = new Map<string, ReceivedHead>();
  return {
    observe(scope: string, read: ControlRead, started: number): ControlRead {
      const parsed = parseScope(scope);
      if (!parsed || (parsed.kind === "stream" && !isLogStream(parsed.stream)))
        return read;
      markRegistryObservation(read, started);
      const observation = observed.get(read)!;
      let head = heads.get(scope);
      if (!head) {
        head = { head: read, received: observation.received, conflict: 0 };
        heads.set(scope, head);
      } else {
        if (!sameRegistryHead(head.head, read)) head.conflict = head.received;
        head.head = read;
        head.received = observation.received;
      }
      observation.scope = scope;
      observation.heads = heads;
      return read;
    },
    observedHead: (scope: string): ControlRead | undefined =>
      heads.get(scope)?.head,
  };
}

export function registryObservation(
  read: ControlRead,
): RegistryObservation | undefined {
  return observed.get(read);
}

export function logObservationConflicts(read: ControlRead): boolean {
  const observation = observed.get(read);
  const head = observation?.scope && observation.heads?.get(observation.scope);
  return (
    !!head &&
    (!sameRegistryHead(head.head, read) || observation.started < head.conflict)
  );
}

/** The commit check deals with receipts after selection, not request overlap. */
export function observationChangedSinceSelection(
  read: ControlRead,
  selected: number,
): boolean {
  const observation = observed.get(read);
  const head = observation?.scope && observation.heads?.get(observation.scope);
  return (
    !!head &&
    (head.conflict > selected ||
      (head.received > selected && !sameRegistryHead(head.head, read)))
  );
}
