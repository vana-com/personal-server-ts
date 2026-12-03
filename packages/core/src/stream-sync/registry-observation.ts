import type { ControlRead } from "@opendatalabs/personal-server-ts-stream-sync";

// Sequence numbers identify overlapping requests in this process. Authority
// comes from registry facts, since a restore can reuse a log position.
let sequence = 0;
interface RegistryObservation {
  started: number;
  received: number;
  log?: ReceivedLog;
}
interface ReceivedLog {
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

function sameHead(a: ControlRead, b: ControlRead): boolean {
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
  const logs = new Map<string, ReceivedLog>();
  return (scope: string, read: ControlRead, started: number): ControlRead => {
    markRegistryObservation(read, started);
    if (!scope.endsWith(".~log")) return read;
    const observation = observed.get(read)!;
    let log = logs.get(scope);
    if (!log) {
      log = { head: read, received: observation.received, conflict: 0 };
      logs.set(scope, log);
    } else {
      if (!sameHead(log.head, read)) log.conflict = log.received;
      log.head = read;
      log.received = observation.received;
    }
    observation.log = log;
    return read;
  };
}

export function registryObservation(
  read: ControlRead,
): RegistryObservation | undefined {
  return observed.get(read);
}

/** Different facts, or a response overlapping a conflicting response, need
 * a point read. A later arrival alone does not make its contents newer. */
export function logObservationConflicts(read: ControlRead): boolean {
  const observation = observed.get(read);
  const log = observation?.log;
  return (
    !!log && (!sameHead(log.head, read) || observation.started < log.conflict)
  );
}
