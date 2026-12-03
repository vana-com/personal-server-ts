import type { ControlRead } from "@opendatalabs/personal-server-ts-stream-sync";

// Local order only. A registry can return a lower log position after rollback.
// Stamp when the read begins, so an older request can never gain authority by
// arriving after a newer observation.
let sequence = 0;
interface RegistryObservation {
  started: number;
  received: number;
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

export function registryObservation(
  read: ControlRead,
): RegistryObservation | undefined {
  return observed.get(read);
}
