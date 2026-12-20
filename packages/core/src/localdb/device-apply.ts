import type { ControlRead } from "@opendatalabs/personal-server-ts-stream-sync";
import { applyConnectionWith, type ApplyOutcome } from "./apply.js";
import type { OwnerRows } from "./bootstrap.js";
import type { LocalSyncDeps } from "./deps.js";
import { deviceRecovery } from "./device-recovery.js";

/** `applyConnectionWith` for a device, which puts back history the log lost. */
export function applyConnection(
  deps: LocalSyncDeps,
  connectionId: string,
  listed?: OwnerRows,
  observedControl?: ControlRead,
  options: { readonly retry?: false } = {},
): Promise<ApplyOutcome> {
  return applyConnectionWith(
    deviceRecovery,
    deps,
    connectionId,
    listed,
    observedControl,
    options,
  );
}
