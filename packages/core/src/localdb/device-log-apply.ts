import type { LocalSyncDeps } from "./deps.js";
import { deviceRecovery } from "./device-recovery.js";
import { applyLogWith, type LogApplyContext } from "./log-apply.js";
import type {
  ConnectionEvidence,
  ValidatedOutcome,
} from "./log-observation.js";

/** `applyLogWith` for a device, which puts back history the log lost. */
export function applyLog(
  deps: LocalSyncDeps,
  connectionId: string,
  context: LogApplyContext,
  evidence?: ConnectionEvidence,
): Promise<ValidatedOutcome<{ readonly applied: number }>> {
  return applyLogWith(deviceRecovery, deps, connectionId, context, evidence);
}
