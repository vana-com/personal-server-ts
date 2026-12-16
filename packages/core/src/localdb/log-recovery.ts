import type {
  ControlRead,
  SegmentRef,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalReadDeps } from "./deps.js";
import type { LogApplyContext } from "./log-apply.js";
import type { ConnectionEvidence } from "./log-observation.js";
import type { LogState } from "./log-state.js";

/**
 * What an apply does with history this device holds and the registry's log
 * does not. The caller supplies it, because the answer differs: a device puts
 * that history back, and a host that only reads must not write it anywhere.
 */
export interface LogRecovery {
  /** The registry is behind this device, on the same history. */
  readonly recommitApplied: (
    deps: LocalReadDeps,
    connectionId: string,
    context: LogApplyContext,
    local: LogState,
    read: Extract<ControlRead, { found: true }>,
    evidence: ConnectionEvidence,
  ) => Promise<void>;
  /** The registry holds another history than this device applied. */
  readonly rebaseOnLog: (
    deps: LocalReadDeps,
    connectionId: string,
    context: LogApplyContext,
    local: LogState,
    registry: readonly SegmentRef[],
  ) => Promise<unknown>;
  /** Records held from before this device's first install of the log. */
  readonly seedFromRecords: (
    deps: LocalReadDeps,
    connectionId: string,
  ) => Promise<unknown>;
}
