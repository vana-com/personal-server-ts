import type { LocalSyncDeps } from "./deps.js";
import { rebaseOnLog } from "./log-rebase.js";
import { recommitApplied } from "./log-recommit.js";
import type { LogRecovery } from "./log-recovery.js";
import { seedFromRecords } from "./log-seed.js";

/** Desktop, web and mobile: put the history back and publish it. */
export const deviceRecovery: LogRecovery = {
  // Only `applyLog` and `applyConnection` use this, and both take
  // `LocalSyncDeps`. The apply wraps those deps but never removes a port.
  recommitApplied: (deps, ...rest) =>
    recommitApplied(deps as LocalSyncDeps, ...rest),
  rebaseOnLog: (...args) => rebaseOnLog(...args),
  seedFromRecords: (...args) => seedFromRecords(...args),
};
