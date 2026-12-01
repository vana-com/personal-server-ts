import type { InventoryWriters } from "@opendatalabs/personal-server-ts-core/sync";
/**
 * PS-Lite's replication runtime (host contract §4.4): the trigger and status
 * surface a phone host drives. It decides nothing about retries or phase
 * order; the engine's coordinator does. It turns the door, the host's boot
 * configuration and the app lifecycle into one driver that steps the engine.
 *
 * Foreground only (§4.4): `resume` on foreground, `pause` on `inactive`,
 * `paused` or `hidden`. A pause aborts the running step and stops scheduling.
 */
import type {
  ReplicationDoorStatus,
  ReplicationRefusal,
} from "@opendatalabs/personal-server-ts-core/replication/door";
import {
  createReplicationDriver,
  type ReplicationDriver,
  type ReplicationDriverStatus,
  type ReplicationTimers,
} from "@opendatalabs/personal-server-ts-core/replication/host-driver";
import type { ProgressReport } from "@opendatalabs/personal-server-ts-core/replication/coordinator";
import {
  replicationBootConfigProblem,
  type LiteReplicationEngine,
  type LiteReplicationTrigger,
  type ReplicationBootConfig,
} from "./replication-ports.js";

/** How long a pause waits for an aborted step before reporting it stuck. */
export const LITE_REPLICATION_PAUSE_GRACE_MS = 2_000;

export type LiteReplicationStatus =
  /** Off by the host's opt-in, or the door was never opened. */
  | { state: "off" }
  /** Turned off once; it stays off on this device (§5.2). */
  | { state: "refused"; refusal: ReplicationRefusal }
  /** On, but this boot cannot run it. */
  | {
      state: "blocked";
      reason:
        | "no_engine"
        | "invalid_owner"
        | "invalid_environment"
        | "invalid_limits";
    }
  | ({ state: "on" | "paused" } & Omit<ReplicationDriverStatus, "state">);

export interface LiteReplicationRuntime {
  status(): LiteReplicationStatus;
  /**
   * Ask for a step now. Single-flight; while paused, off or blocked it does
   * nothing and resolves `undefined`.
   */
  trigger(reason: LiteReplicationTrigger): Promise<ProgressReport | undefined>;
  /** A host-observed dependency change, e.g. `mapping:<connection>`. */
  wake(dependency: string): void;
  /** A local write committed: step within the driver's debounce window. */
  localWrite(): void;
  /** Foreground: start stepping (steps once now). Idempotent. */
  resume(): void;
  /** Background: abort the running step and stop scheduling. */
  pause(): Promise<void>;
  /** Teardown: like `pause`, with the caller's grace. True when settled. */
  stop(graceMs: number): Promise<boolean>;
}

/**
 * Build the runtime for one boot. With the door anything but `on`, or no
 * boot config or `enabled: false`, it is inert: no engine runs and `status`
 * says why.
 */
export function createLiteReplicationRuntime(input: {
  inventoryWriters?: InventoryWriters;
  door: ReplicationDoorStatus;
  config?: ReplicationBootConfig;
  engine?: LiteReplicationEngine;
  timers?: ReplicationTimers;
  onReport?: (report: ProgressReport) => void;
  onError?: (error: unknown) => void;
}): LiteReplicationRuntime {
  const inert = (status: LiteReplicationStatus): LiteReplicationRuntime => ({
    status: () => status,
    trigger: async () => undefined,
    wake: () => {},
    localWrite: () => {},
    resume: () => {},
    pause: async () => {},
    stop: async () => true,
  });
  if (input.door.state === "refused")
    return inert({ state: "refused", refusal: input.door.refusal });
  if (input.door.state !== "on" || !input.config?.enabled)
    return inert({ state: "off" });
  const problem = replicationBootConfigProblem(input.config);
  if (problem) return inert({ state: "blocked", reason: problem });
  if (!input.engine) return inert({ state: "blocked", reason: "no_engine" });
  const { step } = input.config.limits;
  const driver: ReplicationDriver = createReplicationDriver({
    inventoryWriters: input.inventoryWriters,
    stepper: input.engine,
    budget: { units: step.units, bytes: step.bytes },
    deadlineMs: step.deadlineMs,
    timers: input.timers,
    onReport: input.onReport,
    onError: input.onError,
  });
  // Every stop still settling. A queued resume waits for all of them: an
  // older, longer stop would otherwise stop the driver the resume restarted.
  const pausing = new Set<Promise<boolean>>();
  // Bumped synchronously by every resume, pause and stop. A resume queued
  // behind a pause starts only if no later call has superseded it.
  let lifecycle = 0;
  return {
    status() {
      const { state, ...rest } = driver.status();
      return { state: state === "running" ? "on" : "paused", ...rest };
    },
    trigger: () => driver.trigger(),
    wake: (dependency) => driver.wake(dependency),
    localWrite: () => driver.localWrite(),
    resume() {
      const mine = ++lifecycle;
      // A resume during a pause waits for it, so the old step settles first.
      if (pausing.size)
        void Promise.allSettled([...pausing]).then(() => {
          if (mine === lifecycle) driver.start();
        });
      else driver.start();
    },
    async pause() {
      await this.stop(LITE_REPLICATION_PAUSE_GRACE_MS);
    },
    async stop(graceMs) {
      lifecycle++;
      const stopping = driver.stop(graceMs);
      pausing.add(stopping);
      try {
        return await stopping;
      } finally {
        pausing.delete(stopping);
      }
    },
  };
}
