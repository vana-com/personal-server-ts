/**
 * The launcher's only way to write a log line. It takes fixed event names,
 * numbers, and words from fixed lists, so no line can name a person: nothing
 * from a request, a path or an error text of another service goes in.
 */

import type { MetricName } from "../contracts/host.js";

export type LogEvent =
  | { event: "opened"; capacity: number; poolFreeMib: number }
  | { event: "ready"; role: Role; slotId: string; place: number; ms: number }
  | {
      event: "launch-failed";
      role: Role;
      slotId: string;
      place: number;
      reason: LaunchFailure;
      poolFreeMib: number;
      /** Firecracker's own words. Only from before the guest was running. */
      detail?: string;
    }
  | { event: "dead"; role: Role; slotId: string; place: number; ms: number }
  | { event: "kms"; outcome: string; ms: number }
  | { event: "metrics"; values: Partial<Record<MetricName, number>> }
  | { event: "control-error"; status: number }
  | { event: "drain"; deadlineMs: number; people: number }
  | { event: "closed" }
  | { event: "fatal"; detail: string };

export type Role = "front" | "user";
/** `exited`: Firecracker ended. `refused`: the guest did not answer `ok`. */
export type LaunchFailure =
  "exited" | "refused" | "timeout" | "stopped" | "host";

export type Log = (event: LogEvent) => void;

export const logToStdout: Log = (event) => {
  process.stdout.write(
    `${JSON.stringify({ time: new Date().toISOString(), ...event })}\n`,
  );
};
