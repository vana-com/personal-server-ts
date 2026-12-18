/**
 * The launcher's structured event log. It takes fixed event names,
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
    }
  | {
      event: "dead" | "cleanup-failed";
      role: Role;
      slotId: string;
      place: number;
      ms?: number;
    }
  | {
      event: "kms";
      outcome:
        "ok" | "failed" | "denied" | "unavailable" | "no-recipient-answer";
      ms: number;
    }
  | { event: "metrics"; values: Partial<Record<MetricName, number>> }
  | { event: "control-error"; status: number }
  | { event: "drain"; deadlineMs: number; people: number }
  | { event: "drained"; acknowledged: true }
  | { event: "closed" }
  | {
      event: "fatal";
      detail: "startup" | "runtime" | "guest-executable-unverified";
    };

export type Role = "front" | "user";
/** `exited`: Firecracker ended. `refused`: the guest did not answer `ok`. */
export type LaunchFailure =
  "exited" | "refused" | "timeout" | "stopped" | "host";

export type Log = (event: LogEvent) => void;

// Install one error handler per output on first use. A slow reader may lose
// lines. A disconnected one disables just its own stream for this process.
function lineWriter(stream: typeof process.stdout | typeof process.stderr) {
  let started = false;
  let failed = false;
  return (line: string) => {
    if (!started) {
      started = true;
      stream.on("error", () => {
        failed = true;
      });
    }
    if (failed || !stream.writable || stream.writableNeedDrain) return;
    try {
      stream.write(line + "\n");
    } catch {
      failed = true;
    }
  };
}

export const logGuest = lineWriter(process.stderr);
const writeEvent = lineWriter(process.stdout);
export const logToStdout: Log = (event) => {
  writeEvent(JSON.stringify({ time: new Date().toISOString(), ...event }));
};
