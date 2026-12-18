/**
 * The front door's only way to write a log line or count something. The host
 * reads both, so a line holds a name from the list below, numbers, a refusal
 * name, and the two random IDs of section 7.6. No other text can get in: not an
 * owner, a token, a scope, a question, an answer or the text of an error.
 */

import {
  REFUSAL_REASONS,
  type MetricName,
  type RefusalReason,
} from "../contracts/index.js";
import { writeGuestEvent } from "../person/log.js";

type CountName = Exclude<MetricName, `refusals:${string}` | `${string}_now`>;

/** Every event, and the metric that counts it. */
const EVENTS = {
  serving: null,
  "seed-waiting": null,
  "seed-refused": null,
  "csr-unavailable": null,
  "chain-loaded": null,
  "chain-missing": null,
  "chain-not-readable": null,
  "chain-wrong-key": null,
  "chain-wrong-name": null,
  "chain-wrong-dates": null,
  "chain-not-trusted": null,
  "http-request": "requests",
  "mcp-answer": null,
  "mcp-busy": "busy_answers",
  "mcp-retry": null,
  "mcp-failed": null,
  "limit-reached": null,
  "activity-failed": null,
  "refund-failed": null,
  "envelope-refused": null,
  "callback-refused": null,
  "agent-request": null,
  "handoff-refused": null,
  "sandbox-started": null,
  "sandbox-not-started": null,
  "sandbox-assigned": null,
  "sandbox-released": null,
  "sandbox-evicted": null,
  "sandbox-dead": "sandbox_deaths",
  "person-held": null,
  "host-unreachable": null,
  draining: null,
  drained: null,
  "console-used": null,
  fatal: null,
} as const satisfies Record<string, CountName | null>;

export type EventName = keyof typeof EVENTS;

export interface EventFields {
  requestId?: string;
  slotId?: string;
  status?: number;
  ms?: number;
  count?: number;
  refusal?: RefusalReason;
}

export interface Report {
  (event: EventName, fields?: EventFields): void;
  /** What was counted since the last call. */
  takeCounts(): Partial<Record<MetricName, number>>;
}

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const REFUSALS: ReadonlySet<unknown> = new Set(REFUSAL_REASONS);

export function createReport(
  write: (line: string) => void = writeGuestEvent,
  date: () => Date = () => new Date(),
): Report {
  let counts: Partial<Record<MetricName, number>> = {};
  const count = (name: MetricName) => {
    counts[name] = (counts[name] ?? 0) + 1;
  };
  // Checked again here: a type does not stop a value that was cast.
  const report = (event: EventName, fields: EventFields = {}) => {
    if (!Object.hasOwn(EVENTS, event)) return;
    const line: Record<string, string | number> = {
      time: date().toISOString(),
      event,
    };
    for (const name of ["requestId", "slotId"] as const)
      if (UUID.test(fields[name] ?? "")) line[name] = fields[name]!;
    for (const name of ["status", "ms", "count"] as const)
      if (Number.isFinite(fields[name])) line[name] = Math.round(fields[name]!);
    if (REFUSALS.has(fields.refusal)) {
      line.refusal = fields.refusal!;
      count(`refusals:${fields.refusal!}`);
    }
    const metric = EVENTS[event];
    if (metric) count(metric);
    write(`${JSON.stringify(line)}\n`);
  };
  return Object.assign(report, {
    takeCounts() {
      const taken = counts;
      counts = {};
      return taken;
    },
  });
}

/** Libraries may call `console`. The text goes nowhere; that it happened does. */
export function silenceConsole(report: Report): void {
  const silent = () => report("console-used");
  for (const [name, value] of Object.entries(console))
    if (typeof value === "function")
      (console as unknown as Record<string, unknown>)[name] = silent;
}
