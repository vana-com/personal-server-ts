import type { MetricName } from "../contracts/host.js";
import { REFUSAL_REASONS } from "../contracts/keeper.js";

/** A complete list of the contract's names: the type checks it. */
const COUNTS: Record<Exclude<MetricName, `refusals:${string}`>, true> = {
  era_initialized: true,
  era_exists: true,
  requests: true,
  busy_answers: true,
  sandbox_deaths: true,
  activity_write_failures: true,
  places_used_now: true,
  places_total_now: true,
  queued_now: true,
  clock_drift_ms_now: true,
};
const NAMES: ReadonlySet<string> = new Set([
  ...Object.keys(COUNTS),
  ...REFUSAL_REASONS.map((reason) => `refusals:${reason}`),
]);

/** Known names and numbers only, so the log cannot be given other text. */
export function isMetrics(
  value: unknown,
): value is Partial<Record<MetricName, number>> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.entries(value).every(
      ([name, count]) => NAMES.has(name) && Number.isFinite(count),
    )
  );
}
