import type { AccessLogEntry } from "../logging/access-log.js";
import {
  reportPersonalServerReadFulfillment,
  type PersonalServerDataApiDeps,
  type PersonalServerReadFulfillment,
} from "./index.js";

type RecordDeps = Pick<
  PersonalServerDataApiDeps,
  "accessLogWriter" | "logger" | "readFulfillmentReporter"
>;

export interface HeldReadRecords {
  write(): Promise<void>;
  report(): void;
}

/**
 * The access records of reads whose answer may still be dropped and made
 * again. They are held here until `take`, which returns what writes and
 * reports them: call that when the answer leaves. The rest is dropped.
 */
export function holdReadRecords(deps: RecordDeps): Pick<
  RecordDeps,
  "accessLogWriter" | "readFulfillmentReporter"
> & {
  take(): HeldReadRecords;
} {
  let entries: AccessLogEntry[] = [];
  let reports: PersonalServerReadFulfillment[] = [];
  const reporter = deps.readFulfillmentReporter;
  return {
    accessLogWriter: {
      write: async (entry) => void entries.push(entry),
    },
    readFulfillmentReporter: reporter && {
      ...(reporter.reportDenied && {
        reportDenied: reporter.reportDenied.bind(reporter),
      }),
      report: async (event) => void reports.push(event),
    },
    take() {
      const held = { entries, reports };
      entries = [];
      reports = [];
      return {
        async write() {
          for (const entry of held.entries)
            await deps.accessLogWriter.write(entry);
        },
        report() {
          for (const event of held.reports)
            reportPersonalServerReadFulfillment(deps, event);
        },
      };
    },
  };
}
