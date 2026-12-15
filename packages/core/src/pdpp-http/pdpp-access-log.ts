import type {
  AccessLogEntry,
  AccessLogWriter,
} from "../logging/access-log.js";
import type { PdppAccessLogPort } from "./pdpp-records.js";

/**
 * The PDPP read feed a host's access-log writer keeps. A PDPP client read
 * lands in the same owner access feed as a legacy `/v1/data/{scope}` read, so
 * adopting PDPP does not make an owner's access history less complete. The
 * legacy entry is per-scope and per-builder: `grantId` is the PDPP grant,
 * `builder` is the PDPP client and `scope` carries the stream. A denied or
 * failed read is recorded too, which the legacy middleware cannot do (it only
 * fires on 2xx).
 */
export function pdppAccessLogFor(
  writer: Pick<AccessLogWriter, "write">,
): PdppAccessLogPort {
  return {
    record: async (entry) => {
      await writer.write({
        logId: globalThis.crypto.randomUUID(),
        grantId: entry.grantId,
        builder: entry.clientId,
        action: "read",
        scope: entry.stream,
        timestamp: new Date().toISOString(),
        ipAddress: entry.ipAddress,
        userAgent: entry.userAgent,
        ...(entry.outcome !== "completed" && { outcome: entry.outcome }),
      } as AccessLogEntry);
    },
  };
}
