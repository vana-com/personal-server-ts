import type { GatewayClient } from "@opendatalabs/vana-sdk/browser";
import {
  sameHash,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";

type Authority = Awaited<
  ReturnType<StreamLogReplicationEvidence["writerAuthority"]>
>;

/** Whether `owner` still lets this server write, as the Gateway lists it. */
export function registeredWriterAuthority(
  gateway: Pick<GatewayClient, "getServer">,
  owner: `0x${string}`,
): (writer: string) => Promise<Authority> {
  return async (writer) => {
    if (sameHash(writer, owner)) return "current";
    try {
      const registration = await gateway.getServer(writer);
      if (!registration) return "unknown";
      return sameHash(registration.ownerAddress, owner) &&
        sameHash(registration.serverAddress, writer) &&
        !registration.revokedAt
        ? "current"
        : "revoked";
    } catch {
      return "unknown";
    }
  };
}
