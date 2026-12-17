/**
 * What the Gateway says about each grant of a connection. The MCP entry wants
 * one yes or no for all of them; here a grant that ended does not take the
 * others with it, and only a grant that is known to have ended counts as dead.
 */

import type {
  DataPortabilityGatewayConfig,
  GatewayGrantResponse,
} from "@opendatalabs/vana-sdk/node";
import { gatewayGrantLiveness } from "@opendatalabs/personal-server-ts-core/grants";
import type {
  McpConnectionGrant,
  McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  McpGrantRejectedError,
  verifyTeeMcpGrants,
  type McpOwnerBinding,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import type { Gateway } from "./gateway.js";

const LOOKUPS_AT_ONCE = 8;

export interface CheckedGrants {
  live: McpConnectionGrant[];
  /** Revoked or expired. Nothing brings them back. */
  dead: McpConnectionGrant[];
  /** Unknown to the Gateway, or not what was approved. Says nothing final. */
  refused: McpConnectionGrant[];
}

/** Rejects when the Gateway did not answer about every one of them. */
export async function checkGrants(options: {
  gateway: Pick<Gateway, "client">;
  gatewayConfig: DataPortabilityGatewayConfig;
  connection: Pick<McpConnectionRecord, "granteeAddress" | "granteePublicKey">;
  binding: McpOwnerBinding;
  grants: McpConnectionGrant[];
}): Promise<CheckedGrants> {
  const { gateway, gatewayConfig, connection, binding, grants } = options;
  const { client } = gateway;
  const builder = client.getBuilder(connection.granteeAddress);
  // Its failure is seen below, also when there is nothing to check.
  builder.catch(() => undefined);
  const checked: CheckedGrants = { live: [], dead: [], refused: [] };

  const check = async (asked: McpConnectionGrant) => {
    const grant = await client.getGrant(asked.grantId);
    try {
      await verifyTeeMcpGrants({
        connection,
        binding,
        grants: [asked],
        gatewayConfig,
        chainId: gatewayConfig.chainId,
        gateway: { getBuilder: () => builder, getGrant: async () => grant },
      });
      return "live";
    } catch (error) {
      if (!(error instanceof McpGrantRejectedError)) throw error;
      return grant && isSameId(grant.id, asked.grantId) && hasEnded(grant)
        ? "dead"
        : "refused";
    }
  };
  for (let from = 0; from < grants.length; from += LOOKUPS_AT_ONCE) {
    const some = grants.slice(from, from + LOOKUPS_AT_ONCE);
    const results = await Promise.all(some.map(check));
    results.forEach((result, i) => checked[result].push(some[i]!));
  }
  return checked;
}

/** Said outright: a missing field is a faulty answer, not a revocation. */
function hasEnded(grant: GatewayGrantResponse): boolean {
  return (
    (typeof grant.revokedAt === "string" &&
      Number.isFinite(Date.parse(grant.revokedAt))) ||
    (grant.revokedAt === null &&
      gatewayGrantLiveness(grant, Date.now()).status === "expired")
  );
}

function isSameId(left: string, right: string): boolean {
  return left.toLowerCase() === right.toLowerCase();
}
