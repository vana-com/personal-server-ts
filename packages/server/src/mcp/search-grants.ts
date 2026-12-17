import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  lookUpLiveMcpGrants,
  type McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  gatewayGrantLiveness,
  type GatewayGrantResponse,
} from "@opendatalabs/personal-server-ts-core/grants";
import { lookUpAccess } from "../access-lookups.js";

/**
 * One hosted search. Start the first lookup alongside the file status check.
 * Consume it once, after loading, so expiry is judged when the answer starts.
 * The release check (also on a retry) always goes back to the Gateway.
 */
export function startSearchGrants(
  connection: McpConnectionRecord,
  gateway: GatewayClient,
  owner: string,
) {
  const initial = new Map<string, ReturnType<GatewayClient["getGrant"]>>();
  for (const { grantId } of connection.grants) {
    if (initial.has(grantId)) continue;
    const pending = lookUpAccess(() => gateway.getGrant(grantId));
    // Loading can fail or finish after the lookup rejects.
    pending.catch(() => undefined);
    initial.set(grantId, pending);
  }

  let first = true;
  const checked: GatewayGrantResponse[] = [];
  async function verify() {
    if (first) {
      first = false;
      return lookUpLiveMcpGrants(connection, {
        getGrant: (id) => initial.get(id)!,
      });
    }
    checked.length = 0;
    let builder: ReturnType<GatewayClient["getBuilder"]> | undefined;
    return lookUpLiveMcpGrants(connection, {
      async getGrant(id) {
        builder ??= gateway.getBuilder(connection.granteeAddress);
        const [app, grant] = await Promise.all([builder, gateway.getGrant(id)]);
        if (
          !app ||
          !grant ||
          app.granteeAddress.toLowerCase() !==
            connection.granteeAddress.toLowerCase() ||
          app.publicKey.toLowerCase() !==
            connection.granteePublicKey.toLowerCase() ||
          grant.id.toLowerCase() !== id.toLowerCase() ||
          grant.grantorAddress?.toLowerCase() !== owner.toLowerCase() ||
          grant.granteeId.toLowerCase() !== app.id.toLowerCase()
        )
          return null;
        if (gatewayGrantLiveness(grant, Date.now()).status === "live")
          checked.push(grant);
        return grant;
      },
    });
  }

  return {
    verify,
    // The account mode lookup may finish later than the grants.
    assertCurrent() {
      const now = Date.now();
      if (
        checked.some(
          (grant) => gatewayGrantLiveness(grant, now).status !== "live",
        )
      )
        throw new Error("Search grant expired");
    },
  };
}
