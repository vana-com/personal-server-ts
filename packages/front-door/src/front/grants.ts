/**
 * What the Gateway says about each grant of a connection. The MCP entry wants
 * one yes or no for all of them; here a grant that ended does not take the
 * others with it, and only a grant that is known to have ended counts as dead.
 */

import type { DataPortabilityGatewayConfig } from "@opendatalabs/vana-sdk/node";
import { parseGatewayGrantDeadline } from "@opendatalabs/personal-server-ts-core/grants";
import {
  narrowGrants,
  type McpConnectionGrant,
  type McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import type { McpOwnerBinding } from "@opendatalabs/personal-server-ts-server/mcp/tee";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import {
  deriveBuilderId,
  verifyHistoricalGrantSignatures,
} from "@opendatalabs/personal-server-ts-core/policy";
import type { Gateway } from "./gateway.js";

const LOOKUPS_AT_ONCE = 8;

export interface GrantFact extends McpConnectionGrant {
  version: bigint;
  expiryMs: number;
  ended: boolean;
}

export interface CheckedGrants {
  live: McpConnectionGrant[];
  /** Revoked, expired, or removed from a newer signed registration. */
  dead: McpConnectionGrant[];
  /** Unknown to the Gateway, or not what was approved. Says nothing final. */
  refused: McpConnectionGrant[];
}

/** Rejects when the Gateway did not answer about every one of them. */
export async function checkGrants(options: {
  gateway: Pick<Gateway, "client">;
  signal?: AbortSignal;
  onChecked?(grant: GrantFact): void;
  gatewayConfig: DataPortabilityGatewayConfig;
  connection: Pick<McpConnectionRecord, "granteeAddress" | "granteePublicKey">;
  binding: McpOwnerBinding;
  grants: McpConnectionGrant[];
  /**
   * Only for grants the connection already holds. The Gateway replaces a grant
   * in place, so a wider one hides the settled one until it settles itself.
   * Its signature names every scope still served, so those stay readable: the
   * result never has more than `grants` asks for. A paid replacement is on its
   * way to the chain. A failed or unpaid one is not, and what the chain then
   * holds may be narrower, so it stays refused until the owner signs again.
   */
  isReplacing?: boolean;
}): Promise<CheckedGrants> {
  const { gateway, gatewayConfig, connection, binding, grants } = options;
  const { client } = gateway;
  const builder = await client.getBuilder(connection.granteeAddress);
  const checked: CheckedGrants = { live: [], dead: [], refused: [] };

  async function check(grantId: string): Promise<GrantFact | "refused"> {
    const grant = await client.getGrant(grantId);
    if (
      !builder ||
      !grant ||
      binding.chainId !== gatewayConfig.chainId ||
      !isSameId(builder.granteeAddress, connection.granteeAddress) ||
      !isSameId(builder.publicKey, connection.granteePublicKey) ||
      !isSameId(grant.id, grantId) ||
      !/^(0|[1-9]\d{0,77})$/.test(grant.grantVersion)
    )
      return "refused";
    const version = BigInt(grant.grantVersion);
    if (grant.revokedAt !== null) {
      // DELETE increments grantVersion but retains the original signature.
      // A Gateway withdrawal may remove access only for this exact binding.
      if (
        !isSameId(grant.grantorAddress, binding.owner) ||
        !isSameId(grant.granteeId, deriveBuilderId(builder, gatewayConfig))
      )
        return "refused";
      const at = grant.revokedAt;
      // Require an ISO instant here, never decimal seconds.
      const time =
        typeof at === "string" &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(at) &&
        parseGatewayGrantDeadline(at);
      if (!time || time.expiryMs <= 0 || time.expiryMs > Date.now())
        return "refused";
      const revoked = {
        grantId,
        version,
        scopes: [],
        ended: true,
        expiryMs: 0,
      };
      options.onChecked?.(revoked);
      return revoked;
    }
    try {
      await verifyHistoricalGrantSignatures({
        grant,
        builder,
        gatewayConfig,
        ownerAddress: binding.owner,
      });
    } catch (error) {
      if (error instanceof ProtocolError && error.code < 500) return "refused";
      throw error;
    }
    const now = Date.now();
    const deadline = parseGatewayGrantDeadline(grant.expiresAt);
    if (
      deadline === undefined ||
      (deadline &&
        (deadline.unixSeconds <= 0n || deadline.expiryMs % 1000 !== 0))
    )
      return "refused";
    const expired = deadline !== null && deadline.expiryMs <= now;
    const fact = {
      grantId,
      version,
      scopes: grant.scopes,
      ended: expired,
      expiryMs: deadline?.expiryMs ?? Infinity,
    };
    // The signed expiry still constrains other reads if the Gateway's
    // unsigned status went stale while this request was being verified.
    options.onChecked?.(fact);
    const status: unknown = grant.status;
    const isSettling =
      options.isReplacing === true &&
      (status === "pending" || status === "submitting") &&
      grant.paymentStatus === "paid";
    if (
      (grant.expired !== undefined && grant.expired !== expired) ||
      (status !== undefined &&
        status !== "confirmed" &&
        status !== "active" &&
        status !== "finalized" &&
        !isSettling &&
        !(status === "expired" && expired))
    )
      return "refused";
    return fact;
  }
  for (let from = 0; from < grants.length; from += LOOKUPS_AT_ONCE) {
    options.signal?.throwIfAborted();
    const some = grants.slice(from, from + LOOKUPS_AT_ONCE);
    const results = await Promise.all(
      some.map(async (asked) => {
        const result = await check(asked.grantId);
        if (result === "refused") return result;
        return result.ended
          ? "dead"
          : (narrowGrants([asked], [result])[0] ?? "dead");
      }),
    );
    results.forEach((result, i) => {
      const asked = some[i]!;
      if (typeof result === "string") {
        checked[result].push(asked);
        return;
      }
      checked.live.push(result);
      const scopes = asked.scopes.filter((s) => !result.scopes.includes(s));
      if (scopes.length) checked.dead.push({ ...asked, scopes });
    });
  }
  return checked;
}

function isSameId(left: unknown, right: string): boolean {
  return typeof left === "string" && left.toLowerCase() === right.toLowerCase();
}
