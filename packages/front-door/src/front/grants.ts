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

export interface CheckedGrants {
  live: McpConnectionGrant[];
  /** Earliest signed deadline among the permissions passed to the sandbox. */
  expiryMs?: number;
  /** Revoked, expired, or removed from a newer signed registration. */
  dead: McpConnectionGrant[];
  /** Unknown to the Gateway, or not what was approved. Says nothing final. */
  refused: McpConnectionGrant[];
}

/** Rejects when the Gateway did not answer about every one of them. */
export async function checkGrants(options: {
  gateway: Pick<Gateway, "client">;
  signal?: AbortSignal;
  onEnded?(grant: McpConnectionGrant): void;
  gatewayConfig: DataPortabilityGatewayConfig;
  connection: Pick<McpConnectionRecord, "granteeAddress" | "granteePublicKey">;
  binding: McpOwnerBinding;
  grants: McpConnectionGrant[];
}): Promise<CheckedGrants> {
  const { gateway, gatewayConfig, connection, binding, grants } = options;
  const { client } = gateway;
  const builder = await client.getBuilder(connection.granteeAddress);
  const checked: CheckedGrants = { live: [], dead: [], refused: [] };

  const check = async (
    asked: McpConnectionGrant,
  ): Promise<McpConnectionGrant | "dead" | "refused"> => {
    const grant = await client.getGrant(asked.grantId);
    if (
      !builder ||
      !grant ||
      binding.chainId !== gatewayConfig.chainId ||
      !isSameId(builder.granteeAddress, connection.granteeAddress) ||
      !isSameId(builder.publicKey, connection.granteePublicKey) ||
      !isSameId(grant.id, asked.grantId)
    )
      return "refused";
    if (grant.revokedAt !== null) {
      // DELETE increments grantVersion but retains the original signature.
      // A Gateway withdrawal may remove access only for this exact binding.
      if (
        !isSameId(grant.grantorAddress, binding.owner) ||
        !isSameId(grant.granteeId, deriveBuilderId(builder, gatewayConfig))
      )
        return "refused";
      const at = grant.revokedAt;
      if (
        typeof at !== "string" ||
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(at)
      )
        return "refused";
      const time = parseGatewayGrantDeadline(at);
      return time && time.expiryMs > 0 && time.expiryMs <= Date.now()
        ? "dead"
        : "refused";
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
    const status: unknown = grant.status;
    if (
      (grant.expired !== undefined && grant.expired !== expired) ||
      (status !== undefined &&
        status !== "confirmed" &&
        status !== "active" &&
        status !== "finalized" &&
        !(status === "expired" && expired))
    )
      return "refused";
    if (expired) return "dead";
    const [live] = narrowGrants(
      [asked],
      [{ grantId: asked.grantId, scopes: grant.scopes }],
    );
    if (live && deadline)
      checked.expiryMs = Math.min(
        checked.expiryMs ?? Infinity,
        deadline.expiryMs,
      );
    return live ?? "dead";
  };
  for (let from = 0; from < grants.length; from += LOOKUPS_AT_ONCE) {
    options.signal?.throwIfAborted();
    const some = grants.slice(from, from + LOOKUPS_AT_ONCE);
    const results = await Promise.all(
      some.map(async (asked) => {
        const result = await check(asked);
        const live = typeof result === "string" ? undefined : result;
        const removed = asked.scopes.filter(
          (scope) => !live?.scopes.includes(scope),
        );
        const dead =
          result !== "refused" && removed.length
            ? { ...asked, scopes: removed }
            : undefined;
        // Do not wait for a sibling lookup that might stall or reject.
        if (dead) options.onEnded?.(dead);
        return {
          live,
          dead,
          refused: result === "refused" ? asked : undefined,
        };
      }),
    );
    for (const { live, dead, refused } of results) {
      if (live) checked.live.push(live);
      if (dead) checked.dead.push(dead);
      if (refused) checked.refused.push(refused);
    }
  }
  return checked;
}

function isSameId(left: unknown, right: string): boolean {
  return typeof left === "string" && left.toLowerCase() === right.toLowerCase();
}
