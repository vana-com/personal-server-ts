import type {
  GatewayClient,
  DataPortabilityGatewayConfig,
} from "@opendatalabs/vana-sdk/node";
import { gatewayGrantLiveness } from "@opendatalabs/personal-server-ts-core/grants";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import { verifySignedArtifacts } from "@opendatalabs/personal-server-ts-core/policy";
import type {
  McpConnectionGrant,
  McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import type { McpOwnerBinding } from "./durable-state.js";

/**
 * The Gateway answered, and its answer does not allow the connection. Any other
 * error of the check says nothing about the grants and is worth a retry.
 */
export class McpGrantRejectedError extends Error {
  override readonly name = "McpGrantRejectedError";
}

/** One or more grants, each with an id and at least one scope. */
export function isGrantList(value: unknown): value is McpConnectionGrant[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every(
      (grant) =>
        grant &&
        typeof grant === "object" &&
        typeof grant.grantId === "string" &&
        grant.grantId.length > 0 &&
        Array.isArray(grant.scopes) &&
        grant.scopes.length > 0 &&
        grant.scopes.every(
          (scope: unknown) => typeof scope === "string" && scope.length > 0,
        ),
    )
  );
}

/** Rejects with `McpGrantRejectedError` only for a confirmed rejection. */
export async function verifyTeeMcpGrants(options: {
  connection: Pick<McpConnectionRecord, "granteeAddress" | "granteePublicKey">;
  binding: McpOwnerBinding;
  grants: McpConnectionGrant[];
  gateway: Pick<GatewayClient, "getGrant" | "getBuilder">;
  gatewayConfig: DataPortabilityGatewayConfig;
  chainId: number;
}): Promise<void> {
  if (options.binding.chainId !== options.chainId)
    throw new McpGrantRejectedError("MCP chain mismatch");
  const [builder, grants] = await Promise.all([
    options.gateway.getBuilder(options.connection.granteeAddress),
    Promise.all(
      options.grants.map(({ grantId }) => options.gateway.getGrant(grantId)),
    ),
  ]);
  if (
    !builder ||
    builder.granteeAddress.toLowerCase() !==
      options.connection.granteeAddress.toLowerCase() ||
    builder.publicKey.toLowerCase() !==
      options.connection.granteePublicKey.toLowerCase()
  )
    throw new McpGrantRejectedError("MCP grantee mismatch");
  for (const [index, requested] of options.grants.entries()) {
    const grant = grants[index];
    if (!grant || grant.id.toLowerCase() !== requested.grantId.toLowerCase())
      throw new McpGrantRejectedError("MCP grant missing");
    try {
      await verifySignedArtifacts({
        grant,
        builder,
        gatewayConfig: options.gatewayConfig,
        ownerAddress: options.binding.owner,
      });
    } catch (err) {
      if (err instanceof ProtocolError && err.code < 500)
        throw new McpGrantRejectedError(err.message, { cause: err });
      throw err;
    }
    if (requested.scopes.some((scope) => !grant.scopes.includes(scope)))
      throw new McpGrantRejectedError("MCP scope mismatch");
    const liveness = gatewayGrantLiveness(grant, Date.now());
    if (liveness.status !== "live") {
      throw new McpGrantRejectedError(
        liveness.status === "expired"
          ? "MCP grant expired"
          : "MCP grant is not live",
      );
    }
  }
}
