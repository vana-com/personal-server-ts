import {
  scopeCoveredByGrant,
  type DataPortabilityGatewayConfig,
  type GatewayClient,
} from "@opendatalabs/vana-sdk/node";
import type { PersonalServerApiAuthPort } from "@opendatalabs/personal-server-ts-core/api";
import { authenticateRequest } from "@opendatalabs/personal-server-ts-core/auth";
import {
  GrantRequiredError,
  InvalidSignatureError,
  NotOwnerError,
  ProtocolError,
  ScopeMismatchError,
} from "@opendatalabs/personal-server-ts-core/errors";
import {
  generateMcpGrantee,
  type McpConnectionGrant,
  type McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  isSystemScope,
  verifyDataReadPolicy,
} from "@opendatalabs/personal-server-ts-core/policy";
import type { RuntimeAvailabilityPort } from "@opendatalabs/personal-server-ts-core/ports";
import type { McpRequestAccess } from "../routes/mcp.js";
import {
  isGrantList,
  McpGrantRejectedError,
  verifyTeeMcpGrants,
} from "./grants.js";

/** What a front door says of the connection behind one request. No key. */
export interface PersonConnection {
  readonly id: string;
  readonly granteeAddress: `0x${string}`;
  readonly granteePublicKey: `0x${string}`;
  /** The grants of the connection, each with the scopes it may use. */
  readonly grants: readonly McpConnectionGrant[];
}

export interface PersonAccessDeps {
  /** The one owner and chain this server answers for. */
  readonly owner: `0x${string}`;
  readonly chainId: number;
  readonly gateway: Pick<GatewayClient, "getGrant" | "getBuilder">;
  readonly gatewayConfig: DataPortabilityGatewayConfig;
  /** The origin the executor of the request is given. */
  readonly serverOrigin: string | (() => string);
  readonly runtimeAvailability?: RuntimeAvailabilityPort;
}

/** The second and third argument of a `createHostedMcpExecutor` call. */
export interface PersonAccess {
  readonly connection: McpConnectionRecord;
  readonly access: McpRequestAccess;
}

/** One read's lookups: each is made once, so its checks see one answer. */
function oneAnswer(
  gateway: PersonAccessDeps["gateway"],
): PersonAccessDeps["gateway"] {
  const builders = new Map<string, ReturnType<typeof gateway.getBuilder>>();
  const grants = new Map<string, ReturnType<typeof gateway.getGrant>>();
  const once = <T>(made: Map<string, T>, key: string, look: () => T): T => {
    const known = made.get(key);
    if (known !== undefined) return known;
    const answer = look();
    made.set(key, answer);
    return answer;
  };
  return {
    getBuilder: (address) =>
      once(builders, address.toLowerCase(), () => gateway.getBuilder(address)),
    getGrant: (grantId) =>
      once(grants, grantId.toLowerCase(), () => gateway.getGrant(grantId)),
  };
}

/**
 * The grant checks of a server that answers for one owner and trusts no front
 * door: it looks up each grant and the app it was given to, and checks their
 * signatures itself, before the request and again for each read in it. The
 * app's own private key is not needed. A key made for the request signs the
 * reads inside this process, and opens nothing else.
 *
 * Rejects with `McpGrantRejectedError` when a grant does not stand. Any other
 * error, such as an outage of the Gateway, says nothing about the grants.
 */
export function createPersonAccess(
  deps: PersonAccessDeps,
): (connection: PersonConnection) => Promise<PersonAccess> {
  const { owner, chainId, gatewayConfig } = deps;

  return async (person) => {
    if (!isGrantList(person.grants))
      throw new McpGrantRejectedError("MCP connection has no grants");
    const { granteeAddress, granteePublicKey } = person;
    // Copied: what was checked here is what every read is held to.
    const granted = person.grants.map(({ grantId, scopes }) => ({
      grantId,
      scopes: [...scopes],
    }));
    const verify = (
      grants: McpConnectionGrant[],
      gateway: PersonAccessDeps["gateway"],
    ) =>
      verifyTeeMcpGrants({
        connection: { granteeAddress, granteePublicKey },
        binding: { owner, chainId },
        grants,
        gateway,
        gatewayConfig,
        chainId: gatewayConfig.chainId,
      });
    await verify(granted, oneAnswer(deps.gateway));

    const { key, account } = generateMcpGrantee();

    /** The grant a read was signed for, of those this request came with. */
    async function grantOf(request: Request): Promise<McpConnectionGrant> {
      const { auth } = await authenticateRequest({
        request,
        serverOrigin: deps.serverOrigin,
      });
      if (auth.signer.toLowerCase() !== account.address.toLowerCase())
        throw new InvalidSignatureError({
          reason: "Not a read of this request",
        });
      const grantId = auth.payload.grantId;
      const scopes = granted
        .filter((grant) => grant.grantId === grantId)
        .flatMap((grant) => grant.scopes);
      if (!grantId || scopes.length === 0)
        throw new GrantRequiredError({
          reason: "Not a grant of this request",
        });
      return { grantId, scopes };
    }

    async function stillStands(
      grant: McpConnectionGrant,
      gateway: PersonAccessDeps["gateway"],
    ): Promise<void> {
      try {
        await verify([grant], gateway);
      } catch (error) {
        if (!(error instanceof McpGrantRejectedError)) throw error;
        throw error.cause instanceof ProtocolError
          ? error.cause
          : new GrantRequiredError({
              reason: error.message,
              grantId: grant.grantId,
            });
      }
    }

    const auth: McpRequestAccess["auth"] = {
      async authorizeOwner() {
        throw new NotOwnerError({ reason: "An MCP request is not the owner" });
      },
      async authorizeBuilderList(request) {
        const grant = await grantOf(request);
        await stillStands(grant, oneAnswer(deps.gateway));
        return {
          grantedScopes: grant.scopes.filter((scope) => !isSystemScope(scope)),
        };
      },
      async authorizeBuilderRead({ request, scope, fileId }) {
        const grant = await grantOf(request);
        // The live grant may hold more than the owner let this client use.
        if (!scopeCoveredByGrant(scope, grant.scopes))
          throw new ScopeMismatchError({
            requestedScope: scope,
            grantedScopes: grant.scopes,
          });
        const gateway = oneAnswer(deps.gateway);
        await verifyDataReadPolicy(
          {
            signer: granteeAddress,
            granteePublicKey,
            grantId: grant.grantId,
            requestedScope: scope,
            fileId,
            serverOwner: owner,
          },
          {
            authSessionVerifier: gateway,
            grantVerifier: gateway,
            runtimeAvailability: deps.runtimeAvailability,
          },
        );
        await stillStands(grant, gateway);
        return { builder: granteeAddress, grantId: grant.grantId };
      },
    } satisfies PersonalServerApiAuthPort;

    const now = new Date().toISOString();
    return {
      connection: {
        id: person.id,
        displayName: "MCP",
        granteeAddress,
        granteePublicKey,
        encryptedGranteePrivateKey: key.encryptedPrivateKey,
        tokenHash: "",
        status: "approved",
        grants: granted,
        createdAt: now,
        approvedAt: now,
      },
      access: { granteeAccount: account, auth },
    };
  };
}
