import type { SessionTokenVerifierPort } from "@opendatalabs/personal-server-ts-core/auth";
import {
  pdppAuthRoutes as sharedRoutes,
  type PdppAuthRouteDeps as SharedDeps,
} from "@opendatalabs/personal-server-ts-core/pdpp-http";
import { createWeb3AuthMiddleware } from "../middleware/web3-auth.js";
import { createOwnerCheckMiddleware } from "../middleware/owner-check.js";
import { createBodyLimit, DEFAULT_MAX_SIZE } from "../middleware/body-limit.js";

export {
  OWNER_TOKEN_TTL_SECONDS,
  pdppAsMetadataHandler,
  pdppIssuerIdentifier,
  type PdppChainRegistrarPort,
} from "@opendatalabs/personal-server-ts-core/pdpp-http";

export interface PdppAuthRouteDeps extends Omit<
  SharedDeps,
  "ownerProof" | "verifiedOwnerSigner"
> {
  ownerAuth?: {
    serverOrigin: string | (() => string);
    serverOwner?: `0x${string}`;
    devToken?: string;
    accessToken?: string;
    tokenStore?: SessionTokenVerifierPort;
  };
}

export function pdppAuthRoutes({ ownerAuth, ...deps }: PdppAuthRouteDeps) {
  return sharedRoutes({
    ...deps,
    ...(ownerAuth && {
      ownerProof: [
        createBodyLimit(DEFAULT_MAX_SIZE),
        createWeb3AuthMiddleware(ownerAuth),
        createOwnerCheckMiddleware(ownerAuth.serverOwner),
      ],
      verifiedOwnerSigner: (c) => c.get("auth")?.signer,
    }),
  });
}
