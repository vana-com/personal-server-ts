// Grants as an owner signs them for an app, on a Gateway that a test can make
// answer something else. The app's key stays with the test.
import type { privateKeyToAccount } from "viem/accounts";
import {
  BUILDER_REGISTRATION_TYPES,
  GRANT_REGISTRATION_TYPES,
  builderRegistrationDomain,
  grantRegistrationDomain,
  type DataPortabilityGatewayConfig,
} from "@opendatalabs/vana-sdk/node";
import {
  deriveBuilderId,
  type SignedBuilder,
  type SignedGrant,
} from "@opendatalabs/personal-server-ts-core/policy";
import { DEFAULTS } from "@opendatalabs/personal-server-ts-core/schemas";

type Account = ReturnType<typeof privateKeyToAccount>;
export const CHAIN_ID = 14800;
export const gatewayConfig = {
  chainId: CHAIN_ID,
  contracts: DEFAULTS.gateway.contracts,
} as DataPortabilityGatewayConfig;

export async function signedBuilder(app: Account): Promise<SignedBuilder> {
  const message = {
    ownerAddress: app.address,
    granteeAddress: app.address,
    publicKey: app.publicKey,
    appUrl: "https://claude.ai",
  };
  return {
    ...message,
    id: deriveBuilderId(message, gatewayConfig),
    addedAt: "2026-01-21T10:00:00.000Z",
    signature: await app.signTypedData({
      domain: builderRegistrationDomain(gatewayConfig),
      types: BUILDER_REGISTRATION_TYPES,
      primaryType: "BuilderRegistration",
      message,
    }),
  };
}

export async function signedGrant(
  number: number,
  owner: Account,
  builder: SignedBuilder,
  scopes: string[],
  /** The end of the grant, in seconds, as the owner signs it. 0: none. */
  expiresAt = 0n,
  grantVersion = 1n,
): Promise<SignedGrant> {
  const message = {
    grantorAddress: owner.address,
    granteeId: builder.id as `0x${string}`,
    scopes,
    grantVersion,
    expiresAt,
  };
  return {
    ...message,
    id: `0x${String(number).padStart(64, "0")}`,
    grantVersion: String(grantVersion),
    expiresAt: expiresAt
      ? new Date(Number(expiresAt) * 1000).toISOString()
      : null,
    revokedAt: null,
    signature: await owner.signTypedData({
      domain: grantRegistrationDomain(gatewayConfig),
      types: GRANT_REGISTRATION_TYPES,
      primaryType: "GrantRegistration",
      message,
    }),
  } as unknown as SignedGrant;
}
