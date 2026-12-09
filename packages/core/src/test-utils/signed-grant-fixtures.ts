/**
 * Real-signature fixtures for tests that run the production grant check
 * (createGrantAuthenticity): an owner-signed BuilderRegistration row and an
 * owner-signed GrantRegistration row for the default deployment domain.
 */
import type { PrivateKeyAccount } from "viem/accounts";
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/browser";
import {
  BUILDER_REGISTRATION_TYPES,
  GRANT_REGISTRATION_TYPES,
  builderRegistrationDomain,
  grantRegistrationDomain,
} from "@opendatalabs/vana-sdk/browser";
import { DEFAULTS } from "../schemas/server-config.js";
import { deriveBuilderId } from "../policy/signed-artifacts.js";

export const DEFAULT_TEST_GATEWAY_CONFIG = {
  chainId: DEFAULTS.gateway.chainId,
  contracts: DEFAULTS.gateway.contracts,
} as const;

type Config = { chainId: number; contracts: Record<string, string> };

/** A builder row as GET /v1/builders/:address returns it, signed by `builderOwner`. */
export async function signTestBuilderRow(params: {
  builderOwner: PrivateKeyAccount;
  appKey: PrivateKeyAccount;
  appUrl?: string;
  config?: Config;
}) {
  const config = params.config ?? DEFAULT_TEST_GATEWAY_CONFIG;
  const fields = {
    ownerAddress: params.builderOwner.address,
    granteeAddress: params.appKey.address,
    publicKey: params.appKey.publicKey,
    appUrl: params.appUrl ?? "https://builder.local",
  };
  const signature = await params.builderOwner.signTypedData({
    domain: builderRegistrationDomain(config as never),
    types: BUILDER_REGISTRATION_TYPES,
    primaryType: "BuilderRegistration",
    message: fields,
  });
  return {
    id: deriveBuilderId(fields, config as never) as `0x${string}`,
    ...fields,
    addedAt: "2026-05-08T00:00:00.000Z",
    signature,
  };
}

/** Adds the owner's GrantRegistration signature over the row's own fields. */
export async function signTestGrantRow<T extends GatewayGrantResponse>(
  row: T,
  owner: PrivateKeyAccount,
  config: Config = DEFAULT_TEST_GATEWAY_CONFIG,
): Promise<T & { signature: `0x${string}` }> {
  const expiresAt =
    row.expiresAt === null || row.expiresAt === undefined
      ? 0n
      : BigInt(Math.floor(Date.parse(row.expiresAt as string) / 1000));
  const signature = await owner.signTypedData({
    domain: grantRegistrationDomain(config as never),
    types: GRANT_REGISTRATION_TYPES,
    primaryType: "GrantRegistration",
    message: {
      grantorAddress: owner.address,
      granteeId: row.granteeId as `0x${string}`,
      scopes: row.scopes,
      grantVersion: BigInt(row.grantVersion),
      expiresAt,
    },
  });
  return { ...row, signature };
}
