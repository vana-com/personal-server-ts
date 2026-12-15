/**
 * Owner-signed grant rows for e2e tests. The Personal Server verifies the
 * owner's EIP-712 GrantRegistration signature on every gateway row it serves
 * a builder read under (spec/grant-read/), so a fixture row must carry a
 * real signature over exactly its fields.
 */
import { privateKeyToAccount } from "viem/accounts";
import {
  GRANT_REGISTRATION_TYPES,
  grantRegistrationDomain,
} from "@opendatalabs/vana-sdk/browser";
import { DEFAULTS } from "../../../packages/core/src/schemas/server-config.js";
import { signTestBuilderRow } from "../../../packages/core/src/test-utils/signed-grant-fixtures.js";

/** The test owner: a key the test holds, so it can sign grants. */
export const E2E_OWNER = privateKeyToAccount(`0x${"a1".repeat(32)}`);
/** The builder's owner: signs the BuilderRegistration the PS verifies. */
export const E2E_BUILDER_OWNER = privateKeyToAccount(`0x${"77".repeat(32)}`);

/**
 * A builder row as GET /v1/builders/:address returns it, signed by
 * E2E_BUILDER_OWNER, for the app key that signs builder requests. Its `id`
 * is the granteeId a grant to this builder must carry.
 */
export function e2eBuilderRow(appPrivateKey: `0x${string}`) {
  return signTestBuilderRow({
    builderOwner: E2E_BUILDER_OWNER,
    appKey: privateKeyToAccount(appPrivateKey),
    config: DEFAULTS.gateway as never,
  });
}

/** personal_sign of the master-key message: makes E2E_OWNER the server owner. */
export function e2eOwnerMasterKeySignature(): Promise<`0x${string}`> {
  return E2E_OWNER.signMessage({ message: "vana-master-key-v1" });
}

export async function signedGrantRow(input: {
  id: string;
  granteeId: string;
  scopes: string[];
  grantVersion?: bigint;
  expiresAt?: bigint;
  extra?: Record<string, unknown>;
}): Promise<Record<string, unknown>> {
  const grantVersion = input.grantVersion ?? 1n;
  const expiresAt = input.expiresAt ?? 0n;
  const signature = await E2E_OWNER.signTypedData({
    // The server's default gateway config (test servers do not override it).
    domain: grantRegistrationDomain(DEFAULTS.gateway as never),
    types: GRANT_REGISTRATION_TYPES,
    primaryType: "GrantRegistration",
    message: {
      grantorAddress: E2E_OWNER.address,
      granteeId: input.granteeId as `0x${string}`,
      scopes: input.scopes,
      grantVersion,
      expiresAt,
    },
  });
  return {
    id: input.id,
    grantorAddress: E2E_OWNER.address,
    granteeId: input.granteeId as `0x${string}`,
    scopes: input.scopes,
    signature,
    status: "confirmed",
    addedAt: new Date().toISOString(),
    expiresAt:
      expiresAt === 0n
        ? null
        : new Date(Number(expiresAt) * 1000).toISOString(),
    expired: false,
    revokedAt: null,
    revocationSignature: null,
    paymentStatus: "paid",
    paidAt: null,
    paidBy: null,
    grantVersion: grantVersion.toString(),
    settleTxHash: null,
    settleSubmittedAt: null,
    revocationTxHash: null,
    revocationSubmittedAt: null,
    fee: {
      asset: "0x0000000000000000000000000000000000000000",
      registrationFee: "0",
      dataAccessFee: "0",
      totalDue: "0",
    },
    ...input.extra,
  };
}
