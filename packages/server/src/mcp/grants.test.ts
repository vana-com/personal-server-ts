import { describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import {
  BUILDER_REGISTRATION_TYPES,
  GRANT_REGISTRATION_TYPES,
  builderRegistrationDomain,
  grantRegistrationDomain,
} from "@opendatalabs/vana-sdk/node";
import {
  deriveBuilderId,
  type SignedBuilder,
  type SignedGrant,
} from "@opendatalabs/personal-server-ts-core/policy";
import {
  createInMemoryMcpConnectionStore,
  createMcpConnection,
  loadMcpGranteeAccount,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { DEFAULTS } from "@opendatalabs/personal-server-ts-core/schemas";
import { McpGrantRejectedError, verifyTeeMcpGrants } from "./grants.js";

async function signedGrantOptions(
  expiresAt: string | null = null,
  signedExpirySeconds = 0n,
) {
  const owner = privateKeyToAccount(`0x${"12".repeat(32)}`);
  const store = createInMemoryMcpConnectionStore();
  const created = await createMcpConnection(
    {},
    { store, publicOrigin: "https://mcp-dev.vana.org" },
  );
  const connection = (await store.getById(created.connectionId))!;
  const grantee = loadMcpGranteeAccount({
    address: connection.granteeAddress,
    publicKey: connection.granteePublicKey,
    encryptedPrivateKey: connection.encryptedGranteePrivateKey,
  });
  const gatewayConfig = {
    chainId: 14800,
    contracts: DEFAULTS.gateway.contracts,
  };
  const builderMessage = {
    ownerAddress: grantee.address,
    granteeAddress: grantee.address,
    publicKey: grantee.publicKey,
    appUrl: "https://claude.ai",
  };
  const builder: SignedBuilder = {
    ...builderMessage,
    id: deriveBuilderId(builderMessage, gatewayConfig),
    addedAt: new Date().toISOString(),
    signature: await grantee.signTypedData({
      domain: builderRegistrationDomain(gatewayConfig),
      types: BUILDER_REGISTRATION_TYPES,
      primaryType: "BuilderRegistration",
      message: builderMessage,
    }),
  };
  const grantMessage = {
    grantorAddress: owner.address,
    granteeId: builder.id as `0x${string}`,
    scopes: ["spotify.profile"],
    grantVersion: 1n,
    expiresAt: signedExpirySeconds,
  };
  const grant = {
    id: `0x${"34".repeat(32)}`,
    ...grantMessage,
    grantVersion: "1",
    expiresAt,
    revokedAt: null,
    signature: await owner.signTypedData({
      domain: grantRegistrationDomain(gatewayConfig),
      types: GRANT_REGISTRATION_TYPES,
      primaryType: "GrantRegistration",
      message: grantMessage,
    }),
  } as SignedGrant;
  return {
    connection,
    binding: { owner: owner.address, chainId: 14800 },
    grants: [{ grantId: grant.id, scopes: ["spotify.profile"] }],
    gateway: {
      getBuilder: vi.fn().mockResolvedValue(builder),
      getGrant: vi.fn().mockResolvedValue(grant),
    },
    gatewayConfig,
    chainId: 14800,
  };
}

describe("TEE owner grant proof", () => {
  it("requests the builder and grant together", async () => {
    const options = await signedGrantOptions();
    const checking = verifyTeeMcpGrants(options);
    expect(options.gateway.getBuilder).toHaveBeenCalledOnce();
    expect(options.gateway.getGrant).toHaveBeenCalledOnce();
    await checking;
  });

  it("accepts the signed owner/grantee binding and rejects a different owner or expanded scopes", async () => {
    const options = await signedGrantOptions();
    const { connection } = options;
    await expect(verifyTeeMcpGrants(options)).resolves.toBeUndefined();
    await expect(
      verifyTeeMcpGrants({
        ...options,
        binding: { owner: connection.granteeAddress, chainId: 14800 },
      }),
    ).rejects.toThrow();
    await expect(
      verifyTeeMcpGrants({
        ...options,
        grants: [{ ...options.grants[0], scopes: ["spotify.history"] }],
      }),
    ).rejects.toThrow("scope");
    await expect(
      verifyTeeMcpGrants({
        ...options,
        connection: { ...connection, granteePublicKey: "0x04" },
      }),
    ).rejects.toThrow("grantee");
  });

  it("tells a rejected grant from one that could not be looked up", async () => {
    const options = await signedGrantOptions();
    const answered = (gateway: object) =>
      verifyTeeMcpGrants({
        ...options,
        gateway: { ...options.gateway, ...gateway },
      });
    const grant = await options.gateway.getGrant();
    for (const rejected of [
      { getGrant: async () => null },
      { getBuilder: async () => null },
      { getGrant: async () => ({ ...grant, revokedAt: "2026-01-01" }) },
      { getGrant: async () => ({ ...grant, signature: "0x00" }) },
    ])
      await expect(answered(rejected)).rejects.toBeInstanceOf(
        McpGrantRejectedError,
      );
    const down = async () => {
      throw new Error("Gateway error: 503");
    };
    for (const outage of [
      { getGrant: down },
      { getBuilder: down },
      { getGrant: async () => ({ ...grant, scopes: undefined }) },
    ]) {
      const error = await answered(outage).catch((err: unknown) => err);
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(McpGrantRejectedError);
    }
  });

  it("accepts a signed grant until the clock reaches its fractional deadline", async () => {
    const options = await signedGrantOptions(
      "2030-01-01T00:00:00.123456Z",
      1893456000n,
    );
    const now = vi
      .spyOn(Date, "now")
      .mockReturnValue(Date.parse("2030-01-01T00:00:00.123Z"));
    try {
      await expect(verifyTeeMcpGrants(options)).resolves.toBeUndefined();
      now.mockReturnValue(Date.parse("2030-01-01T00:00:00.124Z"));
      await expect(verifyTeeMcpGrants(options)).rejects.toThrow(
        "MCP grant expired",
      );
    } finally {
      now.mockRestore();
    }
  });
});
