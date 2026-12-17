import { describe, expect, it, vi } from "vitest";
import { McpOwnerAccessRevokedError } from "@opendatalabs/personal-server-ts-server/mcp/tee";
import { dispatchOwnerMcp } from "./dispatch.js";
import { userPsId } from "@opendatalabs/vana-sdk/protocol/identity";
import { createFakeDstackClient } from "../dstack/fake.js";
import { deriveEnclaveIdentity } from "../identity/wallet.js";
import { seal } from "../sealing/envelope.js";

describe("TEE MCP owner wakeup", () => {
  it("refuses a retired or replaced cached identity before opening its sealed envelope", async () => {
    const owner = "0x1111111111111111111111111111111111111111";
    const id = userPsId(14800, owner);
    const client = { deriveKey: vi.fn() };
    const registry = { acquire: vi.fn() };
    const state = {
      getIdentity: vi
        .fn()
        .mockResolvedValue({ userPsId: id, epoch: 1, enclaveAddress: owner }),
    };
    const fetch = vi.fn().mockResolvedValue(
      Response.json({
        state: "sealed",
        sealed: true,
        identity: {
          userPsId: id,
          epoch: 2,
          ownerAddress: owner,
          chainId: 14800,
        },
      }),
    );
    await expect(
      dispatchOwnerMcp(
        new Request("https://mcp-dev.vana.org/mcp", {
          method: "POST",
          body: "{}",
        }),
        { grants: [{ scopes: ["spotify.profile"] }] } as never,
        { owner, chainId: 14800 },
        {
          state,
          client,
          registry,
          gatewayUrl: "https://gateway.example",
          chainId: 14800,
          fetch,
        } as never,
      ),
    ).rejects.toThrow("identity");
    expect(client.deriveKey).not.toHaveBeenCalled();
    expect(registry.acquire).not.toHaveBeenCalled();
  });

  it("reports a retired identity as revoked owner access, not as an outage", async () => {
    const owner = "0x1111111111111111111111111111111111111111";
    const id = userPsId(14800, owner);
    const client = { deriveKey: vi.fn() };
    const registry = { acquire: vi.fn() };
    const state = {
      getIdentity: vi
        .fn()
        .mockResolvedValue({ userPsId: id, epoch: 1, enclaveAddress: owner }),
    };
    const fetch = vi
      .fn()
      .mockResolvedValue(Response.json({ state: "retired", sealed: false }));
    await expect(
      dispatchOwnerMcp(
        new Request("https://mcp-dev.vana.org/mcp", {
          method: "POST",
          body: "{}",
        }),
        { grants: [{ scopes: ["spotify.profile"] }] } as never,
        { owner, chainId: 14800 },
        {
          state,
          client,
          registry,
          gatewayUrl: "https://gateway.example",
          chainId: 14800,
          fetch,
        } as never,
      ),
    ).rejects.toBeInstanceOf(McpOwnerAccessRevokedError);
    expect(registry.acquire).not.toHaveBeenCalled();
  });

  it("starts a sandbox that loads nothing before the request it is for", async () => {
    const owner = "0x1111111111111111111111111111111111111111";
    const id = userPsId(14800, owner);
    const client = createFakeDstackClient({ appId: "22".repeat(20) });
    const derived = await deriveEnclaveIdentity(client, id, 1);
    const acquire = vi.fn(
      async (
        _key: string,
        _spec: (token: string) => { env: Record<string, string> },
      ) => {
        throw new Error("started");
      },
    );
    const dispatched = dispatchOwnerMcp(
      new Request("https://mcp-dev.vana.org/mcp", {
        method: "POST",
        body: JSON.stringify({
          method: "tools/call",
          params: {
            name: "search_personal_context",
            arguments: { query: "x", maxScopes: 1 },
          },
        }),
      }),
      {
        grants: [{ grantId: "g", scopes: ["chatgpt.*", "github.*"] }],
      } as never,
      { owner, chainId: 14800 },
      {
        state: {
          getIdentity: async () => ({
            userPsId: id,
            epoch: 1,
            enclaveAddress: derived.address,
            enclavePublicKey: derived.publicKey,
            sealedEnvelope: await seal(
              client,
              id,
              1,
              new Uint8Array(65).fill(7),
            ),
          }),
        },
        client,
        registry: { acquire },
        contracts: {},
        gatewayUrl: "https://gateway.example",
        chainId: 14800,
        fetch: async () =>
          Response.json({
            state: "sealed",
            sealed: true,
            identity: {
              userPsId: id,
              epoch: 1,
              ownerAddress: owner,
              chainId: 14800,
              address: derived.address,
              publicKey: derived.publicKey,
            },
          }),
      } as never,
    );
    await expect(dispatched).rejects.toThrow("started");
    // The secret is wiped by now; only the names matter here.
    const spec = acquire.mock.calls[0]![1]("token");
    expect(spec.env.PS_HYDRATE_SCOPES).toBe("");
  });
});
