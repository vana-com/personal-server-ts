import { describe, expect, it, vi } from "vitest";
import { McpOwnerAccessRevokedError } from "@opendatalabs/personal-server-ts-server/mcp/tee";
import { userPsId } from "@opendatalabs/vana-sdk/protocol/identity";
import { createFleetMcpRouting, resolveFleetOwner } from "./router.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const BINDING = { owner: OWNER, chainId: 14800 } as const;

describe("fleet owner resolution", () => {
  const options = (fetch: typeof globalThis.fetch) => ({
    chainId: 14800,
    gatewayUrl: "https://gateway.example",
    fetch,
  });

  it("separates a withdrawn owner identity from a gateway outage", async () => {
    const retired = vi
      .fn()
      .mockResolvedValue(Response.json({ state: "retired", sealed: false }));
    await expect(
      resolveFleetOwner(BINDING, options(retired as never)),
    ).rejects.toBeInstanceOf(McpOwnerAccessRevokedError);

    const down = vi.fn().mockResolvedValue(new Response(null, { status: 500 }));
    const outage = resolveFleetOwner(BINDING, options(down as never));
    await expect(outage).rejects.not.toBeInstanceOf(McpOwnerAccessRevokedError);
  });

  it("returns the live epoch while the identity is sealed", async () => {
    const fetch = vi.fn().mockResolvedValue(
      Response.json({
        state: "sealed",
        sealed: true,
        identity: {
          userPsId: userPsId(14800, OWNER),
          epoch: 3,
          ownerAddress: OWNER,
          chainId: 14800,
        },
      }),
    );
    await expect(
      resolveFleetOwner(BINDING, options(fetch as never)),
    ).resolves.toEqual({
      chainId: 14800,
      userPsId: userPsId(14800, OWNER),
      identityEpoch: 3,
    });
  });
});

describe("a fleet tool call", () => {
  async function dispatch(message: unknown) {
    const identity = {
      userPsId: userPsId(14800, OWNER),
      epoch: 3,
      ownerAddress: OWNER,
      chainId: 14800,
    };
    const assignment = {
      chainId: 14800,
      userPsId: userPsId(14800, OWNER),
      identityEpoch: 3,
      nodeId: "node",
      nodeIncarnation: "one",
      generation: 1,
    };
    const ensure = vi.fn(async () => assignment);
    const execute = vi.fn(async () => ({
      assignment,
      status: 200,
      contentType: "application/json",
      body: "{}",
    }));
    const routing = createFleetMcpRouting({
      chainId: 14800,
      gatewayUrl: "https://gateway.example",
      fetch: (async () =>
        Response.json({ state: "sealed", sealed: true, identity })) as never,
      controller: {
        ensure,
        worker: () => ({ execute }),
        assignment: () => assignment,
      } as never,
    });
    const scopes = [
      "chatgpt.*",
      "spotify.profile",
      "write:memory.claude",
      ...Array.from({ length: 70 }, (_, i) => `source${i}.items`),
    ];
    const response = await routing.dispatch(
      new Request("https://mcp.example/mcp", {
        method: "POST",
        body: JSON.stringify(message),
      }),
      { status: "approved", grants: [{ grantId: "g", scopes }] } as never,
      BINDING,
    );
    expect(response.status).toBe(200);
    return { ensure, execute };
  }
  const call = (name: string, args: Record<string, unknown>) => ({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });

  it.each([
    ["read_scope", { scope: "chatgpt.conversations" }, "chatgpt.conversations"],
    [
      "search_personal_context",
      { query: "x", scopes: ["chatgpt.*"] },
      "chatgpt.*",
    ],
    ["list_granted_sources", {}, undefined],
  ])(
    "asks %s for the scopes it reads, and places without loading any",
    async (name, args, scope) => {
      const message = call(name, args);
      const { ensure, execute } = await dispatch(message);
      expect(ensure).toHaveBeenCalledWith(expect.anything(), []);
      expect(execute).toHaveBeenCalledWith(
        expect.objectContaining({ message, scopes: scope ? [{ scope }] : [] }),
      );
    },
  );

  it("carries every scope a limited search may turn to, and loads none", async () => {
    const message = call("search_personal_context", {
      query: "x",
      maxScopes: 1,
    });
    const { ensure, execute } = await dispatch(message);
    expect(ensure).toHaveBeenCalledWith(expect.anything(), []);
    // Only a pinned version has the worker load before the read.
    const any = { scope: expect.any(String) };
    expect(execute).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: Array.from({ length: 72 }, () => any),
      }),
    );
  });
});
