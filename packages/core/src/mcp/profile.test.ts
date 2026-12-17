import { describe, expect, it, vi } from "vitest";
import { alwaysLive } from "../test-utils/live-grants.js";
import type { McpDataReadClient } from "./read-client.js";
import {
  handleMcpHandshake,
  handleMcpStreamableHttpRequest,
  MCP_SERVER_INSTRUCTIONS,
  READ_ONLY_MCP_PROFILE,
  type HandleMcpRequestOptions,
  type McpProfile,
} from "./server.js";
import { MCP_TOOLS } from "./memory-tools.js";
import type { McpConnectionRecord } from "./types.js";

const connection: McpConnectionRecord = {
  id: "conn-1",
  displayName: "Test client",
  granteeAddress: "0x1111111111111111111111111111111111111111",
  granteePublicKey: "0x04deadbeef",
  encryptedGranteePrivateKey: {
    kind: "plaintext",
    privateKey:
      "0x2222222222222222222222222222222222222222222222222222222222222222",
  },
  tokenHash: "token-hash",
  status: "approved",
  grants: [
    {
      grantId: "grant-1",
      scopes: ["memory.claude", "write:memory.claude"],
    },
  ],
  createdAt: "2026-06-05T00:00:00Z",
  approvedAt: "2026-06-05T00:00:00Z",
};

const rpc = (method: string, params: unknown = {}) =>
  new Request("http://localhost/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });

const initialize = () =>
  rpc("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "claude-ai", version: "1.0.0" },
  });

/** A write client that must not be reached, and the server around it. */
function execute(
  request: Request,
  profile?: McpProfile,
  requestScopeAccess?: HandleMcpRequestOptions["requestScopeAccess"],
) {
  const writeClient = { remember: vi.fn(), forget: vi.fn() };
  const response = handleMcpStreamableHttpRequest(request, {
    ...(profile && { profile }),
    connection,
    readClient: {
      listScopes: vi.fn(),
      getScopeMetadata: vi.fn().mockReturnValue(null),
      readScopeBlocks: vi.fn(),
      readRawScopeFile: vi.fn(),
    } as unknown as McpDataReadClient,
    writeClient: writeClient as never,
    requestScopeAccess,
    verifyGrantsLive: alwaysLive(connection),
  });
  return { writeClient, response };
}

async function toolNames(response: Response): Promise<string[]> {
  const body = (await response.json()) as {
    result: { tools: { name: string }[] };
  };
  return body.result.tools.map((tool) => tool.name);
}

describe("the read-only profile", () => {
  it("is the same at the handshake and where tools run", async () => {
    for (const request of [initialize, () => rpc("tools/list")]) {
      const handshake = await handleMcpHandshake(
        request(),
        READ_ONLY_MCP_PROFILE,
      );
      const { response } = execute(request(), READ_ONLY_MCP_PROFILE);
      expect(handshake.status).toBe(200);
      expect(await handshake.text()).toBe(await (await response).text());
    }
  });

  it("offers every reading tool, and no writing one", async () => {
    const names = await toolNames(
      await handleMcpHandshake(rpc("tools/list"), READ_ONLY_MCP_PROFILE),
    );
    expect(names).toEqual([
      "list_granted_sources",
      "list_granted_scopes",
      "request_scope_access",
      "read_scope",
      "list_scope_blocks",
      "get_scope_file",
      "search_personal_context",
    ]);
    // A tool added to the full list must be sorted into reading or writing.
    expect([...names, "remember", "forget"].sort()).toEqual(
      MCP_TOOLS.map((tool) => tool.name).sort(),
    );
  });

  it("never suggests saving anything here", async () => {
    for (const request of [initialize(), rpc("tools/list")]) {
      const text = await (
        await handleMcpHandshake(request, READ_ONLY_MCP_PROFILE)
      ).text();
      expect(text).not.toMatch(/remember|forget|\bsav(e|ing)\b|write:/i);
    }
    const { response } = execute(
      rpc("tools/call", { name: "list_granted_scopes", arguments: {} }),
      READ_ONLY_MCP_PROFILE,
    );
    const text = await (await response).text();
    expect(text).toContain("memory.claude");
    expect(text).not.toMatch(/writableScopes|write:/);
  });

  it.each([
    ["remember", { text: "Trains for a half marathon" }],
    ["forget", { key: "training" }],
  ])("does not know %s, called by name", async (name, args) => {
    const call = (profile?: McpProfile) =>
      execute(rpc("tools/call", { name, arguments: args }), profile);
    const unknown = execute(
      rpc("tools/call", { name: "no_such_tool", arguments: args }),
      READ_ONLY_MCP_PROFILE,
    );
    const refused = call(READ_ONLY_MCP_PROFILE);
    expect(await (await refused.response).text()).toBe(
      (await (await unknown.response).text()).replace("no_such_tool", name),
    );
    expect(refused.writeClient.remember).not.toHaveBeenCalled();
    expect(refused.writeClient.forget).not.toHaveBeenCalled();
    // The default server does know it.
    expect(await (await call().response).text()).not.toContain("not found");
  });
});

describe("a request to save into a scope", () => {
  const ask = (scopes: string[], profile?: McpProfile) => {
    const record = vi.fn(async () => ({ connection, requestRecorded: true }));
    const { response } = execute(
      rpc("tools/call", {
        name: "request_scope_access",
        arguments: { scopes },
      }),
      profile,
      record as never,
    );
    return { record, text: response.then((r) => r.text()) };
  };

  it.each([
    [["write:memory.claude"]],
    [["write:notes.daily"]],
    [[" write:notes.daily "]],
    [["notes.daily", "write:notes.daily"]],
  ])("is refused by a read-only server: %j", async (scopes) => {
    const { record, text } = ask(scopes, READ_ONLY_MCP_PROFILE);
    const { result } = JSON.parse(await text);
    expect(result.isError).toBe(true);
    expect(result.content[0].text).not.toMatch(/approv|ask the user/i);
    expect(record).not.toHaveBeenCalled();
  });

  it("leaves requests to read, and other servers, as they are", async () => {
    for (const [scopes, profile] of [
      [["notes.daily"], READ_ONLY_MCP_PROFILE],
      [["write:notes.daily"], undefined],
    ] as const) {
      const { record, text } = ask([...scopes], profile);
      const { result } = JSON.parse(await text);
      expect(result.isError).toBeUndefined();
      expect(JSON.parse(result.content[0].text)).toMatchObject({
        approvalRequired: true,
        missingScopes: scopes,
      });
      expect(record).toHaveBeenCalledTimes(1);
    }
  });
});

describe("without a profile", () => {
  it("offers every tool with today's instructions", async () => {
    for (const answer of [
      (request: Request) => handleMcpHandshake(request),
      (request: Request) => execute(request).response,
    ]) {
      expect(await toolNames(await answer(rpc("tools/list")))).toEqual(
        MCP_TOOLS.map((tool) => tool.name),
      );
      const body = (await (await answer(initialize())).json()) as {
        result: { instructions: string };
      };
      expect(body.result.instructions).toBe(MCP_SERVER_INSTRUCTIONS);
    }
  });
});
