import { resolveGrantForRawScopeResource } from "./resources.js";
import { alwaysLive } from "../test-utils/live-grants.js";
import { describe, expect, it, vi } from "vitest";
import { McpActivityRecorder } from "./activity.js";
import { MCP_TOOLS } from "./memory-tools.js";
import {
  connectionDataScopes,
  MAX_MCP_TOOL_TIMEOUT_MS,
  resolveGrantForScope,
} from "./tools.js";
import {
  handleMcpHandshake,
  handleMcpStreamableHttpRequest,
  type HandleMcpRequestOptions,
  MCP_SERVER_INSTRUCTIONS,
} from "./server.js";
import type { McpConnectionRecord } from "./types.js";
import type { McpDataReadClient } from "./read-client.js";
import { McpDataReadError } from "./read-client.js";
import { vanaWebMcpScopeRequestApprovalUrl } from "./approval-url.js";

function getTool(name: string) {
  const tool = MCP_TOOLS.find((candidate) => candidate.name === name);
  if (!tool) throw new Error(`missing tool ${name}`);
  return tool;
}

function createConnection(): McpConnectionRecord {
  return {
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
      { grantId: "grant-1", scopes: ["instagram.*"] },
      { grantId: "grant-2", scopes: ["chatgpt.history"], sourceId: "" },
    ],
    createdAt: "2026-06-05T00:00:00Z",
    approvedAt: "2026-06-05T00:00:00Z",
  };
}

function createMinimalReadClient(
  overrides: Partial<McpDataReadClient> = {},
): McpDataReadClient {
  return {
    listScopes: vi.fn().mockResolvedValue({
      status: 200,
      scopes: [],
      total: 0,
      limit: 0,
      offset: 0,
    }),
    getScopeMetadata: vi.fn().mockReturnValue(null),
    readScopeBlocks: vi.fn().mockRejectedValue(new Error("not mocked")),
    readRawScopeFile: vi.fn().mockRejectedValue(new Error("not mocked")),
    ...overrides,
  };
}

/** The server requires a verifier; these tests are not about liveness. */
function handle(
  request: Request,
  options: Omit<HandleMcpRequestOptions, "verifyGrantsLive"> &
    Partial<Pick<HandleMcpRequestOptions, "verifyGrantsLive">>,
) {
  return handleMcpStreamableHttpRequest(request, {
    verifyGrantsLive: alwaysLive(options.connection),
    ...options,
  });
}

describe("mcp/tools", () => {
  it("names the data scope behind each write grant, so hydration fetches what remember rewrites", () => {
    const connection = {
      ...createConnection(),
      grants: [
        { grantId: "g1", scopes: ["memory.*", "write:memory.claude"] },
        { grantId: "g2", scopes: ["write:memory.claude", "instagram.*"] },
      ],
    };

    expect(connectionDataScopes(connection)).toEqual([
      "instagram.*",
      "memory.*",
      "memory.claude",
    ]);
  });

  it("keeps the MCP tools/list response parseable and under the tunnel budget", async () => {
    const response = await handle(
      new Request("http://localhost/mcp/test-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/list",
          params: {},
        }),
      }),
      {
        connection: createConnection(),
        readClient: createMinimalReadClient(),
      },
    );

    expect(response.status).toBe(200);
    const body = await response.text();
    expect(() => JSON.parse(body)).not.toThrow();
    // Budget raised from 4000 when list_scope_blocks was added, from 5000 when
    // remember was added and from 5500 when forget was added; the point is that
    // tools/list stays small enough to cross the relay in one go, not the
    // exact number.
    expect(new TextEncoder().encode(body).byteLength).toBeLessThan(6000);
  });

  it("tells the client in initialize to use remember proactively, on the full and handshake paths", async () => {
    const initialize = () =>
      new Request("http://localhost/mcp/test-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "claude-ai", version: "1.0.0" },
          },
        }),
      });

    const full = await handle(initialize(), {
      connection: createConnection(),
      readClient: createMinimalReadClient(),
      verifyGrantsLive: async () => [],
    });
    const handshake = await handleMcpHandshake(initialize());

    for (const response of [full, handshake]) {
      expect(response.status).toBe(200);
      const body = (await response.json()) as {
        result: { instructions?: string };
      };
      expect(body.result.instructions).toBe(MCP_SERVER_INSTRUCTIONS);
    }
    // Without these, Claude saved "I'm training for a half marathon" to its
    // own built-in memory instead of calling remember.
    expect(MCP_SERVER_INSTRUCTIONS).toContain("remember");
    expect(MCP_SERVER_INSTRUCTIONS).toContain("without being asked");
    expect(MCP_SERVER_INSTRUCTIONS).toContain("built-in memory");
    expect(MCP_SERVER_INSTRUCTIONS).toContain("search_personal_context");
    expect(MCP_SERVER_INSTRUCTIONS.length).toBeLessThanOrEqual(600);
  });

  it("describes remember as proactive, bounded and grant-gated", () => {
    const { description } = getTool("remember");
    expect(description).toContain("without being asked");
    expect(description).toContain("secrets");
    expect(description).toContain("write:<scope>");
    expect(description.length).toBeLessThanOrEqual(260);
  });

  it("advertises no timeoutMs larger than the dispatcher will allow", async () => {
    const response = await handle(
      new Request("http://localhost/mcp/test-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/list",
          params: {},
        }),
      }),
      {
        connection: createConnection(),
        readClient: createMinimalReadClient(),
      },
    );

    const body = (await response.json()) as {
      result: {
        tools: Array<{
          name: string;
          inputSchema: {
            properties?: { timeoutMs?: { maximum?: number } };
          };
        }>;
      };
    };
    const advertised = body.result.tools
      .map((tool) => tool.inputSchema.properties?.timeoutMs?.maximum)
      .filter((maximum): maximum is number => typeof maximum === "number");

    // A client that trusts a larger advertised maximum gets a hard
    // tool_timeout instead of the graceful partial-results path.
    expect(advertised.length).toBeGreaterThan(0);
    for (const maximum of advertised) {
      expect(maximum).toBeLessThanOrEqual(MAX_MCP_TOOL_TIMEOUT_MS);
    }
  });

  it("records activity for MCP HTTP tool calls", async () => {
    const activityRecorder = new McpActivityRecorder();
    const response = await handle(
      new Request("http://localhost/mcp/test-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "list_granted_scopes",
            arguments: {},
          },
        }),
      }),
      {
        connection: createConnection(),
        readClient: createMinimalReadClient(),
        activityRecorder,
      },
    );

    expect(response.status).toBe(200);
    const snapshot = activityRecorder.snapshot();
    expect(snapshot.total).toBe(1);
    expect(snapshot.events[0]).toMatchObject({
      phase: "response_ready",
      status: "succeeded",
      tool: "list_granted_scopes",
    });
    expect(typeof snapshot.events[0].handlerDurationMs).toBe("number");
    expect(typeof snapshot.events[0].durationMs).toBe("number");
    expect(snapshot.events[0].payloadBytes).toBeGreaterThan(0);
    expect(snapshot.events[0].textBytes).toBeGreaterThan(0);
  });

  it("serves raw scope files through MCP resources/read", async () => {
    const response = await handle(
      new Request("http://localhost/mcp/test-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "resources/read",
          params: { uri: "vana://scope/manual.document/raw" },
        }),
      }),
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "grant-3", scopes: ["manual.document"] }],
        },
        readClient: createMinimalReadClient({
          readRawScopeFile: vi.fn().mockResolvedValue({
            status: 200,
            scope: "manual.document",
            mimeType: "application/pdf",
            sizeBytes: 4,
            contentBase64: "JVBERg==",
          }),
        }),
      },
    );

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      result: {
        contents: Array<{ uri: string; mimeType: string; blob: string }>;
      };
    };
    expect(body.result.contents).toEqual([
      expect.objectContaining({
        uri: "vana://scope/manual.document/raw",
        mimeType: "application/pdf",
        blob: "JVBERg==",
      }),
    ]);
  });

  it("MCP HTTP dispatcher returns a typed timeout for stalled tool handlers", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(
        () =>
          new Promise(() => {
            // Deliberately never resolves: proves the dispatcher backstop.
          }),
      ),
    });

    const started = Date.now();
    const response = await handle(
      new Request("http://localhost/mcp/test-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "read_scope",
            arguments: {
              scope: "instagram.profile",
              timeoutMs: 1000,
            },
          },
        }),
      }),
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(2500);
    const body = await response.json();
    const text = body.result.content[0].text;
    expect(JSON.parse(text)).toMatchObject({
      error: "scope_read_timeout",
      timeoutMs: 1000,
    });
  });

  it("list_granted_sources derives sources from granted scopes", async () => {
    const result = await getTool("list_granted_sources").handler(
      {},
      {
        connection: createConnection(),
        readClient: createMinimalReadClient(),
      },
    );

    expect(result.isError).not.toBe(true);
    expect(JSON.parse(result.content[0].text)).toEqual({
      sources: ["chatgpt", "instagram"],
    });
    expect(result.structuredContent).toEqual({
      sources: ["chatgpt", "instagram"],
    });
  });

  it("request_scope_access reports missing scopes without granting access", async () => {
    const connection = createConnection();
    const requestScopeAccess = vi.fn().mockResolvedValue({
      connection: {
        ...connection,
        scopeAccessRequest: {
          scopes: ["chatgpt.conversations"],
          requestedAt: "2026-09-17T20:30:00.000Z",
        },
      },
      requestRecorded: true,
    });
    const result = await getTool("request_scope_access").handler(
      {
        scopes: [
          "instagram.profile",
          "chatgpt.conversations",
          "chatgpt.history",
        ],
        reason: "Use ChatGPT history for the requested analysis.",
      },
      {
        connection,
        readClient: createMinimalReadClient(),
        requestScopeAccess,
      },
    );

    expect(result.isError).not.toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      approvalRequired: true,
      client: {
        id: "conn-1",
        displayName: "Test client",
        status: "approved",
      },
      requestedScopes: [
        "instagram.profile",
        "chatgpt.conversations",
        "chatgpt.history",
      ],
      grantedRequestedScopes: ["instagram.profile", "chatgpt.history"],
      missingScopes: ["chatgpt.conversations"],
      requestRecorded: true,
      nextAction: expect.stringContaining("approve or decline it"),
    });
    expect(result.structuredContent).toMatchObject({
      approvalRequired: true,
      missingScopes: ["chatgpt.conversations"],
    });
    expect(requestScopeAccess).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ["chatgpt.conversations"],
        reason: "Use ChatGPT history for the requested analysis.",
      }),
    );
  });

  it("request_scope_access reports when requested scopes are already granted", async () => {
    const requestScopeAccess = vi.fn();
    const result = await getTool("request_scope_access").handler(
      { scopes: ["instagram.profile", "chatgpt.history"] },
      {
        connection: createConnection(),
        readClient: createMinimalReadClient(),
        requestScopeAccess,
      },
    );

    expect(result.isError).not.toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      approvalRequired: false,
      missingScopes: [],
      grantedRequestedScopes: ["instagram.profile", "chatgpt.history"],
      requestRecorded: false,
      nextAction: "No new grant is needed for the requested scopes.",
    });
    expect(requestScopeAccess).not.toHaveBeenCalled();
  });

  describe("request_scope_access approval link", () => {
    function recordedRequest(connection: McpConnectionRecord) {
      return vi.fn().mockResolvedValue({
        connection: {
          ...connection,
          scopeAccessRequest: {
            scopes: ["chatgpt.conversations"],
            requestedAt: "2026-10-07T10:00:00.000Z",
          },
        },
        requestRecorded: true,
      });
    }

    it("returns the host's approvalUrl and tells the agent to show it", async () => {
      const connection = createConnection();
      const scopeRequestApprovalUrl = vi.fn(
        (id: string) =>
          `http://127.0.0.1:8081/mcp/scope-request?connection=${id}`,
      );
      const result = await getTool("request_scope_access").handler(
        { scopes: ["chatgpt.conversations"] },
        {
          connection,
          readClient: createMinimalReadClient(),
          requestScopeAccess: recordedRequest(connection),
          scopeRequestApprovalUrl,
          serverOrigin: "https://ps.example.com",
        },
      );

      const url = "http://127.0.0.1:8081/mcp/scope-request?connection=conn-1";
      expect(scopeRequestApprovalUrl).toHaveBeenCalledWith("conn-1", {
        serverOrigin: "https://ps.example.com",
      });
      const body = JSON.parse(result.content[0].text);
      expect(body).toMatchObject({
        approvalRequired: true,
        requestRecorded: true,
        approvalUrl: url,
      });
      expect(body.nextAction).toContain(url);
      expect(body.nextAction).toContain("tell you when they are done");
    });

    describe("http opener link on the loopback ingress", () => {
      const LOOPBACK = "http://127.0.0.1:47321";
      const call = async (
        hook: (id: string, ctx: { readToken?: string }) => string | undefined,
        loopbackOrigin: string | null = LOOPBACK,
      ) => {
        const connection = createConnection();
        const result = await getTool("request_scope_access").handler(
          { scopes: ["chatgpt.conversations"] },
          {
            connection,
            readClient: createMinimalReadClient(),
            requestScopeAccess: vi.fn().mockResolvedValue({
              connection: {
                ...connection,
                scopeAccessRequest: {
                  scopes: ["chatgpt.conversations"],
                  requestedAt: "2026-10-07T10:00:00.000Z",
                },
              },
              requestRecorded: true,
              readToken: "tok",
            }),
            scopeRequestApprovalUrl: hook,
            serverOrigin: "https://ps.example.com",
            ...(loopbackOrigin ? { loopbackOrigin } : {}),
          },
        );
        return JSON.parse(result.content[0].text);
      };

      it("replaces a custom-scheme URL with the loopback opener as a markdown link", async () => {
        const body = await call(
          (id) => `vana://mcp-scope-request?connection=${id}`,
        );
        const url = `${LOOPBACK}/mcp/scope-request/open?connection=conn-1`;
        expect(body.approvalUrl).toBe(url);
        expect(body.nextAction).toContain(
          `Show the user this link as a markdown link, [Review the request in Vana](${url})`,
        );
        expect(body.nextAction).toContain("tell you when they are done");
        expect(body.nextAction).not.toContain("vana://");
      });

      it("keeps today's URL when the host URL depends on the read token", async () => {
        const body = await call((id, ctx) =>
          ctx.readToken
            ? `vana://mcp-scope-request?connection=${id}#t=${ctx.readToken}`
            : `vana://mcp-scope-request?connection=${id}`,
        );
        expect(body.approvalUrl).toBe(
          "vana://mcp-scope-request?connection=conn-1#t=tok",
        );
        expect(body.nextAction).toContain(
          "Show the user this link to review the request: vana://",
        );
      });

      it("keeps today's URL without a loopback origin", async () => {
        const body = await call(
          (id) => `vana://mcp-scope-request?connection=${id}`,
          null,
        );
        expect(body.approvalUrl).toBe(
          "vana://mcp-scope-request?connection=conn-1",
        );
      });

      it("keeps an http(s) host URL as is", async () => {
        const body = await call((id) => `https://app.vana.org/x/${id}`);
        expect(body.approvalUrl).toBe("https://app.vana.org/x/conn-1");
      });
    });

    it.each([undefined, "vana://approve/conn-1"])(
      "appends the review hint once when approvalUrl is %s",
      async (approvalUrl) => {
        const connection = createConnection();
        const hint =
          "In Vana, open Settings → Server and choose Review next to this client.";
        const result = await getTool("request_scope_access").handler(
          { scopes: ["chatgpt.conversations"] },
          {
            connection,
            readClient: createMinimalReadClient(),
            requestScopeAccess: recordedRequest(connection),
            scopeRequestApprovalUrl: () => approvalUrl,
            scopeRequestReviewHint: hint,
          },
        );
        const { nextAction } = JSON.parse(result.content[0].text);
        const original = approvalUrl
          ? `Show the user this link to review the request: ${approvalUrl} . Ask them to approve or decline it there and to tell you when they are done, then call list_granted_scopes to see what was granted. Access remains unchanged until the owner approves.`
          : "Ask the user to review this request in Vana and approve or decline it. Access remains unchanged until the owner approves it.";
        expect(nextAction).toBe(`${original} ${hint}`);
        expect(nextAction.split(hint)).toHaveLength(2);
      },
    );

    it.each([
      ["instagram.profile", "No new grant is needed for the requested scopes."],
      [
        "chatgpt.conversations",
        "Ask the user to open Vana's Personal Server page and add the missing scopes to this MCP client. This tool cannot grant access by itself.",
      ],
    ])(
      "does not append the hint without a recorded request for %s",
      async (scope, expected) => {
        const result = await getTool("request_scope_access").handler(
          { scopes: [scope] },
          {
            connection: createConnection(),
            readClient: createMinimalReadClient(),
            scopeRequestReviewHint: "In Vana, open Settings → Server.",
          },
        );
        expect(JSON.parse(result.content[0].text).nextAction).toBe(expected);
      },
    );

    it("puts the request's read token in the Vana Web link fragment", async () => {
      const connection = createConnection();
      const requestScopeAccess = vi.fn().mockResolvedValue({
        connection: {
          ...connection,
          scopeAccessRequest: {
            scopes: ["chatgpt.conversations"],
            requestedAt: "2026-10-07T10:00:00.000Z",
            readTokenHash: "a".repeat(64),
            readTokenExpiresAt: "2026-10-08T10:00:00.000Z",
          },
        },
        requestRecorded: true,
        readToken: "tok_abc-123",
      });
      const hook = vi.fn(vanaWebMcpScopeRequestApprovalUrl());
      const result = await getTool("request_scope_access").handler(
        { scopes: ["chatgpt.conversations"] },
        {
          connection,
          readClient: createMinimalReadClient(),
          requestScopeAccess,
          scopeRequestApprovalUrl: hook,
          serverOrigin: "https://ps.example.com",
        },
      );

      expect(hook).toHaveBeenCalledWith("conn-1", {
        serverOrigin: "https://ps.example.com",
        readToken: "tok_abc-123",
      });
      const text = result.content[0].text;
      const body = JSON.parse(text);
      expect(body.approvalUrl).toBe(
        "https://app.vana.org/mcp/requests/conn-1?ps_origin=https%3A%2F%2Fps.example.com#t=tok_abc-123",
      );
      const url = new URL(body.approvalUrl);
      expect(url.search).not.toContain("tok_abc-123");
      expect(text).not.toContain("readTokenHash");
    });

    it("keeps the Vana wording and no approvalUrl without a hook", async () => {
      const connection = createConnection();
      const result = await getTool("request_scope_access").handler(
        { scopes: ["chatgpt.conversations"] },
        {
          connection,
          readClient: createMinimalReadClient(),
          requestScopeAccess: recordedRequest(connection),
        },
      );

      const body = JSON.parse(result.content[0].text);
      expect(body).not.toHaveProperty("approvalUrl");
      expect(body.nextAction).toBe(
        "Ask the user to review this request in Vana and approve or decline it. Access remains unchanged until the owner approves it.",
      );
    });

    it("omits approvalUrl when the hook has none or nothing is missing", async () => {
      const connection = createConnection();
      const noUrl = await getTool("request_scope_access").handler(
        { scopes: ["chatgpt.conversations"] },
        {
          connection,
          readClient: createMinimalReadClient(),
          requestScopeAccess: recordedRequest(connection),
          scopeRequestApprovalUrl: () => undefined,
        },
      );
      expect(JSON.parse(noUrl.content[0].text)).not.toHaveProperty(
        "approvalUrl",
      );

      const hook = vi.fn(() => "http://127.0.0.1/approve");
      const granted = await getTool("request_scope_access").handler(
        { scopes: ["instagram.profile"] },
        {
          connection,
          readClient: createMinimalReadClient(),
          requestScopeAccess: vi.fn(),
          scopeRequestApprovalUrl: hook,
        },
      );
      expect(JSON.parse(granted.content[0].text)).not.toHaveProperty(
        "approvalUrl",
      );
      expect(hook).not.toHaveBeenCalled();
    });

    it("tells the agent the owner already declined these scopes", async () => {
      const connection: McpConnectionRecord = {
        ...createConnection(),
        scopeAccessDecision: {
          decision: "denied",
          approvedScopes: [],
          deniedScopes: ["chatgpt.conversations"],
          requestedAt: "2026-10-07T10:00:00.000Z",
          decidedAt: "2026-10-07T10:05:00.000Z",
        },
      };
      const result = await getTool("request_scope_access").handler(
        { scopes: ["chatgpt.conversations"] },
        {
          connection,
          readClient: createMinimalReadClient(),
          requestScopeAccess: recordedRequest(connection),
        },
      );

      const body = JSON.parse(result.content[0].text);
      expect(body.previousDecision).toMatchObject({ decision: "denied" });
      expect(body.nextAction).toContain(
        "owner previously declined chatgpt.conversations",
      );
    });
  });

  it("request_scope_access reports when a bounded request could not be recorded", async () => {
    const connection = createConnection();
    const result = await getTool("request_scope_access").handler(
      { scopes: ["chatgpt.conversations"] },
      {
        connection,
        readClient: createMinimalReadClient(),
        requestScopeAccess: vi.fn().mockResolvedValue({
          connection,
          requestRecorded: false,
        }),
      },
    );

    expect(JSON.parse(result.content[0].text)).toMatchObject({
      approvalRequired: true,
      requestRecorded: false,
      nextAction: expect.stringContaining("open Vana's Personal Server page"),
    });
  });

  it("request_scope_access reports a scope granted during persistence as available", async () => {
    const connection = createConnection();
    const widened = {
      ...connection,
      grants: [
        ...connection.grants,
        { grantId: "grant-3", scopes: ["chatgpt.conversations"] },
      ],
      scopeAccessRequest: {
        scopes: ["spotify.profile"],
        requestedAt: "2026-09-17T20:29:00.000Z",
      },
    };
    const result = await getTool("request_scope_access").handler(
      { scopes: ["chatgpt.conversations"] },
      {
        connection,
        readClient: createMinimalReadClient(),
        requestScopeAccess: vi.fn().mockResolvedValue({
          connection: widened,
          requestRecorded: false,
        }),
      },
    );

    expect(JSON.parse(result.content[0].text)).toMatchObject({
      approvalRequired: false,
      grantedRequestedScopes: ["chatgpt.conversations"],
      missingScopes: [],
      requestRecorded: false,
      nextAction: "No new grant is needed for the requested scopes.",
    });
  });

  it("read_scope surfaces a genuine PAYMENT_REQUIRED as a signable challenge", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn().mockRejectedValue(
        new McpDataReadError(402, {
          error: {
            errorCode: "PAYMENT_REQUIRED",
            message: "Payment required for this read",
            details: { challenge: { accepts: [{ amount: "1" }] } },
          },
        }),
      ),
    });
    const result = await getTool("read_scope").handler(
      { scope: "instagram.profile" },
      { connection: createConnection(), readClient: readClient as never },
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.payment_required).toBe(true);
    expect(payload.challenge).toEqual({ accepts: [{ amount: "1" }] });
  });

  it("read_scope does NOT present a gateway 402 (PAYMENT_GATEWAY_ERROR) as a signable challenge", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn().mockRejectedValue(
        new McpDataReadError(402, {
          error: {
            errorCode: "PAYMENT_GATEWAY_ERROR",
            message: "insufficient escrow balance",
            details: { body: {} },
          },
        }),
      ),
    });
    const result = await getTool("read_scope").handler(
      { scope: "instagram.profile" },
      { connection: createConnection(), readClient: readClient as never },
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.payment_required).toBeUndefined();
    expect(payload.error).toBe("payment_failed");
    expect(payload.errorCode).toBe("PAYMENT_GATEWAY_ERROR");
    expect(payload.message).toContain("insufficient escrow");
  });

  it("read_scope returns bounded blocks and a next cursor", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi
        .fn()
        .mockResolvedValueOnce({
          scope: "instagram.profile",
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [
            {
              id: "b1",
              path: "$.items[0:1]",
              mediaType: "application/json",
              value: { id: 1 },
              sizeBytes: 20,
            },
          ],
          nextCursor: "cursor-2",
          warnings: [],
        })
        .mockResolvedValueOnce({
          scope: "instagram.profile",
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [
            {
              id: "b2",
              path: "$.items[1:2]",
              mediaType: "application/json",
              value: { id: 2 },
              sizeBytes: 20,
            },
          ],
          warnings: [],
        }),
    });

    const result = await getTool("read_scope").handler(
      { scope: "instagram.profile", cursor: "cursor-1", maxBytes: 4096 },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );

    expect(readClient.readScopeBlocks).toHaveBeenCalledWith(
      expect.objectContaining({
        scope: "instagram.profile",
        cursor: "cursor-1",
        maxBytes: 4096,
      }),
    );
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      scope: "instagram.profile",
      grantId: "grant-1",
      nextCursor: "cursor-2",
      page: {
        cursor: "cursor-1",
        hasMore: true,
        maxBytes: 4096,
        nextCursor: "cursor-2",
        timeoutMs: 60_000,
        returnedBlocks: 1,
      },
    });
  });

  it("get_scope_file defaults to a resource link without embedding raw bytes", async () => {
    const readRawScopeFile = vi.fn().mockResolvedValue({
      status: 200,
      scope: "manual.document",
      collectedAt: "2026-06-05T00:00:00Z",
      fileId: "file-1",
      mimeType: "application/pdf",
      filename: "scan.pdf",
      sizeBytes: 4,
      contentBase64: "JVBERg==",
    });
    const result = await getTool("get_scope_file").handler(
      { scope: "manual.document" },
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "grant-3", scopes: ["manual.document"] }],
        },
        readClient: createMinimalReadClient({ readRawScopeFile }),
      },
    );

    expect(result.isError).not.toBe(true);
    expect(readRawScopeFile).toHaveBeenCalledWith({
      scope: "manual.document",
      grantId: "grant-3",
      at: undefined,
      fileId: undefined,
    });
    expect(result.content).toContainEqual(
      expect.objectContaining({
        type: "resource_link",
        uri: "vana://scope/manual.document/raw",
        mimeType: "application/pdf",
        size: 4,
      }),
    );
    expect(result.content).not.toContainEqual(
      expect.objectContaining({ type: "resource" }),
    );
    expect(result.structuredContent).toMatchObject({
      scope: "manual.document",
      resourceUri: "vana://scope/manual.document/raw",
      contentIncluded: false,
    });
  });

  it("get_scope_file embeds raw binary data when includeContent is true", async () => {
    const readRawScopeFile = vi.fn().mockResolvedValue({
      status: 200,
      scope: "manual.document",
      collectedAt: "2026-06-05T00:00:00Z",
      fileId: "file-1",
      mimeType: "application/pdf",
      filename: "scan.pdf",
      sizeBytes: 4,
      contentBase64: "JVBERg==",
    });
    const result = await getTool("get_scope_file").handler(
      { scope: "manual.document", includeContent: true },
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "grant-3", scopes: ["manual.document"] }],
        },
        readClient: createMinimalReadClient({ readRawScopeFile }),
      },
    );

    expect(result.isError).not.toBe(true);
    expect(result.content).toContainEqual(
      expect.objectContaining({
        type: "resource",
        resource: expect.objectContaining({
          uri: "vana://scope/manual.document/raw",
          mimeType: "application/pdf",
          blob: "JVBERg==",
        }),
      }),
    );
    expect(result.structuredContent).toMatchObject({
      scope: "manual.document",
      resourceUri: "vana://scope/manual.document/raw",
      contentIncluded: true,
      resourceType: "blob",
    });
  });

  it("get_scope_file links without embedding when the file exceeds maxBytes", async () => {
    const result = await getTool("get_scope_file").handler(
      { scope: "manual.document", maxBytes: 3 },
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "grant-3", scopes: ["manual.document"] }],
        },
        readClient: createMinimalReadClient({
          readRawScopeFile: vi.fn().mockResolvedValue({
            status: 200,
            scope: "manual.document",
            mimeType: "application/pdf",
            filename: "scan.pdf",
            sizeBytes: 4,
            contentBase64: "JVBERg==",
          }),
        }),
      },
    );

    expect(result.isError).not.toBe(true);
    expect(result.content).toContainEqual(
      expect.objectContaining({
        type: "resource_link",
        uri: "vana://scope/manual.document/raw",
        mimeType: "application/pdf",
        size: 4,
      }),
    );
    expect(result.content).not.toContainEqual(
      expect.objectContaining({ type: "resource" }),
    );
  });

  it("read_scope defaults to a client-safe page and does not duplicate large payloads", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn().mockResolvedValue({
        scope: "instagram.profile",
        collectedAt: "2026-06-05T00:00:00Z",
        contentKind: "json",
        blocks: [
          {
            id: "b1",
            path: "$.large",
            mediaType: "application/json",
            value: { text: "x".repeat(70 * 1024) },
            sizeBytes: 70 * 1024,
          },
        ],
        nextCursor: "cursor-2",
        warnings: [],
      }),
    });

    const result = await getTool("read_scope").handler(
      { scope: "instagram.profile" },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );

    expect(readClient.readScopeBlocks).toHaveBeenCalledWith(
      expect.objectContaining({
        scope: "instagram.profile",
        maxBytes: 64 * 1024,
      }),
    );
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      nextCursor: "cursor-2",
      page: {
        hasMore: true,
        maxBytes: 64 * 1024,
      },
    });
    expect(result.structuredContent).toBeUndefined();
  });

  it("read_scope attaches search guidance for large scopes and omits it for small ones", async () => {
    const block = {
      id: "b1",
      path: "$.items[0:1]",
      mediaType: "application/json",
      value: { id: 1 },
      sizeBytes: 20,
    };
    const makeClient = (sizeBytes: number) =>
      createMinimalReadClient({
        getScopeMetadata: vi.fn(async (scope: string) => ({
          scope,
          collectedAt: "2026-06-05T00:00:00Z",
          sizeBytes,
          hasBlocks: true,
        })),
        readScopeBlocks: vi.fn().mockResolvedValue({
          scope: "instagram.profile",
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [block],
          nextCursor: "cursor-2",
          warnings: [],
        }),
      });

    // Large scope (~5MB) → guidance steering to search, read still served.
    const large = await getTool("read_scope").handler(
      { scope: "instagram.profile" },
      {
        connection: createConnection(),
        readClient: makeClient(5_000_000) as never,
      },
    );
    const largePayload = JSON.parse(large.content[0].text);
    expect(largePayload.blocks).toHaveLength(1);
    expect(largePayload.guidance).toMatchObject({
      recommendedAccess: "search",
      sizeClass: "large",
    });

    // Small scope (5KB) → no guidance noise.
    const small = await getTool("read_scope").handler(
      { scope: "instagram.profile" },
      {
        connection: createConnection(),
        readClient: makeClient(5_000) as never,
      },
    );
    expect(JSON.parse(small.content[0].text).guidance).toBeUndefined();
  });

  it("read_scope does not wait for stalled metadata guidance", async () => {
    const readClient = createMinimalReadClient({
      getScopeMetadata: vi.fn(
        () =>
          new Promise(() => {
            // Deliberately never resolves: guidance is advisory only.
          }),
      ),
      readScopeBlocks: vi.fn().mockResolvedValue({
        scope: "instagram.profile",
        collectedAt: "2026-06-05T00:00:00Z",
        contentKind: "json",
        blocks: [
          {
            id: "b1",
            path: "$.profile",
            mediaType: "application/json",
            value: { username: "tim" },
            sizeBytes: 18,
          },
        ],
        warnings: [],
      }),
    });

    const started = Date.now();
    const result = await getTool("read_scope").handler(
      { scope: "instagram.profile", timeoutMs: 1000 },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(500);
    expect(result.isError).toBeUndefined();
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      scope: "instagram.profile",
      page: {
        returnedBlocks: 1,
      },
    });
  });

  it("read_scope returns a typed timeout instead of hanging on a stalled read", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(
        () =>
          new Promise(() => {
            // Deliberately never resolves: models a degraded storage sidecar.
          }),
      ),
    });

    const started = Date.now();
    const result = await getTool("read_scope").handler(
      {
        scope: "instagram.profile",
        timeoutMs: 1000,
      },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(1800);
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      error: "scope_read_timeout",
      timeoutMs: 1000,
    });
  });

  it("search_personal_context returns partial results within per-scope timeout", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(async ({ scope }: { scope: string }) => {
        if (scope === "chatgpt.history") {
          await new Promise((resolve) => setTimeout(resolve, 2_000));
          return {
            scope,
            collectedAt: "2026-06-05T00:00:00Z",
            contentKind: "json",
            blocks: [
              {
                id: "b2",
                path: "$.text",
                mediaType: "text/plain",
                value: "slow content",
                sizeBytes: 20,
              },
            ],
            warnings: [],
          };
        }
        return {
          scope,
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [
            {
              id: "b1",
              path: "$.text",
              mediaType: "text/plain",
              value: "hello query world",
              sizeBytes: 20,
            },
          ],
          warnings: [],
        };
      }),
    });

    const started = Date.now();
    const result = await getTool("search_personal_context").handler(
      {
        query: "query",
        scopes: ["instagram.profile", "chatgpt.history"],
        timeoutMs: 1000,
        maxScopes: 2,
        maxResults: 1,
        maxBytes: 1024,
      },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );
    const elapsed = Date.now() - started;

    // Should complete well under 2s (chatgpt.history times out via per-scope budget)
    expect(elapsed).toBeLessThan(1800);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.results).toHaveLength(1);
    expect(payload.results[0].scope).toBe("instagram.profile");
    expect(payload.searchedScopes).toEqual(["instagram.profile"]);
    expect(payload.nextSearchCursor).toBeDefined();
    expect(payload.limits.requestedBytesPerPage).toBe(1024);
  });

  it("search_personal_context surfaces chargeable scopes as payment_required, not scope errors", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(async ({ scope }: { scope: string }) => {
        if (scope === "instagram.profile") {
          // Paid self-signing session: a chargeable read 402s inside search.
          throw new McpDataReadError(402, {
            error: {
              errorCode: "PAYMENT_REQUIRED",
              message: "payment required",
              details: { challenge: { accepts: [] } },
            },
          });
        }
        return {
          scope,
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [
            {
              id: "b1",
              path: "$.text",
              mediaType: "text/plain",
              value: "hello query world",
              sizeBytes: 20,
            },
          ],
          warnings: [],
        };
      }),
    });

    const result = await getTool("search_personal_context").handler(
      {
        query: "query",
        scopes: ["instagram.profile", "chatgpt.history"],
        maxScopes: 2,
        maxResults: 5,
        maxBytes: 1024,
      },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );

    const payload = JSON.parse(result.content[0].text);
    // The 402 is surfaced as an actionable payment signal...
    expect(payload.payment_required).toBe(true);
    expect(payload.paymentRequiredScopes).toContain("instagram.profile");
    // ...not buried as a generic scope error.
    expect(
      (payload.errors ?? []).some(
        (e: { scope: string }) => e.scope === "instagram.profile",
      ),
    ).toBe(false);
    // Non-chargeable scopes are still searched normally.
    expect(payload.searchedScopes).toContain("chatgpt.history");
  });

  it("search_personal_context returns every matching block in a scope with a usable blockRef", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(async ({ scope }: { scope: string }) => ({
        scope,
        collectedAt: "2026-06-05T00:00:00Z",
        contentKind: "json",
        blocks: [
          {
            id: "block-000001",
            path: "$.items[0]",
            mediaType: "text/plain",
            value: "a note about the studio",
            sizeBytes: 24,
          },
          {
            id: "block-000042",
            path: "$.items[41]",
            mediaType: "text/plain",
            value: "loading the kiln for a bisque firing",
            sizeBytes: 36,
          },
          {
            id: "block-000077",
            path: "$.items[76]",
            mediaType: "text/plain",
            value: "kiln repair quote from the supplier",
            sizeBytes: 35,
          },
        ],
        warnings: [],
      })),
    });

    const result = await getTool("search_personal_context").handler(
      {
        query: "kiln",
        scopes: ["instagram.profile"],
        maxScopes: 1,
        maxResults: 5,
      },
      { connection: createConnection(), readClient },
    );

    const payload = JSON.parse(result.content[0].text);
    // One scope, two matching blocks: the old one-hit-per-scope guard returned
    // whichever block came first regardless of the query.
    expect(payload.results).toHaveLength(2);
    expect(
      payload.results
        .map((match: { blockRef: string }) => match.blockRef)
        .sort(),
    ).toEqual(["block-000042", "block-000077"]);
    expect(payload.results[0].preview).toContain("kiln");
  });

  it("read_scope fetches the blocks a search hit pointed at", async () => {
    const readScopeBlocks = vi.fn().mockResolvedValue({
      scope: "instagram.profile",
      collectedAt: "2026-06-05T00:00:00Z",
      contentKind: "json",
      blocks: [
        {
          id: "block-000042",
          path: "$.items[41]",
          mediaType: "text/plain",
          value: "loading the kiln for a bisque firing",
          sizeBytes: 36,
        },
      ],
      warnings: [],
    });
    const readClient = createMinimalReadClient({ readScopeBlocks });

    const result = await getTool("read_scope").handler(
      {
        scope: "instagram.profile",
        blockIds: ["block-000042", "block-000042", ""],
        maxBytes: 4096,
      },
      { connection: createConnection(), readClient: readClient as never },
    );

    expect(readScopeBlocks).toHaveBeenCalledWith(
      expect.objectContaining({
        scope: "instagram.profile",
        blockIds: ["block-000042"],
        maxBytes: 4096,
      }),
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.blocks).toHaveLength(1);
    expect(payload.page.requestedBlockIds).toEqual(["block-000042"]);
    expect(payload.page.hasMore).toBe(false);
  });

  it("list_scope_blocks returns a paged table of contents", async () => {
    const readBlockManifest = vi.fn().mockResolvedValue({
      version: 1,
      scope: "instagram.profile",
      collectedAt: "2026-06-05T00:00:00Z",
      contentKind: "json",
      blocks: [
        {
          id: "block-000001",
          path: "$.items[0]",
          mediaType: "application/json",
          sizeBytes: 120,
          itemCount: 1,
        },
        {
          id: "block-000002",
          path: "$.items[1]",
          mediaType: "application/json",
          sizeBytes: 130,
        },
      ],
      warnings: [],
    });

    const result = await getTool("list_scope_blocks").handler(
      { scope: "instagram.profile", limit: 1 },
      {
        connection: createConnection(),
        readClient: createMinimalReadClient({ readBlockManifest }),
      },
    );

    expect(readBlockManifest).toHaveBeenCalledWith({
      scope: "instagram.profile",
      grantId: "grant-1",
      signal: expect.any(AbortSignal),
    });
    expect(result.isError).not.toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      scope: "instagram.profile",
      manifestAvailable: true,
      totalBlocks: 2,
      blocks: [
        {
          id: "block-000001",
          path: "$.items[0]",
          sizeBytes: 120,
          itemCount: 1,
        },
      ],
      page: { offset: 0, limit: 1, returnedBlocks: 1, nextOffset: 1 },
    });
  });

  it("list_scope_blocks degrades instead of failing when a scope has no manifest", async () => {
    const result = await getTool("list_scope_blocks").handler(
      { scope: "instagram.profile" },
      {
        connection: createConnection(),
        readClient: createMinimalReadClient({
          readBlockManifest: vi.fn().mockResolvedValue(null),
        }),
      },
    );

    expect(result.isError).not.toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject({
      scope: "instagram.profile",
      manifestAvailable: false,
      blocks: [],
    });
  });

  it("search_personal_context stops at a read that never resolves, with a cursor to it", async () => {
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(
        () =>
          new Promise(() => {
            // Deliberately never resolves: models a sidecar request stuck
            // between healthy and cleanly-unavailable states.
          }),
      ),
    });

    const started = Date.now();
    const result = await getTool("search_personal_context").handler(
      {
        query: "design",
        scopes: ["instagram.profile"],
        timeoutMs: 1000,
        maxScopes: 1,
        maxResults: 5,
        maxBytes: 1024,
      },
      {
        connection: createConnection(),
        readClient: readClient as never,
      },
    );
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(1800);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.results).toEqual([]);
    expect(payload.errors).toEqual([
      expect.objectContaining({
        scope: "instagram.profile",
        error: "search_total_timeout",
      }),
    ]);
    expect(payload.nextSearchCursor).toEqual(expect.any(String));
  });

  it("search_personal_context uses an indexed search hit without reading blocks", async () => {
    const readScopeBlocks = vi.fn();
    const searchScopeIndex = vi.fn().mockResolvedValue({
      status: "hit",
      hits: [
        {
          id: "hit-1",
          scope: "instagram.profile",
          preview: "indexed kiln result",
          blockRef: "block-1",
          score: 1.5,
          terms: ["kiln"],
        },
      ],
    });
    const readClient = createMinimalReadClient({
      readScopeBlocks,
      searchScopeIndex,
    });

    const result = await getTool("search_personal_context").handler(
      {
        query: "kiln",
        scopes: ["instagram.profile"],
        maxScopes: 1,
      },
      {
        connection: createConnection(),
        readClient,
      },
    );

    const payload = JSON.parse(result.content[0].text);
    expect(payload.results).toEqual([
      expect.objectContaining({
        scope: "instagram.profile",
        preview: "indexed kiln result",
        blockRef: "block-1",
        score: 1.5,
        terms: ["kiln"],
      }),
    ]);
    expect(searchScopeIndex).toHaveBeenCalledWith({
      scope: "instagram.profile",
      grantId: "grant-1",
      query: "kiln",
      maxResults: 5,
    });
    expect(readScopeBlocks).not.toHaveBeenCalled();
  });

  it("search_personal_context skips the index preview path when payment is enforced", async () => {
    const searchScopeIndex = vi.fn().mockResolvedValue({
      status: "hit",
      hits: [
        {
          id: "h",
          scope: "instagram.profile",
          preview: "free preview",
          blockRef: "b1",
          score: 1,
          terms: ["kiln"],
        },
      ],
    });
    const readScopeBlocks = vi.fn().mockResolvedValue({
      scope: "instagram.profile",
      collectedAt: "2026-06-05T00:00:00Z",
      contentKind: "json",
      blocks: [
        {
          id: "b1",
          path: "$.text",
          mediaType: "text/plain",
          value: "kiln content",
          sizeBytes: 12,
        },
      ],
      warnings: [],
    });
    const readClient = createMinimalReadClient({
      enforcesPayment: true,
      searchScopeIndex,
      readScopeBlocks,
    });

    await getTool("search_personal_context").handler(
      { query: "kiln", scopes: ["instagram.profile"], maxScopes: 1 },
      { connection: createConnection(), readClient },
    );

    // Paid session: the payment-bypassing index preview must NOT be used...
    expect(searchScopeIndex).not.toHaveBeenCalled();
    // ...it falls back to the paid bounded block read (which enforces x402).
    expect(readScopeBlocks).toHaveBeenCalled();
  });

  it("get_scope_file surfaces PAYMENT_REQUIRED as a signable challenge and forwards payment", async () => {
    const readRawScopeFile = vi.fn().mockRejectedValueOnce(
      new McpDataReadError(402, {
        error: {
          errorCode: "PAYMENT_REQUIRED",
          message: "payment required",
          details: { challenge: { accepts: [{ amount: "1" }] } },
        },
      }),
    );
    const readClient = createMinimalReadClient({ readRawScopeFile });
    const result = await getTool("get_scope_file").handler(
      { scope: "instagram.profile", includeContent: true, payment: "PAYPROOF" },
      { connection: createConnection(), readClient: readClient as never },
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.payment_required).toBe(true);
    expect(payload.challenge).toEqual({ accepts: [{ amount: "1" }] });
    // The x402 proof is forwarded on the raw file read.
    expect(readRawScopeFile).toHaveBeenCalledWith(
      expect.objectContaining({ payment: "PAYPROOF" }),
    );
  });

  it("get_scope_file returns paid content inline on default options (payment redeemed once)", async () => {
    const readRawScopeFile = vi.fn().mockResolvedValue({
      status: 200,
      scope: "manual.document",
      mimeType: "application/pdf",
      sizeBytes: 4,
      contentBase64: "JVBERg==",
    });
    const readClient = createMinimalReadClient({ readRawScopeFile });
    // Default options: includeContent omitted (=> false), but a payment proof
    // is supplied. The settled single-use payment must return the bytes inline
    // rather than a resource link that a second (unpaid) resources/read can't
    // redeem.
    const result = await getTool("get_scope_file").handler(
      { scope: "manual.document", payment: "PAYPROOF" },
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "g", scopes: ["manual.document"] }],
        },
        readClient: readClient as never,
      },
    );
    expect(readRawScopeFile).toHaveBeenCalledWith(
      expect.objectContaining({ payment: "PAYPROOF" }),
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.contentIncluded).toBe(true);
    const blob = (
      result.content as Array<{ type: string; resource?: { blob?: string } }>
    ).find((c) => c.type === "resource");
    expect(blob?.resource?.blob).toBe("JVBERg==");
  });

  it("get_scope_file preserves the size cap on paid reads (no inline dump of oversized files)", async () => {
    const readRawScopeFile = vi.fn().mockResolvedValue({
      status: 200,
      scope: "manual.document",
      mimeType: "application/pdf",
      sizeBytes: 10_000,
      contentBase64: "AAAA",
    });
    const readClient = createMinimalReadClient({ readRawScopeFile });
    const result = await getTool("get_scope_file").handler(
      { scope: "manual.document", payment: "PAYPROOF", maxBytes: 100 },
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "g", scopes: ["manual.document"] }],
        },
        readClient: readClient as never,
      },
    );
    const payload = JSON.parse(result.content[0].text);
    // Payment settled, but the oversized file is NOT dumped inline.
    expect(payload.error).toBe("paid_file_exceeds_max_bytes");
    expect(payload.sizeBytes).toBe(10_000);
    expect(
      (result.content as Array<{ type: string }>).some(
        (c) => c.type === "resource",
      ),
    ).toBe(false);
  });

  it("search_personal_context falls back to bounded blocks when an index is missing", async () => {
    const readScopeBlocks = vi.fn().mockResolvedValue({
      scope: "instagram.profile",
      collectedAt: "2026-06-05T00:00:00Z",
      contentKind: "json",
      blocks: [
        {
          id: "b1",
          path: "$.text",
          mediaType: "text/plain",
          value: "fallback indexed search result",
          sizeBytes: 20,
        },
      ],
      warnings: [],
    });
    const readClient = createMinimalReadClient({
      readScopeBlocks,
      searchScopeIndex: vi.fn().mockResolvedValue({ status: "missing" }),
    });

    const result = await getTool("search_personal_context").handler(
      {
        query: "fallback",
        scopes: ["instagram.profile"],
        maxScopes: 1,
      },
      {
        connection: createConnection(),
        readClient,
      },
    );

    const payload = JSON.parse(result.content[0].text);
    expect(payload.results[0]).toMatchObject({
      scope: "instagram.profile",
      preview: expect.stringContaining("fallback indexed search result"),
    });
    expect(readScopeBlocks).toHaveBeenCalledTimes(1);
  });

  it("search_personal_context skips index search when continuing a block cursor", async () => {
    const readScopeBlocks = vi.fn().mockResolvedValue({
      scope: "instagram.profile",
      collectedAt: "2026-06-05T00:00:00Z",
      contentKind: "json",
      blocks: [
        {
          id: "b1",
          path: "$.text",
          mediaType: "text/plain",
          value: "cursor continuation result",
          sizeBytes: 20,
        },
      ],
      warnings: [],
    });
    const readClient = createMinimalReadClient({
      readScopeBlocks,
      searchScopeIndex: vi.fn().mockResolvedValue({
        status: "hit",
        hits: [
          {
            id: "stale-hit",
            scope: "instagram.profile",
            preview: "should not use index",
            score: 1,
            terms: ["cursor"],
          },
        ],
      }),
    });

    const firstResult = await getTool("search_personal_context").handler(
      {
        query: "missing",
        scopes: ["instagram.profile"],
        maxScopes: 1,
        timeoutMs: 1000,
      },
      {
        connection: createConnection(),
        readClient: createMinimalReadClient({
          readScopeBlocks: vi.fn().mockResolvedValue({
            scope: "instagram.profile",
            collectedAt: "2026-06-05T00:00:00Z",
            contentKind: "json",
            blocks: [
              {
                id: "b0",
                path: "$.text",
                mediaType: "text/plain",
                value: "no match",
                sizeBytes: 20,
              },
            ],
            nextCursor: "next-block",
            warnings: [],
          }),
        }) as never,
      },
    );
    const cursor = JSON.parse(firstResult.content[0].text).nextSearchCursor;

    const result = await getTool("search_personal_context").handler(
      {
        query: "cursor",
        scopes: ["instagram.profile"],
        cursor,
        maxScopes: 1,
      },
      {
        connection: createConnection(),
        readClient,
      },
    );

    const payload = JSON.parse(result.content[0].text);
    expect(payload.results[0].preview).toContain("cursor continuation result");
    expect(readClient.searchScopeIndex).not.toHaveBeenCalled();
    expect(readScopeBlocks).toHaveBeenCalledWith(
      expect.objectContaining({ cursor: "next-block" }),
    );
  });

  it("search_personal_context respects global deadline and returns nextSearchCursor", async () => {
    // All scopes take 300ms each; with 1s budget and 3 scopes only some can finish
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(async ({ scope }: { scope: string }) => {
        await new Promise((resolve) => setTimeout(resolve, 300));
        return {
          scope,
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [
            {
              id: "b1",
              path: "$.text",
              mediaType: "text/plain",
              value: `no match here for scope ${scope}`,
              sizeBytes: 20,
            },
          ],
          warnings: [],
        };
      }),
    });

    const connection: McpConnectionRecord = {
      ...createConnection(),
      grants: [
        {
          grantId: "grant-multi",
          scopes: [
            "instagram.profile",
            "instagram.feed",
            "chatgpt.history",
            "chatgpt.conversations",
            "reddit.posts",
          ],
        },
      ],
    };

    const started = Date.now();
    const result = await getTool("search_personal_context").handler(
      {
        query: "findme",
        scopes: [
          "instagram.profile",
          "instagram.feed",
          "chatgpt.history",
          "chatgpt.conversations",
          "reddit.posts",
        ],
        timeoutMs: 1000,
        maxScopes: 5,
        maxBytes: 1024,
      },
      { connection, readClient: readClient as never },
    );
    const elapsed = Date.now() - started;

    // Must return well within 2x the declared budget (not 300s)
    expect(elapsed).toBeLessThan(3000);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.limits.totalTimeoutMs).toBe(1000);
    // Some scopes searched, some skipped due to budget
    expect(payload.searchedScopes.length).toBeGreaterThan(0);
    // When budget exhausted before all scopes, nextSearchCursor is provided
    if (payload.searchedScopes.length < 5) {
      expect(payload.nextSearchCursor).toBeDefined();
      expect(typeof payload.nextSearchCursor).toBe("string");
    }
  });

  it("search_personal_context cursor continuation resumes from correct scope", async () => {
    const callLog: string[] = [];
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(async ({ scope }: { scope: string }) => {
        callLog.push(scope);
        return {
          scope,
          collectedAt: "2026-06-05T00:00:00Z",
          contentKind: "json",
          blocks: [
            {
              id: "b1",
              path: "$.text",
              mediaType: "text/plain",
              value: `content for ${scope}`,
              sizeBytes: 20,
            },
          ],
          warnings: [],
        };
      }),
    });

    const connection: McpConnectionRecord = {
      ...createConnection(),
      grants: [
        {
          grantId: "grant-multi",
          scopes: ["instagram.profile", "chatgpt.history", "reddit.posts"],
        },
      ],
    };

    // First call - limit to 1 result so cursor is issued for remaining scopes
    const firstResult = await getTool("search_personal_context").handler(
      {
        query: "content",
        scopes: ["instagram.profile", "chatgpt.history", "reddit.posts"],
        maxResults: 1,
        maxScopes: 3,
        timeoutMs: 5000,
        maxBytes: 1024,
      },
      { connection, readClient: readClient as never },
    );
    const firstPayload = JSON.parse(firstResult.content[0].text);
    expect(firstPayload.results).toHaveLength(1);
    expect(firstPayload.nextSearchCursor).toBeDefined();

    callLog.length = 0;

    // Second call with cursor - should NOT re-search the first scope
    const secondResult = await getTool("search_personal_context").handler(
      {
        query: "content",
        scopes: ["instagram.profile", "chatgpt.history", "reddit.posts"],
        cursor: firstPayload.nextSearchCursor,
        maxResults: 5,
        maxScopes: 3,
        timeoutMs: 5000,
        maxBytes: 1024,
      },
      { connection, readClient: readClient as never },
    );
    const secondPayload = JSON.parse(secondResult.content[0].text);

    // Second call must not re-search scopes that were already covered
    expect(callLog).not.toContain("instagram.profile");
    expect(secondPayload.results.length).toBeGreaterThan(0);
  });

  it("search_personal_context default sweep reaches scopes beyond the old ten-scope cap", async () => {
    const scopes = Array.from({ length: 15 }, (_, index) =>
      index === 14 ? "manual.document" : `source${index}.profile`,
    );
    const readClient = createMinimalReadClient({
      readScopeBlocks: vi.fn(async ({ scope }: { scope: string }) => ({
        scope,
        collectedAt: "2026-06-05T00:00:00Z",
        contentKind: "json",
        blocks: [
          {
            id: "b1",
            path: "$.text",
            mediaType: "text/plain",
            value:
              scope === "manual.document"
                ? "This PDF mentions 78752."
                : `No zip code in ${scope}.`,
            sizeBytes: 32,
          },
        ],
        warnings: [],
      })),
    });

    const result = await getTool("search_personal_context").handler(
      { query: "78752", timeoutMs: 30_000 },
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "grant-wide", scopes }],
        },
        readClient,
      },
    );

    const payload = JSON.parse(result.content[0].text) as {
      results: Array<{ scope: string }>;
      limits: { maxScopes: number };
    };
    expect(payload.results).toEqual([
      expect.objectContaining({ scope: "manual.document" }),
    ]);
    expect(payload.limits.maxScopes).toBeGreaterThan(10);
  });

  it("list_granted_scopes preserves collection time while size and readiness remain unknown", async () => {
    const collectedAt = "2026-10-01T00:00:00.000Z";
    const getScopeMetadata = vi.fn(async (scope: string) => ({
      scope,
      collectedAt,
    }));
    const readClient = createMinimalReadClient({ getScopeMetadata });
    const result = await getTool("list_granted_scopes").handler(
      {},
      {
        connection: {
          ...createConnection(),
          grants: [{ grantId: "grant-1", scopes: ["pdpp.oura.sleep"] }],
        },
        readClient,
      },
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.scopes).toHaveLength(1);
    expect(payload.scopes[0]).toMatchObject({
      scope: "pdpp.oura.sleep",
      collectedAt,
      dataStatus: "unknown",
      sizeClass: "unknown",
      recommendedAccess: "search",
    });
    expect(payload.scopes[0]).not.toHaveProperty("sizeBytes");
    expect(payload.scopes[0].reason).toContain("size is unknown");
    expect(getScopeMetadata).toHaveBeenCalledWith("pdpp.oura.sleep", "grant-1");
    expect(readClient.readScopeBlocks).not.toHaveBeenCalled();
    expect(readClient.readRawScopeFile).not.toHaveBeenCalled();
  });

  it("list_granted_scopes returns planning metadata for each scope", async () => {
    const readClient = createMinimalReadClient({
      getScopeMetadata: vi.fn((scope: string) => {
        if (scope === "instagram.profile") {
          return {
            scope,
            collectedAt: "2026-06-05T00:00:00Z",
            sizeBytes: 5_000,
            hasBlocks: true,
          };
        }
        if (scope === "chatgpt.history") {
          return {
            scope,
            collectedAt: "2026-06-04T00:00:00Z",
            sizeBytes: 15_000_000,
            hasBlocks: true,
          };
        }
        return null;
      }),
    });

    const result = await getTool("list_granted_scopes").handler(
      {},
      {
        connection: {
          ...createConnection(),
          grants: [
            {
              grantId: "grant-metadata",
              scopes: ["instagram.profile", "chatgpt.history"],
            },
          ],
        },
        readClient: readClient as never,
      },
    );

    const payload = JSON.parse(result.content[0].text);
    const byScope = Object.fromEntries(
      payload.scopes.map((s: { scope: string }) => [s.scope, s]),
    );

    // instagram.profile: 5KB → tiny → read the whole scope directly
    expect(byScope["instagram.profile"].dataStatus).toBe("ready");
    expect(byScope["instagram.profile"].recommendedAccess).toBe("read");
    expect(byScope["instagram.profile"].sizeBytes).toBe(5_000);
    expect(byScope["instagram.profile"].sizeClass).toBe("tiny");

    // chatgpt.history: 15MB → huge → steer to search instead of a full read
    expect(byScope["chatgpt.history"].dataStatus).toBe("ready");
    expect(byScope["chatgpt.history"].recommendedAccess).toBe("search");
    expect(byScope["chatgpt.history"].sizeClass).toBe("huge");
    expect(byScope["chatgpt.history"].reason).toBeDefined();
  });

  it("list_granted_scopes shows the pending request without its read token", async () => {
    const result = await getTool("list_granted_scopes").handler(
      {},
      {
        connection: {
          ...createConnection(),
          scopeAccessRequest: {
            scopes: ["chatgpt.conversations"],
            reason: "Use chats.",
            requestedAt: "2026-10-07T10:00:00.000Z",
            readTokenHash: "a".repeat(64),
            readTokenExpiresAt: "2026-10-08T10:00:00.000Z",
          },
        },
        readClient: createMinimalReadClient(),
      },
    );
    const payload = JSON.parse(result.content[0].text);
    expect(payload.pendingScopeRequest).toEqual({
      scopes: ["chatgpt.conversations"],
      reason: "Use chats.",
      requestedAt: "2026-10-07T10:00:00.000Z",
    });
  });

  it("list_granted_scopes marks scope as needs_refresh when no local data", async () => {
    const readClient = createMinimalReadClient({
      getScopeMetadata: vi.fn().mockReturnValue(null),
    });

    const result = await getTool("list_granted_scopes").handler(
      {},
      { connection: createConnection(), readClient: readClient as never },
    );

    const payload = JSON.parse(result.content[0].text);
    for (const scope of payload.scopes) {
      expect(scope.dataStatus).toBe("needs_refresh");
      expect(scope.recommendedAccess).toBe("wait");
    }
  });

  it("list_granted_scopes marks indexed scopes as indexing when block manifests are not ready", async () => {
    const readClient = createMinimalReadClient({
      getScopeMetadata: vi.fn(async (scope: string) => ({
        scope,
        collectedAt: "2026-06-05T00:00:00Z",
        sizeBytes: 5_000,
        hasBlocks: false,
      })),
    });

    const result = await getTool("list_granted_scopes").handler(
      {},
      {
        connection: {
          ...createConnection(),
          grants: [
            { grantId: "grant-indexing", scopes: ["instagram.profile"] },
          ],
        },
        readClient: readClient as never,
      },
    );

    const payload = JSON.parse(result.content[0].text);
    const profile = payload.scopes.find(
      (scope: { scope: string }) => scope.scope === "instagram.profile",
    );
    expect(profile.dataStatus).toBe("indexing");
    expect(profile.recommendedAccess).toBe("wait");
    expect(profile.reason).toContain("indexing");
  });

  it("list_granted_scopes does not hang when scope metadata stalls", async () => {
    const readClient = createMinimalReadClient({
      getScopeMetadata: vi.fn(
        () =>
          new Promise(() => {
            // Deliberately never resolves: metadata must be best-effort.
          }),
      ),
    });

    const started = Date.now();
    const result = await getTool("list_granted_scopes").handler(
      {},
      {
        connection: {
          ...createConnection(),
          grants: [
            { grantId: "grant-indexing", scopes: ["instagram.profile"] },
          ],
        },
        readClient: readClient as never,
      },
    );
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(2800);
    const payload = JSON.parse(result.content[0].text);
    expect(payload.scopes).toEqual([
      expect.objectContaining({
        scope: "instagram.profile",
        dataStatus: "indexing",
        recommendedAccess: "wait",
      }),
    ]);
  });
});

describe("reserved MCP scopes", () => {
  it.each(["*", "vana.*", "vana.system.profile"])(
    "never resolves reserved scope via %s",
    (pattern) => {
      const connection = createConnection();
      connection.grants = [{ grantId: "owner", scopes: [pattern] }];
      expect(
        resolveGrantForScope(connection, "vana.system.profile"),
      ).toBeNull();
      expect(
        resolveGrantForRawScopeResource(connection, "vana.system.profile"),
      ).toBeNull();
    },
  );
});
