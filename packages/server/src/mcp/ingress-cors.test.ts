import type { McpOAuthTransactions } from "@opendatalabs/personal-server-ts-core/mcp";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { describe, expect, it, vi } from "vitest";
import { createTeeMcpIngress } from "./tee-ingress.js";

const ORIGIN = "https://mcp-dev.vana.org";
const APPROVAL = "https://app-dev.vana.org";
const MOBILE = "https://mobile-dev.vana.org";
const LIST = "/v1/mcp/connections";
const ITEM = `${LIST}/connection-1`;
const owner = createTestWallet(1);
const connection = {
  id: "connection-1",
  displayName: "Claude",
  status: "approved",
  grants: [],
  createdAt: "2026-01-01T00:00:00.000Z",
};

function ingress(connectionOrigins?: string[]) {
  return createTeeMcpIngress({
    transactions: {
      ownerConnections: async () => [connection],
      getConnection: async (id: string) =>
        id === connection.id
          ? { connection, binding: { owner: owner.address, chainId: 14800 } }
          : null,
      getAuthorization: async () => null,
      revoke: async () => ({ ...connection, status: "revoked" }),
      clients: { create: async () => {}, getById: async () => null },
    } as unknown as McpOAuthTransactions,
    origin: ORIGIN,
    approvalUrl: `${APPROVAL}/mcp`,
    connectionOrigins,
    allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
    gateway: {} as never,
    verifyGrants: vi.fn(),
    registerGrantee: vi.fn(),
    dispatch: vi.fn(),
    ownerActivity: async () => [],
  });
}
const app = ingress([MOBILE]);

async function ask(
  method: string,
  path: string,
  origin?: string,
  { signed = false, on = app } = {},
) {
  const headers = new Headers();
  if (origin !== undefined) headers.set("origin", origin);
  if (signed)
    headers.set(
      "authorization",
      await buildWeb3SignedHeader({
        wallet: owner,
        aud: ORIGIN,
        method,
        uri: path,
      }),
    );
  return on.request(path, { method, headers });
}
const preflight = (method: string, path: string, origin?: string, on = app) =>
  on.request(path, {
    method: "OPTIONS",
    headers: {
      "access-control-request-method": method,
      "access-control-request-headers": "authorization",
      ...(origin === undefined ? {} : { origin }),
    },
  });
const allowed = (response: Response) =>
  response.headers.get("access-control-allow-origin");
const varies = (response: Response) =>
  (response.headers.get("vary") ?? "").split(/, */);

/** Every other thing this ingress serves, plus shapes next to the two routes. */
const CLOSED: [string, string][] = [
  ["POST", `${ITEM}/approve`],
  ["GET", "/v1/mcp/activity"],
  ["GET", "/v1/mcp/readiness"],
  ["GET", "/v1/mcp/oauth/authorizations/one"],
  ["POST", "/v1/mcp/oauth/authorizations/one/approve"],
  ["GET", ITEM],
  ["GET", `${ITEM}/scope-request`],
  ["POST", `${ITEM}/scope-request/approve`],
  ["POST", `${ITEM}/scope-request/deny`],
  ["POST", LIST],
  ["DELETE", LIST],
  ["DELETE", `${LIST}/`],
  ["DELETE", `${ITEM}/approve`],
  ["GET", `/x${LIST}`],
  ["GET", "/.well-known/oauth-authorization-server"],
  ["POST", "/mcp/oauth/register"],
  ["POST", "/mcp/oauth/token"],
  ["POST", "/mcp"],
];

const STRANGERS = [
  "https://mobile.vana.org",
  "http://mobile-dev.vana.org",
  "https://mobile-dev.vana.org.evil.example",
  "https://evil-mobile-dev.vana.org",
  "https://x.mobile-dev.vana.org",
  "https://mobile-dev.vana.org:8443",
  "https://mobile-dev.vana.org/",
  "https://MOBILE-DEV.vana.org",
  `${MOBILE}, ${APPROVAL}`,
  "https://vana.org",
  "null",
  "*",
  "",
];

describe("ingress CORS", () => {
  it("lets both pages list and revoke", async () => {
    for (const origin of [APPROVAL, MOBILE]) {
      for (const [method, path] of [
        ["GET", LIST],
        ["DELETE", ITEM],
      ] as const) {
        const asked = await preflight(method, path, origin);
        expect(asked.status).toBe(204);
        expect(allowed(asked)).toBe(origin);
        expect(asked.headers.get("access-control-allow-methods")).toContain(
          method,
        );
        expect(asked.headers.get("access-control-allow-headers")).toContain(
          "Authorization",
        );
        expect(varies(asked)).toContain("Origin");

        const answer = await ask(method, path, origin, { signed: true });
        expect(answer.status).toBe(200);
        expect(allowed(answer)).toBe(origin);
        expect(varies(answer)).toContain("Origin");
      }
    }
  });

  it("offers the mobile page only the method its route serves", async () => {
    for (const [method, path] of [
      ["GET", LIST],
      ["DELETE", ITEM],
    ] as const)
      expect(
        (await preflight(method, path, MOBILE)).headers.get(
          "access-control-allow-methods",
        ),
      ).toBe(method);
  });

  it("lets both pages read a refusal", async () => {
    for (const origin of [APPROVAL, MOBILE]) {
      const unsigned = await ask("GET", LIST, origin);
      const unknown = await ask("DELETE", `${LIST}/unknown`, origin, {
        signed: true,
      });
      expect([unsigned.status, unknown.status]).toEqual([401, 404]);
      for (const response of [unsigned, unknown]) {
        expect(allowed(response)).toBe(origin);
        expect(varies(response)).toContain("Origin");
        expect(response.headers.get("access-control-expose-headers")).toContain(
          "WWW-Authenticate",
        );
      }
    }
  });

  it.each(CLOSED)("keeps %s %s from the mobile page", async (method, path) => {
    for (const response of [
      await preflight(method, path, MOBILE),
      await ask(method, path, MOBILE),
    ]) {
      expect(allowed(response)).toBeNull();
      expect(varies(response)).toContain("Origin");
    }
    // The approval page keeps the whole ingress.
    for (const response of [
      await preflight(method, path, APPROVAL),
      await ask(method, path, APPROVAL),
    ])
      expect(allowed(response)).toBe(APPROVAL);
  });

  it("refuses a preflight that names no method", async () => {
    const response = await app.request(LIST, {
      method: "OPTIONS",
      headers: { origin: MOBILE },
    });
    expect(allowed(response)).toBeNull();
  });

  it.each([undefined, ...STRANGERS])(
    "answers origin %j without allowing it",
    async (origin) => {
      for (const response of [
        await preflight("GET", LIST, origin),
        await ask("GET", LIST, origin),
        await ask("GET", LIST, origin, { signed: true }),
        await ask("DELETE", ITEM, origin, { signed: true }),
      ]) {
        expect(allowed(response)).toBeNull();
        expect(varies(response)).toContain("Origin");
      }
    },
  );

  it("never allows credentials", async () => {
    for (const origin of [APPROVAL, MOBILE])
      expect(
        (await preflight("GET", LIST, origin)).headers.has(
          "access-control-allow-credentials",
        ),
      ).toBe(false);
  });

  it("serves only the approval page when no connection origins are set", async () => {
    const on = ingress();
    expect(allowed(await preflight("GET", LIST, MOBILE, on))).toBeNull();
    expect(allowed(await ask("GET", LIST, MOBILE, { on }))).toBeNull();
    const asked = await preflight("GET", LIST, APPROVAL, on);
    expect(allowed(asked)).toBe(APPROVAL);
    expect(asked.headers.get("access-control-allow-methods")).toBe(
      "GET,POST,DELETE,OPTIONS",
    );
  });
});
