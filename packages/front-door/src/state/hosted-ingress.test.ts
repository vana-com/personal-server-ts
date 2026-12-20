/** The real OAuth and MCP entry, on the shared sign-in state. */
import { inspect } from "node:util";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { createTeeMcpIngress } from "@opendatalabs/personal-server-ts-server/mcp/tee";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { createMemoryStateTable } from "./memory-state-table.js";
import {
  approval,
  CHALLENGE,
  CLIENT,
  GRANTS,
  openFrontDoor,
  REDIRECT_URI,
  redemption,
  setEra,
  startSignIn,
  VERIFIER,
} from "./sign-in.test-utils.js";
import type { StateTable } from "./state-table.js";

const ORIGIN = "https://mcp-dev.vana.org";
const CONSOLE = ["log", "info", "warn", "error", "debug"] as const;
const owner = createTestWallet(1);

let logged: string[];
beforeEach(() => {
  logged = [];
  const record = (...args: unknown[]) => {
    logged.push(inspect(args, { depth: 9 }));
    return true;
  };
  for (const level of CONSOLE)
    vi.spyOn(console, level).mockImplementation(record);
  for (const stream of [process.stdout, process.stderr])
    vi.spyOn(stream, "write").mockImplementation(record);
});
afterEach(() => void vi.restoreAllMocks());

function ingress(table: StateTable) {
  const dispatch = vi.fn(async () => Response.json({ result: "ok" }));
  const app = createTeeMcpIngress({
    transactions: openFrontDoor(table),
    origin: ORIGIN,
    approvalUrl: "https://vana.example/mcp",
    allowedRedirectUris: [REDIRECT_URI],
    gateway: {} as never,
    verifyGrants: async () => {},
    registerGrantee: async () => {},
    dispatch,
  });
  const signed = async (method: string, uri: string, value?: unknown) => {
    const body = value === undefined ? undefined : JSON.stringify(value);
    const authorization = await buildWeb3SignedHeader({
      wallet: owner,
      aud: ORIGIN,
      method,
      uri,
      ...(body ? { body: new TextEncoder().encode(body) } : {}),
    });
    return app.request(uri, { method, headers: { authorization }, body });
  };
  const token = (fields: Record<string, string>) =>
    app.request("/mcp/oauth/token", {
      method: "POST",
      body: new URLSearchParams(fields).toString(),
    });
  const call = (accessToken: string, name = "search") =>
    app.request("/mcp", {
      method: "POST",
      headers: { authorization: `Bearer ${accessToken}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name, arguments: { scopes: ["github.profile"] } },
      }),
    });
  return { app, dispatch, signed, token, call };
}

it.each([CLIENT, "mcp-client-legacy"])(
  "keeps invalid_grant on code replay for the legacy HTTPS client %s",
  async (clientId) => {
    const table = createMemoryStateTable();
    await setEra(table, 1);
    const door = openFrontDoor(table);
    const { token } = ingress(table);
    const { authorizationId } = await startSignIn(door, clientId);
    const { authorizationCode } = await door.approve(approval(authorizationId));
    const fields = {
      grant_type: "authorization_code",
      client_id: clientId,
      redirect_uri: REDIRECT_URI,
      code: authorizationCode,
      code_verifier: VERIFIER,
    };
    expect((await token(fields)).status).toBe(200);
    const replay = await token(fields);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toMatchObject({ error: "invalid_grant" });
  },
);

it("signs in, reads, widens, refreshes and revokes across two front doors, and logs nothing", async () => {
  const table = createMemoryStateTable();
  await setEra(table, 1);
  const a = ingress(table);
  const b = ingress(table);

  const registered = await a.app.request("/mcp/oauth/register", {
    method: "POST",
    body: JSON.stringify({
      client_name: "Claude",
      redirect_uris: [REDIRECT_URI],
    }),
  });
  const { client_id } = await registered.json();
  const authorized = await b.app.request(
    `/mcp/oauth/authorize?${new URLSearchParams({
      response_type: "code",
      client_id,
      redirect_uri: REDIRECT_URI,
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      state: "client-state",
    })}`,
  );
  const id = new URL(authorized.headers.get("location")!).searchParams.get(
    "mcp_authorization",
  );
  const path = `/v1/mcp/oauth/authorizations/${id}`;
  const shown = await (await a.app.request(path)).json();
  expect(shown).toMatchObject({ clientName: "Claude", status: "pending" });

  const approve = (door: typeof a) =>
    door.app.request(`${path}/approve`, {
      method: "POST",
      body: JSON.stringify({
        owner: owner.address,
        chainId: 14800,
        grants: GRANTS,
      }),
    });
  const approvals = await Promise.all([approve(a), approve(b)]);
  expect(approvals.map(({ status }) => status).sort()).toEqual([200, 409]);
  const { redirectTo } = await approvals.find((r) => r.ok)!.json();
  const code = new URL(redirectTo).searchParams.get("code")!;

  const redemption = {
    grant_type: "authorization_code",
    code,
    client_id,
    redirect_uri: REDIRECT_URI,
    code_verifier: VERIFIER,
  };
  const redeemed = await Promise.all([
    a.token(redemption),
    b.token(redemption),
  ]);
  expect(redeemed.map(({ status }) => status).sort()).toEqual([200, 400]);
  const pair = await redeemed.find((r) => r.ok)!.json();

  expect((await b.call(pair.access_token)).status).toBe(200);
  const asked = await b.call(pair.access_token, "request_scope_access");
  expect(asked.status).toBe(200);
  expect(b.dispatch.mock.lastCall).toMatchObject([
    expect.any(Request),
    {
      id: shown.connectionId,
      scopeAccessRequest: { scopes: ["github.profile"] },
    },
    { owner: owner.address, chainId: 14800 },
  ]);

  const connection = `/v1/mcp/connections/${shown.connectionId}`;
  const widened = await a.signed("POST", `${connection}/approve`, {
    grants: [...GRANTS, { grantId: "0xdef", scopes: ["github.profile"] }],
  });
  expect((await widened.json()).grantedScopes).toEqual([
    "github.profile",
    "spotify.profile",
  ]);
  const listed = await (await b.signed("GET", "/v1/mcp/connections")).json();
  expect(listed.connections).toHaveLength(1);

  const renewal = { grant_type: "refresh_token", client_id };
  const refreshed = await b.token({
    ...renewal,
    refresh_token: pair.refresh_token,
  });
  const next = await refreshed.json();
  expect((await a.call(pair.access_token)).status).toBe(401);
  expect((await a.call(next.access_token)).status).toBe(200);

  expect((await a.signed("DELETE", connection)).status).toBe(200);
  expect((await b.call(next.access_token)).status).toBe(401);
  const refused = await b.token({
    ...renewal,
    refresh_token: next.refresh_token,
  });
  expect(refused.status).toBe(400);

  // Damage makes every path fail; the answers and errors stay silent too.
  const key = { pk: `C#${shown.connectionId}`, sk: "conn" };
  const item = (await table.get(key))!;
  await table.write([
    { op: "put", item: { ...item, rev: item.rev + 1 }, if: "always" },
  ]);
  const broken = await a.token({
    ...renewal,
    refresh_token: next.refresh_token,
  });
  expect(broken.status).toBe(503);
  const error = await openFrontDoor(table)
    .refresh({ refreshToken: next.refresh_token, clientId: client_id })
    .catch((err: unknown) => err);
  const told = [
    await refused.text(),
    await broken.text(),
    inspect(error, { depth: 9, showHidden: true }),
  ].join("\n");
  for (const credential of [code, ...Object.values({ ...pair, ...next })])
    if (String(credential).includes(".")) {
      expect(told).not.toContain(credential);
      expect(told).not.toContain(String(credential).split(".").at(-1));
    }
  expect(told).not.toContain(shown.connectionId);

  expect(logged).toEqual([]);
});

it("answers 503 to new sign-ins when memory is full, and still serves everyone signed in", async () => {
  // The era, two sign-ins of two records each, and the first one's link.
  const table = createMemoryStateTable({ maxRecords: 5 });
  await setEra(table, 1);
  const door = openFrontDoor(table);
  const { app, call, signed, token } = ingress(table);
  const start = () => startSignIn(door);
  const [first, second] = [await start(), await start()];
  await expect(start()).rejects.toThrow();

  const registered = await app.request("/mcp/oauth/register", {
    method: "POST",
    body: JSON.stringify({ redirect_uris: [REDIRECT_URI] }),
  });
  expect(registered.status).toBe(503);
  const authorized = await app.request(
    `/mcp/oauth/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: CLIENT,
      redirect_uri: REDIRECT_URI,
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
    })}`,
  );
  expect(authorized.status).toBe(503);

  // Those who had started can finish, read, refresh, widen and revoke.
  for (const { authorizationId, connectionId } of [first, second]) {
    const { authorizationCode } = await door.approve(
      approval(authorizationId, owner.address),
    );
    const pair = await door.redeem(redemption(authorizationCode));
    const refreshed = await token({
      grant_type: "refresh_token",
      client_id: CLIENT,
      refresh_token: pair.refreshToken,
    });
    const { access_token } = await refreshed.json();
    const asked = await call(access_token, "request_scope_access");
    expect(asked.status).toBe(200);
    const path = `/v1/mcp/connections/${connectionId}`;
    const grants = [
      ...GRANTS,
      { grantId: "0xdef", scopes: [`x.${"y".repeat(5000)}`] },
    ];
    const widened = await signed("POST", `${path}/approve`, { grants });
    expect(widened.status).toBe(200);
    expect((await signed("DELETE", path)).status).toBe(200);
    expect((await call(access_token)).status).toBe(401);
  }
});
