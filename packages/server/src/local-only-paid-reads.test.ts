/**
 * Desktop's "Only on this computer" and paid reads: the host starts the server
 * with sync off, and an app's paid read is then refused before any payment.
 * Whole server over its public handle; only the gateway is faked.
 */
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  DEFAULTS,
  ServerConfigSchema,
} from "@opendatalabs/personal-server-ts-core/schemas";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import {
  encodePaymentHeader,
  nextPaymentNonce,
} from "@opendatalabs/personal-server-ts-core/payment";
import {
  escrowPaymentDomain,
  GENERIC_PAYMENT_TYPES,
} from "@opendatalabs/vana-sdk/node";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import { startPersonalServer } from "./client.js";

const SCOPE = "instagram.profile";
const PATH = `/v1/data/${SCOPE}`;
const GRANT_ID = `0x${"11".repeat(32)}` as const;
const ASSET = `0x${"00".repeat(20)}` as const;
const owner = createTestWallet(8);
const app = createTestWallet(0);

let rootPath: string;
let payments: string[];
let stop: (() => Promise<void>) | undefined;

beforeEach(async () => {
  rootPath = await mkdtemp(join(tmpdir(), "local-only-paid-"));
  payments = [];
  // Only loopback and the recorded payment pass; everything else is offline.
  const realFetch = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.startsWith("http://127.0.0.1:")) return realFetch(input, init);
      if (!url.endsWith("/v1/escrow/pay")) throw new TypeError("offline");
      payments.push(url);
      return Response.json({ success: true });
    }),
  );
});

afterEach(async () => {
  await stop?.();
  stop = undefined;
  await rm(rootPath, { recursive: true, force: true });
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

function gateway(): GatewayClient {
  return {
    isRegisteredBuilder: async () => true,
    getBuilder: async () => ({ id: "builder-1" }),
    getGrant: async () => ({
      id: GRANT_ID,
      grantorAddress: owner.address,
      granteeId: "builder-1",
      scopes: ["instagram.*"],
      status: "confirmed",
      expiresAt: null,
      expired: false,
      revokedAt: null,
      paymentStatus: "pending",
      fee: {
        asset: ASSET,
        registrationFee: "10",
        dataAccessFee: "1",
        totalDue: "11",
      },
    }),
    listGrantsByUser: async () => [],
    getServer: async () => null,
    getSchemaForScope: async () => null,
  } as unknown as GatewayClient;
}

/** `hostSync`: what the host passes; undefined = it says nothing. */
async function start(hostSync: boolean | undefined) {
  await stop?.();
  const ps = await startPersonalServer({
    rootPath,
    port: 0,
    config: ServerConfigSchema.parse({
      logging: { level: "fatal", pretty: false },
      devUi: { enabled: false },
      tunnel: { enabled: false },
      payment: { enabled: true },
    }),
    ...(hostSync === undefined
      ? {}
      : {
          configDefaults: {
            sync: { enabled: hostSync, lastProcessedTimestamp: null },
          },
        }),
    ownerSignature: await owner.signMessage("vana-master-key-v1"),
    gatewayClient: gateway(),
    mcpOAuthApprovalUrl: "https://app.test/approve",
    localApproval: false,
    startBackgroundServices: false,
  });
  stop = () => ps.stop();
  const info = await ps.info();
  await ps.submitAccountModeEvidence?.({
    owner: info.ownerAddress!,
    state: "off",
  });
  const aud = info.urls.apiOrigin;

  const read = async (as: "owner" | "app", payment?: string) =>
    ps.fetch(PATH, {
      headers: {
        Authorization: await buildWeb3SignedHeader({
          wallet: as === "owner" ? owner : app,
          aud,
          method: "GET",
          uri: PATH,
          ...(as === "app" ? { grantId: GRANT_ID } : {}),
        }),
        ...(payment ? { "X-PAYMENT": payment } : {}),
      },
    });
  const save = async () => {
    const body = JSON.stringify({ username: "fixture" });
    const response = await ps.fetch(PATH, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: await buildWeb3SignedHeader({
          wallet: owner,
          aud,
          method: "POST",
          uri: PATH,
          body: new TextEncoder().encode(body),
        }),
      },
      body,
    });
    expect(response.status).toBe(201);
  };
  return { read, save, ps, aud };
}

async function signedPayment() {
  const nonce = nextPaymentNonce();
  const message = {
    payerAddress: app.address,
    opType: "grant" as const,
    opId: GRANT_ID,
    asset: ASSET,
    amount: "11",
  };
  const signature = await app.signTypedData({
    domain: escrowPaymentDomain({
      chainId: DEFAULTS.gateway.chainId,
      contracts: DEFAULTS.gateway.contracts,
    } as never),
    types: GENERIC_PAYMENT_TYPES,
    primaryType: "GenericPayment",
    message: { ...message, amount: 11n, paymentNonce: nonce },
  });
  return encodePaymentHeader({
    x402Version: 1,
    scheme: "vana-escrow-grant",
    network: `vana:${DEFAULTS.gateway.chainId}`,
    payload: {
      message: { ...message, paymentNonce: nonce.toString() },
      signature,
    },
  });
}

const REFUSAL = {
  error: {
    code: 403,
    errorCode: "CLOUD_STORAGE_OFF",
    message:
      "The owner keeps this data only on their computer. Paid reads are off until the owner turns on cloud storage.",
  },
};

it("refuses an app's paid read with no challenge and no payment, and keeps the owner's read", async () => {
  const server = await start(false);
  await server.save();

  const unpaid = await server.read("app");
  expect(unpaid.status).toBe(403);
  expect(await unpaid.json()).toEqual(REFUSAL);

  // Signed against a challenge from before the switch.
  const paid = await server.read("app", await signedPayment());
  expect(paid.status).toBe(403);
  expect(await paid.json()).toEqual(REFUSAL);
  expect(payments).toEqual([]);

  const own = await server.read("owner");
  expect(own.status).toBe(200);
  expect(await own.json()).toMatchObject({ data: { username: "fixture" } });
});

it("keeps serving an AI tool the owner connected", async () => {
  vi.stubEnv("PS_ACCESS_TOKEN", "owner-token");
  const { ps, save } = await start(false);
  await save();
  const json = (body: unknown, token?: string) => ({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  const redirect_uri = "http://127.0.0.1:33418/callback";
  const verifier = "local-only-pkce-verifier";
  const { client_id } = await (
    await ps.fetch(
      "/mcp/oauth/register",
      json({ client_name: "Local agent", redirect_uris: [redirect_uri] }),
    )
  ).json();
  const query = new URLSearchParams({
    response_type: "code",
    client_id,
    redirect_uri,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  const authorize = await ps.fetch(`/mcp/oauth/authorize?${query}`, {
    redirect: "manual",
  });
  const id = new URL(authorize.headers.get("location")!).searchParams.get(
    "mcp_authorization",
  );
  const approved = await ps.fetch(
    `/v1/mcp/oauth/authorizations/${id}/approve`,
    json({ grants: [{ grantId: GRANT_ID, scopes: [SCOPE] }] }, "owner-token"),
  );
  const code = new URL((await approved.json()).redirectTo).searchParams.get(
    "code",
  )!;
  const { access_token } = await (
    await ps.fetch("/mcp/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id,
        redirect_uri,
      }).toString(),
    })
  ).json();
  const answer = await ps.fetch(
    "/mcp",
    json(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "read_scope", arguments: { scope: SCOPE } },
      },
      access_token,
    ),
  );
  expect(answer.status).toBe(200);
  const text = await answer.text();
  expect(text).toContain("fixture");
  expect(text).not.toContain("CLOUD_STORAGE_OFF");
  expect(payments).toEqual([]);
});

it("refuses a paid MCP session's read with no challenge and no payment", async () => {
  const readOverMcp = async ({
    ps,
    aud,
  }: Awaited<ReturnType<typeof start>>) => {
    const session = await ps.fetch("/mcp/session", {
      method: "POST",
      headers: {
        Authorization: await buildWeb3SignedHeader({
          wallet: app,
          aud,
          method: "POST",
          uri: "/mcp/session",
          grantId: GRANT_ID,
        }),
      },
    });
    const { access_token } = await session.json();
    const answer = await ps.fetch("/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "read_scope",
          arguments: { scope: SCOPE, payment: await signedPayment() },
        },
      }),
    });
    return answer.text();
  };

  const off = await start(false);
  await off.save();
  const refused = await readOverMcp(off);
  expect(refused).toContain("CLOUD_STORAGE_OFF");
  expect(refused).not.toContain("payment_required");
  expect(refused).not.toContain("fixture");
  expect(payments).toEqual([]);

  // The same session read is a charged one once storage is on.
  expect(await readOverMcp(await start(true))).toContain("fixture");
  expect(payments).toHaveLength(1);
});

it("charges again once the host restarts the server with storage on", async () => {
  const off = await start(false);
  await off.save();
  expect((await off.read("app")).status).toBe(403);

  const on = await start(true);
  expect((await on.read("app")).status).toBe(402);
  const paid = await on.read("app", await signedPayment());
  expect(paid.status).toBe(200);
  expect(await paid.json()).toMatchObject({ data: { username: "fixture" } });
  expect(payments).toHaveLength(1);
});

it("changes nothing when the host never stated a storage choice", async () => {
  // `sync.enabled` is false by default, so the config alone is no choice.
  const server = await start(undefined);
  await server.save();
  expect((await server.read("app")).status).toBe(402);
  expect((await server.read("app", await signedPayment())).status).toBe(200);
  expect(payments).toHaveLength(1);
});

it("ignores the choice on a hosted server", async () => {
  vi.stubEnv("CLOUD_MODE", "true");
  const server = await start(false);
  await server.save();
  expect((await server.read("app")).status).toBe(402);
});
