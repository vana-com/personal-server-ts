import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { Hono } from "hono";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import { privateKeyToAccount } from "viem/accounts";
import { createServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import type { ServerAccount } from "@opendatalabs/personal-server-ts-core/keys";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import {
  createModeAuthority,
  createMemoryModeRecordStore,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import { accountModeRoutes } from "../../server/src/routes/account-mode.js";
import { createPsLiteRuntime, createWeb3SignedPsLiteAuth } from "./runtime.js";
import {
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLiteStorage,
  createMemoryPsLiteTokenStore,
} from "./test-support/memory.js";
import {
  createTestWallet,
  buildWeb3SignedHeader,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { cutoverSigner } from "../../core/src/sync/account-mode/test-fixtures/cutover-verifier.js";
beforeEach(() => {
  vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
});
afterEach(() => {
  vi.restoreAllMocks();
});
const origin = "https://ps.test";
const owner = createTestWallet(7);
const stranger = createTestWallet(8);
const path = "/v1/account-mode/cutover-signature";
const account = privateKeyToAccount(`0x${"11".repeat(32)}`);
const signer = createServerSigner(account as unknown as ServerAccount, {
  chainId: 14800,
  contracts: {
    dataRegistry: "0x1111111111111111111111111111111111111111",
    dataPortabilityPermissions: "0x2222222222222222222222222222222222222222",
    dataPortabilityServer: "0x3333333333333333333333333333333333333333",
  },
});
async function build(configuredSigner = signer) {
  const authority = createModeAuthority({
    store: createMemoryModeRecordStore(),
  });
  await authority.ready;
  const full = new Hono();
  full.onError((err, c) =>
    err instanceof ProtocolError
      ? c.json(err.toJSON(), err.code as 400)
      : c.json({ error: String(err) }, 500),
  );
  full.route(
    "/v1/account-mode",
    accountModeRoutes({
      serverOrigin: origin,
      serverOwner: owner.address,
      gateway: {} as GatewayClient,
      accountModeAuthority: authority,
      serverSigner: configuredSigner,
    }),
  );
  const log = createMemoryPsLiteAccessLogStore();
  const lite = createPsLiteRuntime({
    saveConfig: async () => {},
    accessLogReader: log,
    accessLogWriter: log,
    storage: createMemoryPsLiteStorage(),
    tokenStore: createMemoryPsLiteTokenStore(),
    serverOrigin: origin,
    serverOwner: owner.address,
    gateway: {} as GatewayClient,
    accountModeAuthority: authority,
    serverSigner: configuredSigner,
    auth: createWeb3SignedPsLiteAuth({
      origin,
      ownerAddress: owner.address,
      dataReadPolicyPorts: {} as never,
    }),
    active: false,
  });
  return { full, lite, authority };
}
async function post(
  fetch: (r: Request) => Promise<Response> | Response,
  body: unknown,
  wallet: typeof owner | null = owner,
) {
  const text = JSON.stringify(body);
  return fetch(
    new Request(origin + path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(wallet
          ? {
              authorization: await buildWeb3SignedHeader({
                wallet,
                aud: origin,
                method: "POST",
                uri: path,
                body: new TextEncoder().encode(text),
              }),
            }
          : {}),
      },
      body: text,
    }),
  );
}
const challenge = () => ({
  owner: owner.address,
  policyVersion: 3,
  deadline: String(Math.floor(Date.now() / 1000) + 600),
});
for (const runtime of ["full", "lite"] as const)
  describe(`${runtime} cutover signature`, () => {
    it("signs the fixed contract without changing account mode", async () => {
      const built = await build();
      const fetch = (r: Request) =>
        runtime === "full" ? built.full.fetch(r) : built.lite.fetch(r);
      const response = await post(fetch, challenge());
      expect(response.status).toBe(200);
      const body = await response.json();
      expect(Object.keys(body).sort()).toEqual(
        [
          "ownerAddress",
          "policyVersion",
          "policyHash",
          "deadline",
          "signature",
        ].sort(),
      );
      expect(body.policyVersion).toBe(3);
      expect(
        (
          await cutoverSigner(
            {
              ...body,
              policyVersion: BigInt(body.policyVersion),
              deadline: BigInt(body.deadline),
            },
            body.signature,
          )
        ).toLowerCase(),
      ).toBe(account.address.toLowerCase());
      expect(built.authority.read(owner.address).kind).toBe("refuse");
    });
    it.each([
      ["wrong owner", () => ({ ...challenge(), owner: stranger.address }), 403],
      ["policy", () => ({ ...challenge(), policyVersion: 2 }), 400],
      [
        "deadline cap",
        () => ({
          ...challenge(),
          deadline: String(Math.floor(Date.now() / 1000) + 901),
        }),
        400,
      ],
      ["expired", () => ({ ...challenge(), deadline: "1" }), 400],
      [
        "typed data injection",
        () => ({ ...challenge(), policyHash: `0x${"aa".repeat(32)}` }),
        400,
      ],
    ] as const)("refuses %s before signing", async (_name, body, status) => {
      const spy = vi.spyOn(signer, "signStreamCutover");
      try {
        const built = await build();
        expect(
          (
            await post(
              (r) =>
                runtime === "full" ? built.full.fetch(r) : built.lite.fetch(r),
              body(),
            )
          ).status,
        ).toBe(status);
        expect(spy).not.toHaveBeenCalled();
      } finally {
        spy.mockRestore();
      }
    });
    it("answers 503 when the signer cannot sign a cutover", async () => {
      const { signStreamCutover: _omitted, ...withoutCutover } = signer;
      const built = await build(withoutCutover as typeof signer);
      const response = await post(
        (r) => (runtime === "full" ? built.full.fetch(r) : built.lite.fetch(r)),
        challenge(),
      );
      expect(response.status).toBe(503);
      expect((await response.json()).error).toMatchObject({
        code: 503,
        errorCode: "CUTOVER_SIGNER_UNAVAILABLE",
      });
    });
    it("requires owner authentication", async () => {
      const built = await build();
      const fetch = (r: Request) =>
        runtime === "full" ? built.full.fetch(r) : built.lite.fetch(r);
      expect((await post(fetch, challenge(), null)).status).toBe(401);
      expect((await post(fetch, challenge(), stranger)).status).toBe(401);
    });
  });
it("Full and Lite serve the same account-mode paths", async () => {
  const { full, lite } = await build();
  const paths = [
    ...new Set(
      full.routes.filter((r) => r.method === "POST").map((r) => r.path),
    ),
  ].sort();
  expect(paths).toEqual([path, "/v1/account-mode/evidence"].sort());
  for (const p of paths) {
    const request = () => new Request(origin + p);
    expect((await full.fetch(request())).status).toBe(405);
    expect((await lite.fetch(request())).status).toBe(405);
  }
});

it("Lite preserves a receiver-dependent custom signer", async () => {
  const custom = {
    ...signer,
    key: signer,
    signStreamCutover(message: Parameters<typeof signer.signStreamCutover>[0]) {
      return this.key.signStreamCutover(message);
    },
  };
  const built = await build(custom);
  const response = await post((r) => built.lite.fetch(r), challenge());
  expect(response.status).toBe(200);
  expect((await response.json()).policyVersion).toBe(3);
});
