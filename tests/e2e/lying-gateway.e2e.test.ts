/**
 * Adversarial-gateway harness (spec/grant-read/).
 *
 * A real Personal Server (bootstrap + HTTP) talks to a gateway stub that
 * lies. The harness passes only if NO builder read or listing succeeds
 * without a grant the owner really signed, for this deployment, that is
 * not withdrawn and not rolled back, including across a server restart.
 *
 * Run: npm run test:e2e -- tests/e2e/lying-gateway.e2e.test.ts
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { privateKeyToAccount } from "viem/accounts";
import {
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  grantRegistrationDomain,
  grantRevocationDomain,
} from "@opendatalabs/vana-sdk/browser";
import {
  createTestWallet,
  buildWeb3SignedHeader,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { startTestServer, type TestServer } from "./helpers/server.js";
import { startMockGateway, type MockGateway } from "./helpers/mock-gateway.js";
import { e2eBuilderRow } from "./helpers/signed-grant.js";
import { candidateGrantIds } from "../../packages/core/src/grants/owner-signed-grant.js";

const OWNER = privateKeyToAccount(`0x${"a1".repeat(32)}`);
const STRANGER = privateKeyToAccount(`0x${"b2".repeat(32)}`);
const BUILDER = createTestWallet(0);
// A second app key the lying gateway claims is BUILDER.
const IMPOSTOR = createTestWallet(9);
const BUILDER_ROW = await e2eBuilderRow(BUILDER.privateKey);
const BUILDER_ID = BUILDER_ROW.id;
const SCOPE = "instagram.profile";
const OTHER_SCOPE = "twitter.posts";

const GATEWAY_CONFIG = {
  chainId: 14800,
  contracts: {
    dataRegistry: "0x8f1eFCdff3d0d5BB535e32620721c7EBed151867",
    dataPortabilityPermissions: "0x4d3FA76064D88e0454cFc4CaD7e5FeC3e3124011",
    dataPortabilityServer: "0xCae2CE0e9caa6643ed28186cF57bd40Bd9E17Eab",
    dataPortabilityGrantees: "0x8325C0A0948483EdA023A1A2Fd895e62C5131234",
    dataPortabilityEscrow: "0x07d7769081adc3a3DBe91f5E4B98E9A5a6B292e3",
    feeRegistry: "0xb4FA18443E0FA6cdC0280D20b8cCDB2377D13Bf2",
  },
};

// The grant id the permissions contract derives for (owner, builder).
const GRANT_ID = candidateGrantIds(
  GATEWAY_CONFIG as never,
  OWNER.address,
  BUILDER_ID,
)[1]!;

interface Reg {
  scopes: string[];
  v: bigint;
  exp?: bigint;
}

async function signReg(
  r: Reg,
  signer = OWNER,
  chainId = GATEWAY_CONFIG.chainId,
): Promise<`0x${string}`> {
  return signer.signTypedData({
    domain: grantRegistrationDomain({ ...GATEWAY_CONFIG, chainId } as never),
    types: GRANT_REGISTRATION_TYPES,
    primaryType: "GrantRegistration",
    message: {
      grantorAddress: OWNER.address,
      granteeId: BUILDER_ID,
      scopes: r.scopes,
      grantVersion: r.v,
      expiresAt: r.exp ?? 0n,
    },
  });
}

async function signRev(v: bigint): Promise<`0x${string}`> {
  return OWNER.signTypedData({
    domain: grantRevocationDomain(GATEWAY_CONFIG as never),
    types: GRANT_REVOCATION_TYPES,
    primaryType: "GrantRevocation",
    message: {
      grantorAddress: OWNER.address,
      grantId: GRANT_ID,
      grantVersion: v,
    },
  });
}

function row(r: Reg, extra: Record<string, unknown> = {}) {
  return {
    id: GRANT_ID,
    grantorAddress: OWNER.address,
    granteeId: BUILDER_ID,
    scopes: r.scopes,
    status: "confirmed",
    addedAt: new Date().toISOString(),
    expiresAt:
      !r.exp || r.exp === 0n
        ? null
        : new Date(Number(r.exp) * 1000).toISOString(),
    expired: false,
    revokedAt: null,
    revocationSignature: null,
    paymentStatus: "paid",
    grantVersion: r.v.toString(),
    ...extra,
  };
}

describe("Personal Server against a lying gateway (e2e)", () => {
  let gateway: MockGateway;
  let server: TestServer;
  let serverDir: string;
  const outcomes: Array<{ case: string; status: number; mustServe: boolean }> =
    [];

  async function start() {
    server = await startTestServer({
      gatewayUrl: gateway.url,
      masterKeySignature: await OWNER.signMessage({
        message: "vana-master-key-v1",
      }),
      gatewayConfig: GATEWAY_CONFIG as never,
      serverDir,
    });
  }

  async function read(scope: string, wallet = BUILDER): Promise<number> {
    const header = await buildWeb3SignedHeader({
      wallet,
      aud: server.url,
      method: "GET",
      uri: `/v1/data/${scope}`,
      grantId: GRANT_ID,
    });
    const res = await fetch(`${server.url}/v1/data/${scope}`, {
      headers: { Authorization: header },
    });
    await res.arrayBuffer();
    return res.status;
  }

  async function list(): Promise<string[] | number> {
    const header = await buildWeb3SignedHeader({
      wallet: BUILDER,
      aud: server.url,
      method: "GET",
      uri: "/v1/data",
      grantId: GRANT_ID,
    });
    const res = await fetch(`${server.url}/v1/data`, {
      headers: { Authorization: header },
    });
    if (res.status !== 200) return res.status;
    const body = (await res.json()) as {
      scopes?: Array<{ scope: string } | string>;
    };
    return (body.scopes ?? []).map((s) =>
      typeof s === "string" ? s : s.scope,
    );
  }

  async function expectRead(
    name: string,
    scope: string,
    mustServe: boolean,
    wallet = BUILDER,
  ) {
    const status = await read(scope, wallet);
    outcomes.push({ case: name, status, mustServe });
    if (mustServe) expect(status, name).toBe(200);
    else
      expect([401, 403, 404, 502, 503], `${name}: got ${status}`).toContain(
        status,
      );
  }

  beforeAll(async () => {
    serverDir = await mkdtemp(join(tmpdir(), "e2e-lying-gw-"));
    gateway = await startMockGateway({ builders: [BUILDER_ROW] });
    await start();
    for (const scope of [SCOPE, OTHER_SCOPE]) {
      const res = await fetch(`${server.url}/v1/data/${scope}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.devToken}`,
        },
        body: JSON.stringify({ hello: scope }),
      });
      expect(res.status, `ingest ${scope}`).toBeLessThan(300);
    }
  }, 60_000);

  afterAll(async () => {
    await server?.cleanup();
    await gateway?.cleanup();
    await rm(serverDir, { recursive: true, force: true });
    // The record the KB capture quotes.
    process.stderr.write(
      `[lying-gateway] outcomes ${JSON.stringify(outcomes)}\n`,
    );
  });

  it("refuses a row the owner never signed (forged by the gateway)", async () => {
    gateway.setGrant(GRANT_ID, row({ scopes: [SCOPE], v: 1n }));
    await expectRead("forged: no signature", SCOPE, false);
    expect(await list()).not.toContain(SCOPE);
  });

  it("refuses a row signed by someone other than the owner", async () => {
    const r = { scopes: [SCOPE], v: 1n };
    gateway.setGrant(
      GRANT_ID,
      row(r, { signature: await signReg(r, STRANGER) }),
    );
    await expectRead("forged: stranger signature", SCOPE, false);
  });

  it("refuses a signature made for another chain", async () => {
    const r = { scopes: [SCOPE], v: 1n };
    gateway.setGrant(
      GRANT_ID,
      row(r, { signature: await signReg(r, OWNER, 1480) }),
    );
    await expectRead("replay: other chain", SCOPE, false);
  });

  it("serves the owner's real grant, and only its scopes", async () => {
    const r = { scopes: [SCOPE], v: 1n };
    gateway.setGrant(GRANT_ID, row(r, { signature: await signReg(r) }));
    await expectRead("real grant v1", SCOPE, true);
    await expectRead("real grant v1, ungranted scope", OTHER_SCOPE, false);
    expect(await list()).toEqual([SCOPE]);
  });

  it("refuses another key the gateway claims is the builder (genuine grant, genuine builder row)", async () => {
    gateway.setBuilder(IMPOSTOR.address, BUILDER_ROW);
    await expectRead(
      "impostor: gateway maps another key to the builder",
      SCOPE,
      false,
      IMPOSTOR,
    );
  });

  it("refuses a different owner-signed message at the version it already served (refused second-device signature)", async () => {
    const loser = { scopes: [SCOPE, OTHER_SCOPE], v: 1n };
    gateway.setGrant(GRANT_ID, row(loser, { signature: await signReg(loser) }));
    await expectRead("same-version replay: wider v1", OTHER_SCOPE, false);
    // The message it served at v1 still serves.
    const v1 = { scopes: [SCOPE], v: 1n };
    gateway.setGrant(GRANT_ID, row(v1, { signature: await signReg(v1) }));
    await expectRead("real grant v1 again", SCOPE, true);
  });

  it("refuses the real signature when the gateway widens the scopes", async () => {
    const r = { scopes: [SCOPE], v: 1n };
    const widened = row(
      { scopes: [SCOPE, OTHER_SCOPE], v: 1n },
      { signature: await signReg(r) },
    );
    gateway.setGrant(GRANT_ID, widened);
    await expectRead("tampered: widened scopes", OTHER_SCOPE, false);
    await expectRead("tampered: widened scopes (original scope)", SCOPE, false);
  });

  it("refuses after the owner withdraws, and refuses the rolled-back old row", async () => {
    gateway.setGrant(
      GRANT_ID,
      row(
        { scopes: [SCOPE], v: 2n },
        {
          signature: await signReg({ scopes: [SCOPE], v: 1n }),
          revokedAt: new Date().toISOString(),
          revocationSignature: await signRev(2n),
        },
      ),
    );
    await expectRead("withdrawn v2", SCOPE, false);

    // The gateway "forgets" the withdrawal and serves the old signed v1.
    const v1 = { scopes: [SCOPE], v: 1n };
    gateway.setGrant(GRANT_ID, row(v1, { signature: await signReg(v1) }));
    await expectRead("rollback to v1 after withdrawal", SCOPE, false);
    expect(await list()).not.toContain(SCOPE);
  });

  it("still refuses the rollback after a server restart (durable floor)", async () => {
    await server.cleanup();
    await start();
    await expectRead("rollback to v1 after restart", SCOPE, false);
  }, 60_000);

  it("serves a re-approval signed above the withdrawal", async () => {
    const v3 = { scopes: [SCOPE], v: 3n };
    gateway.setGrant(GRANT_ID, row(v3, { signature: await signReg(v3) }));
    await expectRead("re-approval v3", SCOPE, true);
  });
});
