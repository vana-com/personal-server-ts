import { privateKeyToAccount } from "viem/accounts";
import { beforeEach, expect, it } from "vitest";
import {
  CHAIN_ID,
  gatewayConfig,
  signedBuilder,
  signedGrant,
} from "../../../server/src/mcp/signed-grants.test-utils.js";
import { checkGrants } from "./grants.js";
import { createGateway, GatewayUnavailable } from "./gateway.js";
import {
  createFakeGateway,
  GATEWAY_URL,
  refused,
  type FakeGateway,
} from "./gateway.test-utils.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const app = privateKeyToAccount(`0x${"22".repeat(32)}`);
const scopes = ["github.profile"];
const id = (n: number) => `0x${String(n).padStart(64, "0")}`;
const asked = (...numbers: number[]) =>
  numbers.map((n) => ({ grantId: id(n), scopes }));
let gateway: FakeGateway;

beforeEach(async () => {
  gateway = createFakeGateway();
  const builder = await signedBuilder(app);
  gateway.builders.set(app.address.toLowerCase(), builder);
  for (const n of [1, 2, 3, 4])
    gateway.grants.set(id(n), await signedGrant(n, owner, builder, scopes));
});
const change = (n: number, fields: object) =>
  gateway.grants.set(id(n), { ...gateway.grants.get(id(n))!, ...fields });
const check = (grants: ReturnType<typeof asked>) =>
  checkGrants({
    gateway: createGateway(GATEWAY_URL, gateway.fetch),
    gatewayConfig,
    connection: {
      granteeAddress: app.address,
      granteePublicKey: app.publicKey,
    },
    binding: { owner: owner.address, chainId: CHAIN_ID },
    grants,
  });

it("tells the grants that ended from those that live", async () => {
  change(2, { revokedAt: "2026-02-01T00:00:00.000Z" });
  gateway.grants.set(
    id(3),
    await signedGrant(3, owner, await signedBuilder(app), scopes, 1n),
  );
  expect(await check(asked(1, 2, 3, 4))).toEqual({
    live: asked(1, 4),
    dead: asked(2, 3),
    refused: [],
  });
});

it("does not call a grant ended that is unknown, altered or not told in full", async () => {
  gateway.grants.delete(id(1));
  change(2, { scopes: ["spotify.profile"] });
  change(3, { revokedAt: undefined });
  change(4, { expiresAt: "soon" });
  expect(await check(asked(1, 2, 3, 4))).toEqual({
    live: [],
    dead: [],
    refused: asked(1, 2, 3, 4),
  });
  gateway.builders.clear();
  expect((await check(asked(1))).refused).toHaveLength(1);
});

it("gives no answer when the Gateway leaves one open", async () => {
  change(1, { revokedAt: "2026-02-01T00:00:00.000Z" });
  gateway.instead = (_, path) =>
    path.endsWith("2") ? refused(503) : undefined;
  await expect(check(asked(1, 2))).rejects.toThrow(GatewayUnavailable);
  gateway.instead = (_, path) =>
    path.includes("builders") ? new Error("down") : undefined;
  await expect(check(asked(1))).rejects.toThrow(GatewayUnavailable);
});

it("does not end a connection on an unreadable revocation date", async () => {
  change(1, { revokedAt: "unknown" });
  expect((await check(asked(1))).refused).toEqual(asked(1));
});
