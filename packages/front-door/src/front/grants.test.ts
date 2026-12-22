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
const check = (grants: ReturnType<typeof asked>, isReplacing = false) =>
  checkGrants({
    isReplacing,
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
  await gateway.revoke(id(2), owner);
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
  await gateway.revoke(id(1), owner);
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

it.each(["pending", "submitting"])(
  "serves what stays granted while a replacement is %s, only when asked to",
  async (status) => {
    const builder = await signedBuilder(app);
    const both = ["github.profile", "spotify.profile"];
    const row = await signedGrant(1, owner, builder, both, 0n, 2n);
    gateway.grants.set(id(1), row);
    change(1, { status, paymentStatus: "paid" });
    // A first approval has nothing to keep serving.
    expect((await check(asked(1))).refused).toEqual(asked(1));
    const replacing = () => check(asked(1), true);
    // The scope that only the replacement names stays out.
    expect(await replacing()).toEqual({
      live: asked(1),
      dead: [],
      refused: [],
    });

    gateway.grants.set(id(1), {
      ...(await signedGrant(1, owner, builder, ["spotify.profile"], 0n, 3n)),
      status,
      paymentStatus: "paid",
    } as never);
    expect((await replacing()).dead).toEqual(asked(1));
  },
);

it("serves no replacement that is failed, unpaid, unsigned, expired or revoked", async () => {
  const settling = { status: "pending", paymentStatus: "paid" };
  const original = gateway.grants.get(id(1))!;
  const outcome = async (fields: object) => {
    gateway.grants.set(id(1), { ...original, ...settling, ...fields });
    const { live, dead } = await check(asked(1), true);
    return live.length ? "live" : dead.length ? "dead" : "refused";
  };
  expect(await outcome({})).toBe("live");
  expect(await outcome({ status: "failed" })).toBe("refused");
  expect(await outcome({ paymentStatus: "pending" })).toBe("refused");
  expect(await outcome({ paymentStatus: undefined })).toBe("refused");
  expect(await outcome({ scopes: ["github.profile", "x.y"] })).toBe("refused");
  const stranger = privateKeyToAccount(`0x${"33".repeat(32)}`);
  const builder = await signedBuilder(app);
  expect(await outcome(await signedGrant(1, stranger, builder, scopes))).toBe(
    "refused",
  );
  expect(
    await outcome(
      await signedGrant(1, owner, await signedBuilder(stranger), scopes),
    ),
  ).toBe("refused");
  expect(await outcome(await signedGrant(1, owner, builder, scopes, 1n))).toBe(
    "dead",
  );
  gateway.grants.set(id(1), { ...original, ...settling } as never);
  await gateway.revoke(id(1), owner);
  expect((await check(asked(1), true)).dead).toEqual(asked(1));
});
