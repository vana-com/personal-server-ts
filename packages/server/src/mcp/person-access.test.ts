import { describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import type {
  SignedBuilder,
  SignedGrant,
} from "@opendatalabs/personal-server-ts-core/policy";
import { McpGrantRejectedError } from "./grants.js";
import { createPersonAccess, type PersonConnection } from "./person-access.js";
import {
  CHAIN_ID,
  gatewayConfig,
  signedBuilder,
  signedGrant,
} from "./signed-grants.test-utils.js";

const owner = privateKeyToAccount(`0x${"12".repeat(32)}`);
const otherOwner = privateKeyToAccount(`0x${"13".repeat(32)}`);
const app = privateKeyToAccount(`0x${"14".repeat(32)}`);
const otherApp = privateKeyToAccount(`0x${"15".repeat(32)}`);
const ORIGIN = "https://person.test";
const builder = await signedBuilder(app);
const otherBuilder = await signedBuilder(otherApp);
const MUSIC = "spotify.profile";
const CHAT = "chatgpt.conversations";
const MORE = "chatgpt.memories";
const EXPIRED = BigInt(Date.parse("2026-01-01T00:00:00.000Z") / 1000);

async function setup() {
  const music = await signedGrant(1, owner, builder, [MUSIC]);
  const chat = await signedGrant(2, owner, builder, [CHAT, MORE]);
  const grants = new Map([music, chat].map((grant) => [grant.id, grant]));
  const builders = new Map<string, SignedBuilder>(
    [builder, otherBuilder].map((b) => [b.granteeAddress.toLowerCase(), b]),
  );
  const gateway = {
    getGrant: vi.fn(async (id: string) => grants.get(id) ?? null),
    getBuilder: vi.fn(async (a: string) => builders.get(a.toLowerCase())),
  };
  const open = createPersonAccess({
    owner: owner.address,
    chainId: CHAIN_ID,
    gateway: gateway as never,
    gatewayConfig,
    serverOrigin: ORIGIN,
  });
  const person: PersonConnection = {
    id: "connection",
    granteeAddress: app.address,
    granteePublicKey: app.publicKey,
    grants: [
      { grantId: music.id, scopes: [MUSIC] },
      // Less than the live grant holds.
      { grantId: chat.id, scopes: [CHAT] },
    ],
  };
  /** The Gateway answers with a changed grant from now on. */
  const change = (grant: SignedGrant, to: Partial<SignedGrant> | null) =>
    to
      ? grants.set(grant.id, { ...grant, ...to })
      : void grants.delete(grant.id);
  return { open, person, gateway, grants, music, chat, change };
}
type Access = Awaited<ReturnType<Awaited<ReturnType<typeof setup>>["open"]>>;

async function read(
  signer: { signMessage(message: string): Promise<`0x${string}`> },
  grantId: string | undefined,
  path = "/v1/data/x",
) {
  return new Request(`${ORIGIN}${path}`, {
    headers: {
      Authorization: await buildWeb3SignedHeader({
        signMessage: (message) => signer.signMessage(message),
        aud: ORIGIN,
        method: "GET",
        uri: path,
        ...(grantId && { grantId }),
      }),
    },
  });
}
const reads = async (
  { access }: Access,
  grantId: string | undefined,
  scope: string,
) =>
  access.auth.authorizeBuilderRead({
    request: await read(access.granteeAccount, grantId),
    scope,
  });

describe("the access of a request with several grants", () => {
  it("reads each scope under its own grant, as the app, without the app's key", async () => {
    const { open, person, music, chat } = await setup();
    const opened = await open(person);
    expect(opened.connection).toMatchObject({
      id: "connection",
      status: "approved",
      granteeAddress: app.address,
      granteePublicKey: app.publicKey,
      grants: person.grants,
    });
    expect(opened.access.granteeAccount.address).not.toBe(app.address);
    expect(await reads(opened, music.id, MUSIC)).toEqual({
      builder: app.address,
      grantId: music.id,
    });
    expect(await reads(opened, chat.id, CHAT)).toEqual({
      builder: app.address,
      grantId: chat.id,
    });
    const list = await opened.access.auth.authorizeBuilderList(
      await read(opened.access.granteeAccount, chat.id, "/v1/data"),
    );
    // The scopes of this connection, and not all those of the live grant.
    expect(list).toEqual({ grantedScopes: [CHAT] });
  });

  it("makes a key of its own for each request", async () => {
    const { open, person, music } = await setup();
    const [first, second] = [await open(person), await open(person)];
    expect(first.access.granteeAccount.address).not.toBe(
      second.access.granteeAccount.address,
    );
    await expect(
      first.access.auth.authorizeBuilderRead({
        request: await read(second.access.granteeAccount, music.id),
        scope: MUSIC,
      }),
    ).rejects.toMatchObject({ errorCode: "INVALID_SIGNATURE" });
  });

  it("refuses a scope that was not selected, or that another grant holds", async () => {
    const { open, person, music, chat } = await setup();
    const opened = await open(person);
    for (const [grantId, scope] of [
      [chat.id, MORE],
      [music.id, CHAT],
    ] as const)
      await expect(reads(opened, grantId, scope)).rejects.toMatchObject({
        errorCode: "SCOPE_MISMATCH",
      });
  });

  it("refuses a read without a grant of this request, and every owner operation", async () => {
    const { open, person, grants, music } = await setup();
    const other = await signedGrant(3, owner, builder, [MORE]);
    grants.set(other.id, other);
    const opened = await open(person);
    for (const grantId of [other.id, undefined])
      await expect(reads(opened, grantId, MORE)).rejects.toMatchObject({
        errorCode: "GRANT_REQUIRED",
      });
    // A hint that nobody signed names no grant either.
    await expect(
      opened.access.auth.authorizeBuilderRead({
        request: await read(opened.access.granteeAccount, undefined),
        scope: MUSIC,
        grantId: music.id,
      }),
    ).rejects.toMatchObject({ errorCode: "GRANT_REQUIRED" });
    await expect(
      opened.access.auth.authorizeOwner(
        await read(opened.access.granteeAccount, music.id),
      ),
    ).rejects.toMatchObject({ errorCode: "NOT_OWNER" });
  });
});

describe("a grant that does not stand", () => {
  /** What the Gateway may say of the first grant. The second stays good. */
  const answers = {
    forged: async () => ({ signature: `0x${"11".repeat(65)}` as const }),
    "signed by another owner": async () =>
      signedGrant(1, otherOwner, builder, [MUSIC]),
    "said to be this owner's, with another's signature": async () => ({
      ...(await signedGrant(1, otherOwner, builder, [MUSIC])),
      grantorAddress: owner.address,
    }),
    "with a scope the owner did not sign": async () => ({
      scopes: [MUSIC, CHAT],
    }),
    "given to another app": async () =>
      signedGrant(1, owner, otherBuilder, [MUSIC]),
    expired: async () => signedGrant(1, owner, builder, [MUSIC], EXPIRED),
    revoked: async () => ({ revokedAt: "2026-01-01T00:00:00.000Z" }),
    missing: async () => null,
  };

  it.each(Object.entries(answers))(
    "refuses the request when it is %s",
    async (_name, answer) => {
      const { open, person, music, change } = await setup();
      change(music, (await answer()) as Partial<SignedGrant> | null);
      await expect(open(person)).rejects.toBeInstanceOf(McpGrantRejectedError);
    },
  );

  it.each(Object.entries(answers))(
    "refuses the reads left in a request when it becomes %s",
    async (_name, answer) => {
      const { open, person, music, chat, change } = await setup();
      const opened = await open(person);
      await reads(opened, music.id, MUSIC);
      change(music, (await answer()) as Partial<SignedGrant> | null);
      const refused = {
        code: expect.any(Number),
        errorCode: expect.any(String),
      };
      const error = await reads(opened, music.id, MUSIC).catch((e) => e);
      expect(error).toMatchObject(refused);
      expect(error.code).toBeLessThan(500);
      await expect(
        opened.access.auth.authorizeBuilderList(
          await read(opened.access.granteeAccount, music.id, "/v1/data"),
        ),
      ).rejects.toMatchObject(refused);
      // The other grant of the request is its own matter.
      await reads(opened, chat.id, CHAT);
    },
  );

  it("lets a signed grant stand until its end, and no longer", async () => {
    const { open, person, music, change } = await setup();
    const end = Math.floor(Date.now() / 1000) + 3600;
    change(music, await signedGrant(1, owner, builder, [MUSIC], BigInt(end)));
    const opened = await open(person);
    await reads(opened, music.id, MUSIC);
    // Nothing but the clock changes: the signature is as good as before.
    const now = vi.spyOn(Date, "now").mockReturnValue(end * 1000);
    try {
      await expect(open(person)).rejects.toThrow("MCP grant expired");
      await expect(reads(opened, music.id, MUSIC)).rejects.toMatchObject({
        errorCode: "GRANT_EXPIRED",
      });
    } finally {
      now.mockRestore();
    }
  });

  it("refuses another app's connection, and an app that is not registered", async () => {
    const { open, person, gateway } = await setup();
    for (const wrong of [
      {
        granteeAddress: otherApp.address,
        granteePublicKey: otherApp.publicKey,
      },
      { granteePublicKey: otherApp.publicKey },
      { grants: [] },
      { grants: [{ grantId: person.grants[0]!.grantId, scopes: [] }] },
      { grants: [{ grantId: person.grants[0]!.grantId, scopes: ["*"] }] },
    ])
      await expect(open({ ...person, ...wrong })).rejects.toBeInstanceOf(
        McpGrantRejectedError,
      );
    gateway.getBuilder.mockResolvedValue(undefined);
    await expect(open(person)).rejects.toBeInstanceOf(McpGrantRejectedError);
  });

  it("refuses every grant on another chain", async () => {
    const { person, gateway } = await setup();
    const open = createPersonAccess({
      owner: owner.address,
      chainId: 1480,
      gateway: gateway as never,
      gatewayConfig,
      serverOrigin: ORIGIN,
    });
    await expect(open(person)).rejects.toBeInstanceOf(McpGrantRejectedError);
  });

  it("tells an outage from a refusal, and reads nothing in either", async () => {
    const { open, person, gateway, music } = await setup();
    const opened = await open(person);
    gateway.getGrant.mockRejectedValue(new Error("Gateway error: 503"));
    for (const attempt of [
      () => open(person),
      () => reads(opened, music.id, MUSIC),
    ]) {
      const error = await attempt().catch((e: unknown) => e);
      expect(error).toEqual(new Error("Gateway error: 503"));
      expect(error).not.toBeInstanceOf(McpGrantRejectedError);
    }
  });

  it("judges one read by one answer of the Gateway", async () => {
    const { open, person, gateway, music } = await setup();
    const opened = await open(person);
    gateway.getGrant.mockClear();
    gateway.getBuilder.mockClear();
    await reads(opened, music.id, MUSIC);
    expect(gateway.getGrant).toHaveBeenCalledTimes(1);
    expect(gateway.getBuilder).toHaveBeenCalledTimes(1);
  });
});
