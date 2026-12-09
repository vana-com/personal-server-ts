/**
 * The PS checks the user's signature on a gateway grant row itself, and keeps
 * a local version floor so a lying gateway cannot roll a grant back.
 * Invariants and the TLA+ model: spec/grant-read/.
 */
import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/browser";
import {
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  grantRegistrationDomain,
  grantRevocationDomain,
} from "@opendatalabs/vana-sdk/browser";
import {
  candidateGrantIds,
  createGrantAuthenticity,
  createInMemoryGrantFloorStore,
  createKvGrantFloorStore,
} from "./owner-signed-grant.js";
import {
  GrantRevokedError,
  GrantExpiredError,
  InvalidSignatureError,
  ProtocolError,
} from "../errors/catalog.js";

const OWNER = privateKeyToAccount(`0x${"11".repeat(32)}`);
const SERVER = privateKeyToAccount(`0x${"22".repeat(32)}`); // this PS's key
const OTHER_SERVER = privateKeyToAccount(`0x${"33".repeat(32)}`);
const STRANGER = privateKeyToAccount(`0x${"44".repeat(32)}`);
const GRANTEE = `0x${"ab".repeat(32)}` as const;

const CONFIG = {
  chainId: 14800,
  contracts: {
    dataRegistry: "0x8f1eFCdff3d0d5BB535e32620721c7EBed151867",
    dataPortabilityPermissions: "0x4d3FA76064D88e0454cFc4CaD7e5FeC3e3124011",
    dataPortabilityServer: "0xCae2CE0e9caa6643ed28186cF57bd40Bd9E17Eab",
    dataPortabilityGrantees: "0x8325C0A0948483EdA023A1A2Fd895e62C5131234",
  },
} as const;

// The id the permissions contract derives for (OWNER, GRANTEE): standard
// EIP-712 domain separator (DataPortabilityPermissionsV2 domainSeparator()).
const GRANT_ID = candidateGrantIds(CONFIG as never, OWNER.address, GRANTEE)[1]!;

type Signer = typeof OWNER;

interface RegFields {
  scopes: string[];
  grantVersion: bigint;
  expiresAt: bigint; // 0 = never
}

async function signReg(
  signer: Signer,
  f: RegFields,
  config:
    | typeof CONFIG
    | { chainId: number; contracts: typeof CONFIG.contracts } = CONFIG,
): Promise<`0x${string}`> {
  return signer.signTypedData({
    domain: grantRegistrationDomain(config as never),
    types: GRANT_REGISTRATION_TYPES,
    primaryType: "GrantRegistration",
    message: {
      grantorAddress: OWNER.address,
      granteeId: GRANTEE,
      scopes: f.scopes,
      grantVersion: f.grantVersion,
      expiresAt: f.expiresAt,
    },
  });
}

async function signRev(signer: Signer, grantVersion: bigint) {
  return signer.signTypedData({
    domain: grantRevocationDomain(CONFIG as never),
    types: GRANT_REVOCATION_TYPES,
    primaryType: "GrantRevocation",
    message: { grantorAddress: OWNER.address, grantId: GRANT_ID, grantVersion },
  });
}

function row(
  f: RegFields,
  signature: string | undefined,
  extra: Partial<GatewayGrantResponse> & Record<string, unknown> = {},
): GatewayGrantResponse {
  return {
    id: GRANT_ID,
    grantorAddress: OWNER.address,
    granteeId: GRANTEE,
    scopes: f.scopes,
    status: "confirmed",
    addedAt: "2026-12-01T00:00:00.000Z",
    expiresAt:
      f.expiresAt === 0n
        ? null
        : new Date(Number(f.expiresAt) * 1000).toISOString(),
    expired: false,
    revokedAt: null,
    revocationSignature: null,
    paymentStatus: "paid",
    paidAt: null,
    paidBy: null,
    grantVersion: f.grantVersion.toString(),
    settleTxHash: null,
    settleSubmittedAt: null,
    revocationTxHash: null,
    revocationSubmittedAt: null,
    fee: {
      asset: "0x0",
      registrationFee: "0",
      dataAccessFee: "0",
      totalDue: "0",
    },
    ...(signature === undefined ? {} : { signature }),
    ...extra,
  } as GatewayGrantResponse;
}

const NOW_MS = Date.parse("2026-12-09T12:00:00Z");

function make(opts: { delegates?: `0x${string}`[] } = {}) {
  const floors = createInMemoryGrantFloorStore();
  const auth = createGrantAuthenticity({
    gatewayConfig: CONFIG as never,
    delegates: opts.delegates ?? [SERVER.address],
    floors,
    nowMs: () => NOW_MS,
  });
  return { auth, floors };
}

const V1: RegFields = {
  scopes: ["chatgpt.conversations"],
  grantVersion: 1n,
  expiresAt: 0n,
};

describe("createGrantAuthenticity — signature (NoForgedGrant)", () => {
  it("accepts a row the owner signed and returns the signed fields", async () => {
    const { auth } = make();
    const verified = await auth.assertOwnerSigned(
      row(V1, await signReg(OWNER, V1)),
      OWNER.address,
    );
    expect(verified.scopes).toEqual(["chatgpt.conversations"]);
    expect(verified.grantVersion).toBe(1n);
    expect(verified.signer.toLowerCase()).toBe(OWNER.address.toLowerCase());
  });

  it("accepts a row signed by this server's own key (MCP-created grants)", async () => {
    const { auth } = make();
    await expect(
      auth.assertOwnerSigned(row(V1, await signReg(SERVER, V1)), OWNER.address),
    ).resolves.toBeTruthy();
  });

  it("refuses a row with no signature (today's gateway forgery)", async () => {
    const { auth } = make();
    await expect(
      auth.assertOwnerSigned(row(V1, undefined), OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a malformed signature without throwing a non-protocol error", async () => {
    const { auth } = make();
    const err = await auth
      .assertOwnerSigned(row(V1, "0xdeadbeef"), OWNER.address)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a row signed by a stranger", async () => {
    const { auth } = make();
    await expect(
      auth.assertOwnerSigned(
        row(V1, await signReg(STRANGER, V1)),
        OWNER.address,
      ),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a row signed by another of the owner's servers that this PS does not accept", async () => {
    const { auth } = make();
    await expect(
      auth.assertOwnerSigned(
        row(V1, await signReg(OTHER_SERVER, V1)),
        OWNER.address,
      ),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses when the gateway widens the scopes under a valid signature", async () => {
    const { auth } = make();
    const sig = await signReg(OWNER, V1);
    const widened = row(
      { ...V1, scopes: ["chatgpt.conversations", "gmail.messages"] },
      sig,
    );
    await expect(
      auth.assertOwnerSigned(widened, OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses when the gateway extends the expiry under a valid signature", async () => {
    const { auth } = make();
    const f = { ...V1, expiresAt: BigInt(NOW_MS / 1000 + 60) };
    const sig = await signReg(OWNER, f);
    const extended = row({ ...f, expiresAt: f.expiresAt + 86_400n }, sig);
    await expect(
      auth.assertOwnerSigned(extended, OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses when the gateway swaps the grantee under a valid signature", async () => {
    const { auth } = make();
    const sig = await signReg(OWNER, V1);
    const swapped = row(V1, sig, { granteeId: `0x${"ef".repeat(32)}` });
    await expect(
      auth.assertOwnerSigned(swapped, OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a signature made for another chain (replay across deployments)", async () => {
    const { auth } = make();
    const sig = await signReg(OWNER, V1, { ...CONFIG, chainId: 1480 });
    await expect(
      auth.assertOwnerSigned(row(V1, sig), OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a signature made for another permissions contract", async () => {
    const { auth } = make();
    const sig = await signReg(OWNER, V1, {
      ...CONFIG,
      contracts: {
        ...CONFIG.contracts,
        dataPortabilityPermissions:
          "0x0000000000000000000000000000000000000001",
      },
    });
    await expect(
      auth.assertOwnerSigned(row(V1, sig), OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a row for a different owner even if that owner signed it", async () => {
    const { auth } = make();
    const sig = await signReg(OWNER, V1);
    await expect(
      auth.assertOwnerSigned(row(V1, sig), STRANGER.address),
    ).rejects.toBeInstanceOf(ProtocolError);
  });

  it("refuses a sub-second expiry the gateway never writes (cannot stretch a deadline by <1s)", async () => {
    const { auth } = make();
    const exp = BigInt(Math.floor(NOW_MS / 1000)); // expired exactly now
    const f = { ...V1, expiresAt: exp };
    const sig = await signReg(OWNER, f);
    // Same whole second as signed (so the signature checks), plus 900 ms.
    const fractional = row(f, sig, {
      expiresAt: new Date(Number(exp) * 1000 + 900).toISOString(),
    });
    await expect(
      auth.assertOwnerSigned(fractional, OWNER.address),
    ).rejects.toBeInstanceOf(InvalidSignatureError);
  });

  it("refuses a grant whose signed expiry has passed on this server's clock", async () => {
    const { auth } = make();
    const f = { ...V1, expiresAt: BigInt(Math.floor(NOW_MS / 1000)) };
    await expect(
      auth.assertOwnerSigned(row(f, await signReg(OWNER, f)), OWNER.address),
    ).rejects.toBeInstanceOf(GrantExpiredError);
  });
});

describe("createGrantAuthenticity — version floor (NoRollback)", () => {
  it("refuses a revoked row, and a valid revocation raises the floor", async () => {
    const { auth, floors } = make();
    const revoked = row({ ...V1, grantVersion: 2n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 2n),
    });
    await expect(
      auth.assertOwnerSigned(revoked, OWNER.address),
    ).rejects.toBeInstanceOf(GrantRevokedError);
    expect((await floors.get(OWNER.address, GRANTEE))?.revokedVersion).toBe(2n);
  });

  it("after seeing the revocation, refuses the gateway replaying the old signed grant", async () => {
    const { auth } = make();
    const v1 = row(V1, await signReg(OWNER, V1));
    await auth.assertOwnerSigned(v1, OWNER.address);
    const revoked = row({ ...V1, grantVersion: 2n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 2n),
    });
    await auth.assertOwnerSigned(revoked, OWNER.address).catch(() => undefined);
    await expect(
      auth.assertOwnerSigned(v1, OWNER.address),
    ).rejects.toBeInstanceOf(GrantRevokedError);
  });

  it("refuses a losing-race registration signed AT the revocation's version", async () => {
    // A second device signed v2 while the owner revoked at v2; the gateway
    // refused the stale registration (409), but the signature exists. Found by
    // the model (cfg/10-mutant-rev-ge) and the trace test, not by hand.
    const { auth } = make();
    const revoked = row({ ...V1, grantVersion: 2n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 2n),
    });
    await auth.assertOwnerSigned(revoked, OWNER.address).catch(() => undefined);
    const raced = { ...V1, grantVersion: 2n };
    await expect(
      auth.assertOwnerSigned(
        row(raced, await signReg(OWNER, raced)),
        OWNER.address,
      ),
    ).rejects.toBeInstanceOf(GrantRevokedError);
  });

  it("refuses a registration at the revocation's version even after it was served first", async () => {
    // Order matters: the gateway serves the losing-race v2 registration
    // BEFORE the revocation at v2 is visible. After the revocation, the same
    // v2 row matches the registration floor and its digest; only
    // "version <= revokedVersion" refuses it.
    const { auth } = make();
    const raced = { ...V1, grantVersion: 2n };
    const racedRow = row(raced, await signReg(OWNER, raced));
    await auth.assertOwnerSigned(racedRow, OWNER.address);
    const revoked = row({ ...V1, grantVersion: 2n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 2n),
    });
    await auth.assertOwnerSigned(revoked, OWNER.address).catch(() => undefined);
    await expect(
      auth.assertOwnerSigned(racedRow, OWNER.address),
    ).rejects.toBeInstanceOf(GrantRevokedError);
  });

  it("accepts a re-approval signed above the revocation", async () => {
    const { auth } = make();
    const revoked = row({ ...V1, grantVersion: 2n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 2n),
    });
    await auth.assertOwnerSigned(revoked, OWNER.address).catch(() => undefined);
    const v3 = { ...V1, grantVersion: 3n };
    await expect(
      auth.assertOwnerSigned(row(v3, await signReg(OWNER, v3)), OWNER.address),
    ).resolves.toBeTruthy();
  });

  it("does not raise the floor for a revocation with a bad signature (gateway cannot inflate it)", async () => {
    const { auth, floors } = make();
    const revoked = row({ ...V1, grantVersion: 9n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(STRANGER, 9n),
    });
    await expect(
      auth.assertOwnerSigned(revoked, OWNER.address),
    ).rejects.toBeInstanceOf(GrantRevokedError);
    expect(await floors.get(OWNER.address, GRANTEE)).toBeNull();
  });

  it("after seeing a narrower newer grant, refuses the older wider one (scope downgrade)", async () => {
    const { auth } = make();
    const wide: RegFields = {
      scopes: ["a.x", "b.y"],
      grantVersion: 1n,
      expiresAt: 0n,
    };
    const narrow: RegFields = {
      scopes: ["a.x"],
      grantVersion: 2n,
      expiresAt: 0n,
    };
    await auth.assertOwnerSigned(
      row(narrow, await signReg(OWNER, narrow)),
      OWNER.address,
    );
    await expect(
      auth.assertOwnerSigned(
        row(wide, await signReg(OWNER, wide)),
        OWNER.address,
      ),
    ).rejects.toBeInstanceOf(GrantRevokedError);
  });

  it("keys the floor by (owner, grantee), so a different grant id cannot dodge it", async () => {
    const { auth } = make();
    const revoked = row({ ...V1, grantVersion: 2n }, await signReg(OWNER, V1), {
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 2n),
    });
    await auth.assertOwnerSigned(revoked, OWNER.address).catch(() => undefined);
    const otherId = row(V1, await signReg(OWNER, V1), {
      id: `0x${"99".repeat(32)}`,
    });
    await expect(
      auth.assertOwnerSigned(otherId, OWNER.address),
    ).rejects.toBeInstanceOf(GrantRevokedError);
  });
});

// ---------------------------------------------------------------------------
// Attacker-review findings (Fable, 09-12-2026). Each test is one sequence
// that ran SERVED against the first version of this module.
// ---------------------------------------------------------------------------

describe("attacker review — finding 2: same-version replay of a refused registration", () => {
  it("after serving the winner at v6, refuses a different owner-signed message at v6", async () => {
    const { auth } = make();
    const narrow: RegFields = {
      scopes: ["instagram.profile"],
      grantVersion: 6n,
      expiresAt: 0n,
    };
    const wide: RegFields = {
      scopes: ["instagram.profile", "chatgpt.conversations"],
      grantVersion: 6n,
      expiresAt: 0n,
    };
    await auth.assertOwnerSigned(
      row(narrow, await signReg(OWNER, narrow)),
      OWNER.address,
    );
    await expect(
      auth.assertOwnerSigned(
        row(wide, await signReg(OWNER, wide)),
        OWNER.address,
      ),
    ).rejects.toBeInstanceOf(GrantRevokedError);
  });

  it("still serves the same v6 message again (no false refusal)", async () => {
    const { auth } = make();
    const f: RegFields = {
      scopes: ["instagram.profile"],
      grantVersion: 6n,
      expiresAt: 0n,
    };
    const sig = await signReg(OWNER, f);
    await auth.assertOwnerSigned(row(f, sig), OWNER.address);
    await expect(
      auth.assertOwnerSigned(row(f, sig), OWNER.address),
    ).resolves.toBeDefined();
  });
});

describe("attacker review — finding 4: revocation learned for the wrong grantee", () => {
  it("does not raise G2's floor from G1's revocation re-labelled with granteeId G2", async () => {
    const { auth, floors } = make();
    const G2 = `0x${"ef".repeat(32)}` as const;
    // GRANT_ID is G1's (= GRANTEE's) id; the revocation signature is genuine.
    const relabelled = row({ ...V1, grantVersion: 50n }, undefined, {
      granteeId: G2,
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await signRev(OWNER, 50n),
    });
    await expect(
      auth.assertOwnerSigned(relabelled, OWNER.address),
    ).rejects.toBeInstanceOf(GrantRevokedError);
    expect(await floors.get(OWNER.address, G2)).toBeNull();
  });

  it("does not raise the floor when the row's id is not the one derived for (owner, grantee)", async () => {
    const { auth, floors } = make();
    const revoked = row({ ...V1, grantVersion: 3n }, undefined, {
      id: `0x${"cd".repeat(32)}`,
      revokedAt: "2026-12-05T00:00:00.000Z",
      revocationSignature: await OWNER.signTypedData({
        domain: grantRevocationDomain(CONFIG as never),
        types: GRANT_REVOCATION_TYPES,
        primaryType: "GrantRevocation",
        message: {
          grantorAddress: OWNER.address,
          grantId: `0x${"cd".repeat(32)}`,
          grantVersion: 3n,
        },
      }),
    });
    await auth.assertOwnerSigned(revoked, OWNER.address).catch(() => undefined);
    expect(await floors.get(OWNER.address, GRANTEE)).toBeNull();
  });
});

describe("attacker review — finding 5: a corrupt stored floor refuses, never resets", () => {
  it("throws on an unreadable stored value instead of treating it as no floor", async () => {
    const store = new Map<string, string>();
    const floors = createKvGrantFloorStore({
      get: (k) => store.get(k) ?? null,
      set: (k, v) => void store.set(k, v),
    });
    await floors.raise(OWNER.address, GRANTEE, { revokedVersion: 6n });
    for (const k of store.keys()) store.set(k, "garbage");
    await expect(floors.get(OWNER.address, GRANTEE)).rejects.toBeInstanceOf(
      ProtocolError,
    );
    await expect(
      floors.raise(OWNER.address, GRANTEE, { registeredVersion: 1n }),
    ).rejects.toBeInstanceOf(ProtocolError);
    expect([...store.values()]).toEqual(["garbage"]);
  });
});

// --- Finding 1: the requester-to-grantee binding ---------------------------
import {
  builderRegistrationDomain,
  BUILDER_REGISTRATION_TYPES,
} from "@opendatalabs/vana-sdk/browser";
import { deriveBuilderId } from "../policy/signed-artifacts.js";
import { UnregisteredBuilderError } from "../errors/catalog.js";

const BUILDER_OWNER = privateKeyToAccount(`0x${"55".repeat(32)}`);
const APP_KEY = privateKeyToAccount(`0x${"66".repeat(32)}`);

async function signedBuilder(appKey = APP_KEY) {
  const fields = {
    ownerAddress: BUILDER_OWNER.address,
    granteeAddress: appKey.address,
    publicKey: appKey.publicKey,
    appUrl: "https://app.example",
  };
  const signature = await BUILDER_OWNER.signTypedData({
    domain: builderRegistrationDomain(CONFIG as never),
    types: BUILDER_REGISTRATION_TYPES,
    primaryType: "BuilderRegistration",
    message: fields,
  });
  return {
    id: deriveBuilderId(fields, CONFIG as never),
    ...fields,
    addedAt: "2026-12-01T00:00:00.000Z",
    signature,
  };
}

describe("attacker review — finding 1: gateway decides who the grantee is", () => {
  it("accepts a builder row its owner signed, for the key that signed the request", async () => {
    const { auth } = make();
    await expect(
      auth.assertBuilderSigned(await signedBuilder(), APP_KEY.address),
    ).resolves.toBeUndefined();
  });

  it("refuses a genuine builder row presented for a different request signer (PoC1)", async () => {
    const { auth } = make();
    await expect(
      auth.assertBuilderSigned(await signedBuilder(), STRANGER.address),
    ).rejects.toBeInstanceOf(UnregisteredBuilderError);
  });

  it("refuses a builder row with no signature", async () => {
    const { auth } = make();
    const { signature: _s, ...unsigned } = await signedBuilder();
    await expect(
      auth.assertBuilderSigned(unsigned as never, APP_KEY.address),
    ).rejects.toBeInstanceOf(UnregisteredBuilderError);
  });

  it("refuses a row whose id is not derived from the signed fields (pairs a builder with another grantee id)", async () => {
    const { auth } = make();
    const b = await signedBuilder();
    await expect(
      auth.assertBuilderSigned({ ...b, id: GRANTEE }, APP_KEY.address),
    ).rejects.toBeInstanceOf(UnregisteredBuilderError);
  });

  it("refuses a row the gateway re-pointed at the attacker's key (signature no longer verifies)", async () => {
    const { auth } = make();
    const b = await signedBuilder();
    await expect(
      auth.assertBuilderSigned(
        {
          ...b,
          granteeAddress: STRANGER.address,
          publicKey: STRANGER.publicKey,
        },
        STRANGER.address,
      ),
    ).rejects.toBeInstanceOf(UnregisteredBuilderError);
  });
});

describe("floor stores never lower a floor", () => {
  it("keeps the higher revocation and registration versions on a lower raise", async () => {
    for (const floors of [
      createInMemoryGrantFloorStore(),
      (() => {
        const m = new Map<string, string>();
        return createKvGrantFloorStore({
          get: (k) => m.get(k) ?? null,
          set: (k, v) => void m.set(k, v),
        });
      })(),
    ]) {
      await floors.raise(OWNER.address, GRANTEE, { revokedVersion: 5n });
      await floors.raise(OWNER.address, GRANTEE, { revokedVersion: 3n });
      await floors.raise(OWNER.address, GRANTEE, { registeredVersion: 7n });
      await floors.raise(OWNER.address, GRANTEE, { registeredVersion: 6n });
      expect(await floors.get(OWNER.address, GRANTEE)).toMatchObject({
        revokedVersion: 5n,
        registeredVersion: 7n,
      });
    }
  });
});

describe("re-review P2-1: concurrent reads cannot both win the same new version", () => {
  it("serves only one of two different owner-signed messages at one version, even when both reads race", async () => {
    // A durable store with real async I/O (like IndexedDB): get and raise
    // each take a few ms, raise is atomic per key.
    const m = new Map<string, string>();
    const kv = createKvGrantFloorStore({
      get: (k) => m.get(k) ?? null,
      set: (k, v) => void m.set(k, v),
    });
    const delay = () => new Promise((r) => setTimeout(r, 2));
    const floors = {
      async get(o: string, g: string) {
        await delay();
        return kv.get(o, g);
      },
      async raise(o: string, g: string, f: Parameters<typeof kv.raise>[2]) {
        await delay();
        return kv.raise(o, g, f);
      },
    };
    const auth = createGrantAuthenticity({
      gatewayConfig: CONFIG as never,
      delegates: [SERVER.address],
      floors,
      nowMs: () => NOW_MS,
    });
    const a: RegFields = {
      scopes: ["scope.x"],
      grantVersion: 2n,
      expiresAt: 0n,
    };
    const b: RegFields = {
      scopes: ["scope.y"],
      grantVersion: 2n,
      expiresAt: 0n,
    };
    const results = await Promise.allSettled([
      auth.assertOwnerSigned(row(a, await signReg(OWNER, a)), OWNER.address),
      auth.assertOwnerSigned(row(b, await signReg(OWNER, b)), OWNER.address),
    ]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  });
});
