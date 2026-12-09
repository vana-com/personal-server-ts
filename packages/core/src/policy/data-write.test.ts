import { describe, expect, it, vi } from "vitest";
import { acceptAnyGrantAuthenticityForTests } from "../test-utils/grant-authenticity.js";
import { scopeCoveredByGrant } from "@opendatalabs/vana-sdk/browser";
import type {
  Builder,
  GatewayGrantResponse,
} from "@opendatalabs/vana-sdk/browser";
import {
  scopeCoveredByWriteGrant,
  verifyDataWritePolicy,
  writeScopePatterns,
} from "./data-write.js";
import { verifyDataReadPolicy } from "./data-read.js";

const BUILDER_ADDRESS = "0x0000000000000000000000000000000000000001";
const BUILDER_ID = "0xbuilder1";
const SERVER_OWNER = "0xOwner" as `0x${string}`;

const builder: Builder = {
  id: BUILDER_ID,
  ownerAddress: "0xOwner",
  granteeAddress: BUILDER_ADDRESS,
  publicKey: "0x04key",
  appUrl: "https://app.example.com",
  addedAt: "2026-01-21T10:00:00.000Z",
};

// Write-grants ride the flat canary grant shape unchanged — the ONLY
// difference from a read-grant is the `write:` prefix on scope entries.
function makeGrant(
  overrides: Partial<GatewayGrantResponse> = {},
): GatewayGrantResponse {
  return {
    id: "grant-w-1",
    grantorAddress: "0xOwner",
    granteeId: BUILDER_ID,
    scopes: ["write:notes.entries"],
    status: "confirmed",
    addedAt: "2026-01-21T10:00:00.000Z",
    expiresAt: String(Math.floor(Date.now() / 1000) + 3600),
    expired: false,
    revokedAt: null,
    revocationSignature: null,
    paymentStatus: "paid",
    paidAt: null,
    paidBy: null,
    grantVersion: "1",
    settleTxHash: null,
    settleSubmittedAt: null,
    revocationTxHash: null,
    revocationSubmittedAt: null,
    fee: {
      asset: "0x0000000000000000000000000000000000000000",
      registrationFee: "0",
      dataAccessFee: "0",
      totalDue: "0",
    },
    ...overrides,
  };
}

function makePorts(grant: GatewayGrantResponse | null) {
  return {
    grantAuthenticity: acceptAnyGrantAuthenticityForTests,
    authSessionVerifier: { getBuilder: vi.fn().mockResolvedValue(builder) },
    grantVerifier: { getGrant: vi.fn().mockResolvedValue(grant) },
  };
}

describe("writeScopePatterns", () => {
  it("extracts only write: entries, prefix stripped", () => {
    expect(
      writeScopePatterns([
        "write:notes.entries",
        "instagram.profile",
        "write:chatgpt.*",
      ]),
    ).toEqual(["notes.entries", "chatgpt.*"]);
  });

  it("ignores a bare write: entry with no pattern", () => {
    expect(writeScopePatterns(["write:"])).toEqual([]);
  });
});

describe("scopeCoveredByWriteGrant", () => {
  it("matches exact and wildcard write patterns", () => {
    expect(
      scopeCoveredByWriteGrant("notes.entries", ["write:notes.entries"]),
    ).toBe(true);
    expect(
      scopeCoveredByWriteGrant("chatgpt.conversations", ["write:chatgpt.*"]),
    ).toBe(true);
  });

  it("never matches plain (read) scope entries", () => {
    expect(scopeCoveredByWriteGrant("notes.entries", ["notes.entries"])).toBe(
      false,
    );
    expect(scopeCoveredByWriteGrant("notes.entries", ["notes.*"])).toBe(false);
  });
});

describe("verifyDataWritePolicy", () => {
  async function verifyAuditGrant(
    grant: GatewayGrantResponse,
    requestedScope = "notes.entries",
  ) {
    return verifyDataWritePolicy(
      {
        signer: BUILDER_ADDRESS,
        grantId: grant.id,
        requestedScope,
        serverOwner: SERVER_OWNER,
      },
      makePorts(grant),
    );
  }

  it.each(["*", "vana.*", "write:*"])(
    "denies %s as a requested write scope",
    async (requestedScope) => {
      await expect(
        verifyAuditGrant(makeGrant({ scopes: ["write:*"] }), requestedScope),
      ).rejects.toMatchObject({ errorCode: "SCOPE_MISMATCH" });
    },
  );

  it.each(["", " ", "-1", undefined])(
    "denies malformed or missing write expiry %s",
    async (expiresAt) => {
      const grant = { ...makeGrant(), expiresAt } as GatewayGrantResponse;
      if (expiresAt === undefined) Reflect.deleteProperty(grant, "expiresAt");
      await expect(verifyAuditGrant(grant)).rejects.toMatchObject({
        errorCode: "SCOPE_MISMATCH",
      });
    },
  );

  it("reports malformed gateway grant rows as 502 during write", async () => {
    const grant = {
      ...makeGrant(),
      granteeId: 123,
    } as unknown as GatewayGrantResponse;
    await expect(verifyAuditGrant(grant)).rejects.toMatchObject({
      errorCode: "BAD_GATEWAY",
    });
  });

  it("returns the grant when all invariants pass", async () => {
    const grant = makeGrant();
    const result = await verifyDataWritePolicy(
      {
        signer: BUILDER_ADDRESS,
        grantId: grant.id,
        requestedScope: "notes.entries",
        serverOwner: SERVER_OWNER,
      },
      makePorts(grant),
    );
    expect(result).toBe(grant);
  });

  it("rejects a reserved grantId as caller input (same as the read policy)", async () => {
    const ports = makePorts(makeGrant({ id: "owner" }));
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: "owner",
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        ports,
      ),
    ).rejects.toMatchObject({
      errorCode: "GRANT_REQUIRED",
      details: { reason: "Reserved grantId" },
    });
    expect(ports.grantVerifier.getGrant).not.toHaveBeenCalled();
  });

  it("rejects a grant the gateway resolves to a reserved id", async () => {
    const grant = makeGrant({ id: "policy-bypass" });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: "grant-w-1",
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({
      errorCode: "GRANT_REQUIRED",
      details: { reason: "Grant resolved to a reserved id" },
    });
  });

  it("rejects when the grant only carries READ scopes for the target (separation of powers)", async () => {
    const grant = makeGrant({ scopes: ["notes.entries", "write:other.scope"] });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "SCOPE_MISMATCH" });
  });

  it("a write-grant never satisfies the READ policy for the same scope", async () => {
    const grant = makeGrant();
    await expect(
      verifyDataReadPolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "SCOPE_MISMATCH" });
  });

  it("rejects a grant with no write scopes at all", async () => {
    const grant = makeGrant({ scopes: ["notes.entries"] });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "SCOPE_MISMATCH" });
  });

  it("rejects an unregistered builder", async () => {
    const grant = makeGrant();
    const ports = makePorts(grant);
    ports.authSessionVerifier.getBuilder.mockResolvedValue(null);
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        ports,
      ),
    ).rejects.toMatchObject({ errorCode: "UNREGISTERED_BUILDER" });
  });

  it("rejects a missing grantId", async () => {
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(makeGrant()),
      ),
    ).rejects.toMatchObject({ errorCode: "GRANT_REQUIRED" });
  });

  it("rejects a revoked grant", async () => {
    const grant = makeGrant({ revokedAt: "2026-01-22T00:00:00.000Z" });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "GRANT_REVOKED" });
  });

  it("rejects an expired grant", async () => {
    const grant = makeGrant({
      expiresAt: String(Math.floor(Date.now() / 1000) - 60),
    });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "GRANT_EXPIRED" });
  });

  it("rejects a grant at its exact write deadline", async () => {
    const expiresAt = "2026-12-03T12:00:00.321Z";
    using _now = vi.spyOn(Date, "now").mockReturnValue(Date.parse(expiresAt));
    const grant = makeGrant({ expiresAt });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "GRANT_EXPIRED" });
  });

  it("treats a null expiresAt as perpetual", async () => {
    const grant = makeGrant({ expiresAt: null });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).resolves.toBe(grant);
  });

  it("rejects a signer that is not the grant builder", async () => {
    const grant = makeGrant({ granteeId: "0xother-builder" });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "INVALID_SIGNATURE" });
  });

  it("rejects a grant issued by a different owner", async () => {
    const grant = makeGrant({ grantorAddress: "0xSomeoneElse" });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "GRANT_OWNER_MISMATCH" });
  });

  it("fails closed on a grantor-less grant", async () => {
    const grant = makeGrant({
      grantorAddress: undefined as unknown as string,
    });
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        makePorts(grant),
      ),
    ).rejects.toMatchObject({ errorCode: "GRANT_OWNER_MISMATCH" });
  });

  it("rejects when the runtime reports unavailable", async () => {
    const grant = makeGrant();
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        {
          ...makePorts(grant),
          runtimeAvailability: { isAvailable: () => false },
        },
      ),
    ).rejects.toMatchObject({ errorCode: "PS_UNAVAILABLE" });
  });

  it("invokes the fee seam after authorization passes, and propagates its rejection", async () => {
    const grant = makeGrant();
    const assertWriteAllowed = vi
      .fn()
      .mockRejectedValue(new Error("fee required"));
    await expect(
      verifyDataWritePolicy(
        {
          signer: BUILDER_ADDRESS,
          grantId: grant.id,
          requestedScope: "notes.entries",
          serverOwner: SERVER_OWNER,
        },
        {
          ...makePorts(grant),
          writeFeeVerifier: { assertWriteAllowed },
        },
      ),
    ).rejects.toThrow("fee required");
    expect(assertWriteAllowed).toHaveBeenCalledWith({
      builder: BUILDER_ADDRESS,
      grant,
      scope: "notes.entries",
    });
  });
});

describe("derivative write grants never leak across a lineage edge", () => {
  const SOURCE_SCOPE = "chatgpt.conversations";
  const DERIVED_SCOPE = "spine.health.summary";

  it("a write grant on the derived scope writes the derivative only", () => {
    const scopes = [`write:${DERIVED_SCOPE}`];
    expect(scopeCoveredByWriteGrant(DERIVED_SCOPE, scopes)).toBe(true);
    expect(scopeCoveredByWriteGrant(SOURCE_SCOPE, scopes)).toBe(false);
  });

  it("a write grant on the source namespace does not write the derivative", () => {
    expect(scopeCoveredByWriteGrant(DERIVED_SCOPE, ["write:chatgpt.*"])).toBe(
      false,
    );
    expect(
      scopeCoveredByWriteGrant(DERIVED_SCOPE, [`write:${SOURCE_SCOPE}`]),
    ).toBe(false);
  });

  it("a write grant on the derived scope confers no READ on the sources", () => {
    expect(scopeCoveredByGrant(SOURCE_SCOPE, [`write:${DERIVED_SCOPE}`])).toBe(
      false,
    );
    expect(scopeCoveredByGrant(DERIVED_SCOPE, [`write:${DERIVED_SCOPE}`])).toBe(
      false,
    );
  });
});

describe("reserved system writes", () => {
  it.each(["write:*", "write:vana.*", "write:vana.system.profile"])(
    "rejects %s",
    async (pattern) => {
      const grant = makeGrant({ scopes: [pattern] });
      await expect(
        verifyDataWritePolicy(
          {
            signer: BUILDER_ADDRESS,
            grantId: grant.id,
            requestedScope: "vana.system.profile",
            serverOwner: SERVER_OWNER,
          },
          makePorts(grant),
        ),
      ).rejects.toMatchObject({ errorCode: "SCOPE_MISMATCH" });
    },
  );
});

describe("ordinary Vana scopes", () => {
  it.each(["vana.profile", "vana.system", "vana.systematic.profile"])(
    "keeps delegated access to %s",
    async (requestedScope) => {
      const readGrant = makeGrant({ scopes: ["vana.*"] });
      await expect(
        verifyDataReadPolicy(
          {
            signer: BUILDER_ADDRESS,
            grantId: readGrant.id,
            requestedScope,
            serverOwner: SERVER_OWNER,
          },
          makePorts(readGrant),
        ),
      ).resolves.toBe(readGrant);
      const writeGrant = makeGrant({ scopes: ["write:vana.*"] });
      await expect(
        verifyDataWritePolicy(
          {
            signer: BUILDER_ADDRESS,
            grantId: writeGrant.id,
            requestedScope,
            serverOwner: SERVER_OWNER,
          },
          makePorts(writeGrant),
        ),
      ).resolves.toBe(writeGrant);
    },
  );
});
