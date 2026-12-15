import { createHash } from "node:crypto";
import { Hono } from "hono";
import { describe, it, expect } from "vitest";
import { assertSupportedPdppVersion } from "./api/pdpp-records-list.js";
import { canonicalJsonBytes } from "./derivatives/e2ee/jcs.js";
import { PdppError } from "./errors/pdpp-catalog.js";
import { pdppAsMetadataHandler } from "./pdpp-http/pdpp-auth.js";
import { pdppProtectedResourceMetadata } from "./pdpp-http/pdpp-well-known.js";
import {
  PDPP_VERSION,
  SUPPORTED_PDPP_VERSIONS,
  negotiatePdppVersion,
} from "./pdpp-version.js";
import { PDPP_GRANT_LIFECYCLE_TYPE } from "./pdpp/lifecycle.js";
import {
  PDPP_DATA_ACCESS_TYPE,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  PDPP_DATA_ACCESS_TYPE_V02,
} from "./pdpp/types.js";

describe("PDPP-Version negotiation (spec-core §8 API versioning)", () => {
  it("assigns the locked v0.1.0 contract identifier 0.1", () => {
    expect(PDPP_VERSION).toBe("0.1");
  });

  it("selects 0.1 when the field is absent", () => {
    expect(negotiatePdppVersion(undefined)).toEqual({
      ok: true,
      selected: "0.1",
    });
    expect(negotiatePdppVersion(null)).toEqual({ ok: true, selected: "0.1" });
  });

  it("selects 0.1 when sent exactly, ignoring surrounding whitespace", () => {
    expect(negotiatePdppVersion("0.1")).toEqual({ ok: true, selected: "0.1" });
    expect(negotiatePdppVersion(" 0.1 ")).toEqual({
      ok: true,
      selected: "0.1",
    });
    expect(negotiatePdppVersion("\t0.1\t")).toEqual({
      ok: true,
      selected: "0.1",
    });
  });

  it.each(["0.1.0", "v0.1", "2026-04-06", "0.2"])(
    "refuses the non-alias %s as unsupported_version",
    (value) => {
      const result = negotiatePdppVersion(value);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.code).toBe("unsupported_version");
    },
  );

  it.each([
    "",
    '"0.1"',
    "0.1, 0.1",
    "0.1,2026-04-06",
    "0 .1",
    "\u00a00.1\u00a0",
  ])("treats %j as an invalid field (invalid_request)", (value) => {
    const result = negotiatePdppVersion(value);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe("invalid_request");
  });
});

describe("served PDPP contract discovery", () => {
  async function asDocument(
    profile?: "current" | "candidate-0.1.0",
    coreOnly = false,
    accountUrl?: string,
  ) {
    const app = new Hono();
    app.get(
      "/metadata",
      pdppAsMetadataHandler(
        "https://server.example.test",
        profile,
        coreOnly,
        accountUrl,
      ),
    );
    const response = await app.request("/metadata");
    expect(response.status).toBe(200);
    return response.json();
  }

  it("lists exactly the declared RS table and preserves the existing version field", () => {
    const metadata = pdppProtectedResourceMetadata({
      resource: "https://server.example.test",
      coreQueryBase: "/v1",
    });
    expect(metadata.pdpp_provider_connect_version).toBe(PDPP_VERSION);
    expect(metadata.pdpp_served_contracts.map((row) => row.contract)).toEqual(
      SUPPORTED_PDPP_VERSIONS,
    );
    expect(metadata.pdpp_served_contracts[0]).toMatchObject({
      contract: "0.1",
      version: "0.1",
      compatibleWithCore01: true,
      descriptor: {
        selector: "PDPP-Version",
        pdpp_core_query_base: "/v1",
        automatically_selects_alternative: false,
      },
    });
  });

  it("keeps existing AS metadata while distinguishing the stable, 0.2, and opt-in contracts", async () => {
    const stable = await asDocument();
    const candidate = await asDocument("candidate-0.1.0");
    const coreOnly = await asDocument("current", true);
    const conflictingFlags = await asDocument("candidate-0.1.0", true);
    const selectionTypes = [PDPP_DATA_ACCESS_TYPE, PDPP_GRANT_LIFECYCLE_TYPE];
    const rows = (doc: typeof stable) =>
      doc.pdpp_served_contracts as Array<{
        contract: string;
        version: string;
        compatibleWithCore01: boolean;
      }>;
    expect(rows(stable)).toMatchObject([
      {
        contract: PDPP_DATA_ACCESS_TYPE,
        version: "0.1.0",
        compatibleWithCore01: true,
      },
      {
        contract: PDPP_GRANT_LIFECYCLE_TYPE,
        version: "0.1.0",
        compatibleWithCore01: true,
      },
      {
        contract: PDPP_DATA_ACCESS_TYPE_V02,
        version: "0.2.0",
        compatibleWithCore01: false,
      },
    ]);
    expect(stable.authorization_details_types_supported).toEqual([
      ...selectionTypes,
      PDPP_DATA_ACCESS_TYPE_V02,
    ]);
    expect(rows(candidate)).toContainEqual(
      expect.objectContaining({
        contract: PDPP_DATA_ACCESS_TYPE_CANDIDATE,
        version: "0.1.0-candidate",
        compatibleWithCore01: false,
      }),
    );
    expect(rows(candidate).map((row) => row.contract)).toEqual(
      candidate.authorization_details_types_supported,
    );
    expect(rows(coreOnly).map((row) => row.contract)).toEqual(selectionTypes);
    expect(rows(conflictingFlags).map((row) => row.contract)).toEqual(
      selectionTypes,
    );
    // Core-only wins over the candidate profile: the authorize route refuses
    // the candidate type, so the metadata must not advertise it.
    expect(conflictingFlags.authorization_details_types_supported).toEqual(
      selectionTypes,
    );
  });

  it("hashes the exact served public descriptor and changes the digest when it changes", async () => {
    const direct = await asDocument();
    const throughAccount = await asDocument(
      undefined,
      false,
      "https://account.example.test/",
    );
    const fixedDigest = (descriptor: unknown) =>
      createHash("sha256").update(canonicalJsonBytes(descriptor)).digest("hex");
    for (const doc of [direct, throughAccount]) {
      for (const row of doc.pdpp_served_contracts) {
        expect(row.digest).toBe(fixedDigest(row.descriptor));
        expect(row.descriptor.authorization_endpoint).toBe(
          doc.authorization_endpoint,
        );
        expect(row.descriptor.contract).toBe(row.contract);
        expect(row.descriptor.version).toBe(row.version);
        expect(row.descriptor.compatibleWithCore01).toBe(
          row.compatibleWithCore01,
        );
      }
    }
    expect(direct.pdpp_served_contracts[0].digest).not.toBe(
      throughAccount.pdpp_served_contracts[0].digest,
    );
    const rs = (coreQueryBase: string) =>
      pdppProtectedResourceMetadata({
        resource: "https://server.example.test",
        coreQueryBase,
      }).pdpp_served_contracts[0];
    expect(rs("/v1")?.digest).toBe(fixedDigest(rs("/v1")?.descriptor));
    expect(rs("/v1")?.digest).not.toBe(rs("/pdpp/v1")?.digest);
  });

  it("reports the same typed, closed RS error on repeat without interpreting an unknown selector as a fallback", () => {
    function refused(value: string) {
      try {
        assertSupportedPdppVersion(value);
      } catch (error) {
        if (error instanceof PdppError)
          return [error.status, error.toJSON("fixture-request")];
        throw error;
      }
      throw new Error("expected a refused version");
    }
    const expected = refused("future-contract");
    expect(expected).toEqual([
      400,
      {
        error: {
          type: "invalid_request_error",
          code: "unsupported_version",
          message: `Unsupported HTTP API contract. Supported contracts: ${SUPPORTED_PDPP_VERSIONS.join(", ")}.`,
          param: "PDPP-Version",
          request_id: "fixture-request",
        },
      },
    ]);
    expect(refused("future-contract")).toEqual(expected);
    expect(refused("unrelated-contract")).toEqual(expected);
    expect(refused("0.1, 0.1")).toMatchObject([
      400,
      { error: { code: "invalid_request" } },
    ]);
    expect(assertSupportedPdppVersion(undefined)).toBe(PDPP_VERSION);
    expect(assertSupportedPdppVersion("0.1")).toBe(PDPP_VERSION);
  });
});
