/**
 * The authorization-server metadata must advertise exactly the data-access
 * contracts the authorize route accepts, for every combination of the
 * deployment's two settings: `coreV01Only` and `protocolProfile`.
 *
 * `authorization_details_types_supported` and `pdpp_served_contracts` are both
 * how an app learns what it may request. A type that is listed but refused
 * (invalid_authorization_details) strands an app that follows the metadata.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono, type Context } from "hono";
import pino from "pino";
import { describe, expect, it } from "vitest";
import {
  AuthorizationSessionStore,
  computeS256Challenge,
  openPdppAuthStore,
  PDPP_DATA_ACCESS_TYPE,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  PDPP_DATA_ACCESS_TYPE_V02,
  PDPP_GRANT_LIFECYCLE_TYPE,
  PdppTokenService,
  type DeclarationSnapshot,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import { pdppAuthRoutes } from "./pdpp-auth.js";

const OWNER = "user_abc123";
const INSTANCE = "account_example";
const REDIRECT = "https://app.example.com/callback";
const CHALLENGE = computeS256Challenge(
  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
);

const snapshot: DeclarationSnapshot = {
  source_id: "https://data.example.com/finance",
  source_kind: "provider_native",
  version: "2026-09-01",
  digest: "d".repeat(64),
  streams: [
    {
      name: "profile",
      fields: ["id", "display_name"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
  ],
};

/** A request that is valid for each data-access type, apart from the type. */
function detailFor(type: string): Record<string, unknown> {
  const common = {
    type,
    source: { id: snapshot.source_id },
    access_mode: "continuous",
  };
  if (type === PDPP_DATA_ACCESS_TYPE) {
    return {
      ...common,
      purpose_code: "https://pdpp.dev/purpose/personalization",
      streams: [{ name: "profile", fields: ["id"] }],
    };
  }
  if (type === PDPP_DATA_ACCESS_TYPE_CANDIDATE) {
    return {
      ...common,
      purpose_code: "https://apps.example.com/purposes/budget",
      purpose_description: "Plan your monthly budget",
      streams: [{ name: "profile", necessity: "required", fields: ["id"] }],
    };
  }
  return {
    ...common,
    purpose_code: "https://apps.example.com/purposes/budget",
    retention: { max_duration: "P30D", on_expiry: "delete" },
    streams: [{ name: "profile", necessity: "required", fields: ["id"] }],
  };
}

const COMBINATIONS = [
  { coreV01Only: false, protocolProfile: "current" },
  { coreV01Only: false, protocolProfile: "candidate-0.1.0" },
  { coreV01Only: true, protocolProfile: "current" },
  { coreV01Only: true, protocolProfile: "candidate-0.1.0" },
] as const;

describe.each(COMBINATIONS)(
  "AS metadata with coreV01Only=$coreV01Only protocolProfile=$protocolProfile",
  ({ coreV01Only, protocolProfile }) => {
    function harness() {
      const dir = mkdtempSync(join(tmpdir(), "pdpp-served-"));
      const store = openPdppAuthStore(join(dir, "auth.db"));
      const tokens = new PdppTokenService(store);
      const app = new Hono();
      app.route(
        "/pdpp/v1",
        pdppAuthRoutes({
          coreV01Only,
          protocolProfile,
          logger: pino({ level: "silent" }),
          store,
          tokens,
          sessions: new AuthorizationSessionStore(),
          resolveDeclaration: (id) =>
            id === snapshot.source_id ? snapshot : null,
          inventoryFor: () => ({ eligibleFor: () => [INSTANCE] }),
          currentSubjectId: (_c: Context) => OWNER,
          registeredClient: (clientId) => ({
            client_id: clientId,
            redirect_uris: [REDIRECT],
          }),
          issuer: "https://ps.example.com",
        }),
      );
      const ownerToken = tokens.issueOwnerToken({
        subjectId: OWNER,
        instanceIds: [INSTANCE],
      }).access_token;
      return {
        app,
        ownerToken,
        cleanup: () => {
          store.close();
          rmSync(dir, { recursive: true, force: true });
        },
      };
    }

    it("lists exactly the contracts the authorize route accepts", async () => {
      const { app, ownerToken, cleanup } = harness();
      try {
        const metadata = (await (
          await app.request("/pdpp/v1/.well-known/oauth-authorization-server")
        ).json()) as {
          authorization_details_types_supported: string[];
          pdpp_served_contracts: { contract: string }[];
        };

        const accepted: string[] = [];
        for (const type of [
          PDPP_DATA_ACCESS_TYPE,
          PDPP_DATA_ACCESS_TYPE_V02,
          PDPP_DATA_ACCESS_TYPE_CANDIDATE,
        ]) {
          const response = await app.request("/pdpp/v1/authorize", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${ownerToken}`,
            },
            body: JSON.stringify({
              client_id: "budget_example",
              redirect_uri: REDIRECT,
              state: "xyz",
              code_challenge: CHALLENGE,
              code_challenge_method: "S256",
              client_display: { name: "Budget Example" },
              authorization_details: [detailFor(type)],
            }),
          });
          if (response.status === 201) accepted.push(type);
          else expect(response.status).toBe(400);
        }

        // Lifecycle recovery is served on every deployment (spec-core §7).
        const advertised = [...accepted, PDPP_GRANT_LIFECYCLE_TYPE];
        expect(
          [...metadata.authorization_details_types_supported].sort(),
        ).toEqual([...advertised].sort());
        expect(
          metadata.pdpp_served_contracts.map(({ contract }) => contract).sort(),
        ).toEqual([...advertised].sort());
      } finally {
        cleanup();
      }
    });
  },
);
