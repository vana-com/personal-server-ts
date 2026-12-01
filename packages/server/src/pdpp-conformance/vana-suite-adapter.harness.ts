/**
 * Target adapter that lets the upstream PDPP Core conformance suite
 * (`pdpp-conformance`) drive this Personal Server over a real loopback socket.
 *
 * Load it with the suite CLI:
 *
 *   PDPP_CONFORMANCE_SUITE_DIR=<suite checkout>/packages/conformance-suite \
 *   node --import tsx <suite>/src/cli.ts --target <this file> ...
 *
 * Everything here is synthetic and disposable. The server boots on 127.0.0.1
 * port 0 with a fresh SQLite store under a private temp directory. The owner
 * proof is the public dev/test key signature that `.env.example` ships, never a
 * personal or deployed credential. Grants come out of the ordinary
 * authorize -> review -> approve -> token flow (PKCE, owner bearer), so the
 * suite judges what a real client would receive.
 *
 * Scope claimed: `resource-server` and `authorization-server` for this server's
 * own AS/RS endpoints. Consent-screen (Vana Account) obligations are outside
 * what this process can show, and `client` is not claimed. Hooks the server
 * cannot honestly supply are left out, so the suite reports those cases as
 * skipped rather than judging them.
 */

import { createHash, randomBytes } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import type { AddressInfo } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { computeS256Challenge } from "@opendatalabs/personal-server-ts-core/pdpp";
import { recoverServerOwner } from "@opendatalabs/vana-sdk/node";
import { createUnswitchedServer } from "../account-mode/unswitched-server.test-utils.js";
import type { ServerContext } from "../bootstrap.js";
import { listenHttpServer, type NodeServer } from "../listen.js";
import { registerTestConnection } from "../pdpp/test-connections.js";

/** Public dev/test key signature from `.env.example`. Synthetic. */
const TEST_KEY_SIGNATURE =
  "0xedbb7743cce459345238442dcfb291f234a321d253485eaa58251aa0f28ea8f1410ab988bae2657b689cd24417b41e315efc22ba333024f4a6269c424ded8d361b";

const SOURCE_ID = "https://registry.pdpp.dev/connectors/spotify";
const REDIRECT = "https://app.example.com/callback";
const CLIENT_ID = "conformance_client";
const DATA_ACCESS = "https://pdpp.dev/data-access";
const DEFAULT_PURPOSE = "https://pdpp.dev/purpose/personalization";
const SYNTHETIC_TIME = "2026-01-01T00:00:00Z";

const DECLARATION = {
  source_id: SOURCE_ID,
  source_kind: "connector",
  version: "2026-08-11",
  streams: [
    {
      name: "top_artists",
      fields: ["id", "name", "genres", "source_created_at"],
      required_fields: ["id"],
      consent_time_field: "source_created_at",
      // Locked Core (AS item 27) needs the consent time field declared as a
      // date-time string. Older servers ignore a declared schema.
      schema: {
        properties: {
          id: { type: "string" },
          name: { type: "string" },
          genres: { type: "array", items: { type: "string" } },
          source_created_at: { type: "string", format: "date-time" },
        },
      },
      primary_key: ["id"],
    },
    {
      name: "plays",
      semantics: "append_only",
      fields: ["id", "track", "played_at"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
  ],
};

const SEED = {
  top_artists: [
    ["a1", "Artist One", ["jazz"], "2026-01-02T00:00:00Z"],
    ["a2", "Artist Two", ["rock", "pop"], "2026-02-03T00:00:00Z"],
    ["a3", "Artist Three", ["folk"], "2026-03-04T00:00:00Z"],
  ].map(([id, name, genres, source_created_at]) => ({
    id,
    name,
    genres,
    source_created_at,
  })),
  plays: [
    ["p1", "Track One", "2026-01-05T00:00:00Z"],
    ["p2", "Track Two", "2026-01-06T00:00:00Z"],
  ].map(([id, track, played_at]) => ({ id, track, played_at })),
};

interface GrantRequest {
  accessMode?: "single_use" | "continuous" | "recurring";
  clientClaims?: { commitments?: readonly string[] };
  purposeCode?: string;
  retention?: { maxDuration: string; onExpiry: "delete" | "anonymize" };
  streams: readonly {
    name: string;
    fields: readonly string[];
    view?: string;
  }[];
  timeConstraint?: { field: string; from?: string; to?: string };
}

interface PreconditionFailedCtor {
  new (message: string, options?: { cause?: unknown }): Error;
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

interface SuiteRequest {
  (
    baseUrl: string,
    path: string,
    options?: {
      body?: string;
      headers?: Record<string, string>;
      method?: string;
      token?: string;
    },
  ): Promise<unknown>;
}

async function loadSuiteHelpers(): Promise<{
  PreconditionFailed: PreconditionFailedCtor;
  request: SuiteRequest;
}> {
  const suite = process.env.PDPP_CONFORMANCE_SUITE_DIR;
  if (!suite) {
    throw new Error(
      "Set PDPP_CONFORMANCE_SUITE_DIR to the conformance-suite package directory.",
    );
  }
  const adapter = (await import(
    pathToFileURL(join(suite, "src/harness/adapter.ts")).href
  )) as { PreconditionFailed: PreconditionFailedCtor };
  const http = (await import(
    pathToFileURL(join(suite, "src/harness/http.ts")).href
  )) as { request: SuiteRequest };
  return {
    PreconditionFailed: adapter.PreconditionFailed,
    request: http.request,
  };
}

export default async function createVanaSuiteAdapter() {
  const { PreconditionFailed, request } = await loadSuiteHelpers();

  process.env.VANA_MASTER_KEY_SIGNATURE = TEST_KEY_SIGNATURE;
  const scratchRoot = join(homedir(), ".tmp");
  mkdirSync(scratchRoot, { recursive: true });
  const tempDir = mkdtempSync(join(scratchRoot, "vana-pdpp-suite-"));
  writeFileSync(
    join(tempDir, ".fleet-owner.json"),
    JSON.stringify({ disposable: true, tim_driven: false }),
  );
  const declarationPath = join(tempDir, "spotify.json");
  const declarationText = JSON.stringify(DECLARATION);
  writeFileSync(declarationPath, declarationText);

  const config = ServerConfigSchema.parse({
    tunnel: { enabled: false },
    pdpp: {
      enabled: true,
      declarationPaths: [declarationPath],
      methods: [{ method_id: "spotify", declaration_path: declarationPath }],
      clients: [{ clientId: CLIENT_ID, redirectUris: [REDIRECT] }],
    },
  });
  const ctx: ServerContext = await createUnswitchedServer(config, {
    serverDir: tempDir,
    dataDir: join(tempDir, "data"),
  });
  let bound: AddressInfo | undefined;
  const server: NodeServer = await listenHttpServer({
    fetch: ctx.app.fetch,
    port: 0,
    hostname: "127.0.0.1",
    onListening: (info) => {
      bound = info;
    },
  });
  const baseUrl = `http://127.0.0.1:${bound!.port}`;

  const subject = (await recoverServerOwner(TEST_KEY_SIGNATURE)).toLowerCase();
  const owner = await registerTestConnection(
    ctx.app,
    ctx.devToken,
    subject,
    SOURCE_ID,
  );
  const ownerAuth = { authorization: `Bearer ${owner}` };

  async function seed(): Promise<void> {
    for (const [stream, rows] of Object.entries(SEED)) {
      const response = await fetch(
        `${baseUrl}/v1/streams/${stream}/records/ingest?method=spotify&binding_generation=1`,
        {
          method: "POST",
          headers: { ...ownerAuth, "content-type": "application/json" },
          body: JSON.stringify(
            rows.map((data) => ({
              instance: `spotify:${subject}`,
              key: data.id,
              data,
              emitted_at: SYNTHETIC_TIME,
            })),
          ),
        },
      );
      if (response.status !== 200) {
        throw new PreconditionFailed(
          `seed of ${stream} was refused: HTTP ${response.status}`,
        );
      }
    }
  }

  function authorizationDetail(wanted: GrantRequest): Record<string, unknown> {
    return {
      type: DATA_ACCESS,
      source: { id: SOURCE_ID },
      purpose_code: wanted.purposeCode ?? DEFAULT_PURPOSE,
      access_mode: wanted.accessMode ?? "continuous",
      ...(wanted.retention && {
        retention: {
          max_duration: wanted.retention.maxDuration,
          on_expiry: wanted.retention.onExpiry,
        },
      }),
      ...(wanted.clientClaims && { client_claims: wanted.clientClaims }),
      streams: wanted.streams.map((stream, index) => ({
        name: stream.name,
        fields: stream.fields,
        ...(index === 0 &&
          wanted.timeConstraint && {
            time_range: {
              ...(wanted.timeConstraint.from && {
                since: wanted.timeConstraint.from,
              }),
              ...(wanted.timeConstraint.to && {
                until: wanted.timeConstraint.to,
              }),
            },
          }),
      })),
    };
  }

  async function step(
    label: string,
    response: Response,
  ): Promise<Record<string, unknown>> {
    const text = await response.text();
    if (!response.ok) {
      throw new PreconditionFailed(
        `${label} answered HTTP ${response.status} for this grant shape`,
      );
    }
    return JSON.parse(text) as Record<string, unknown>;
  }

  async function issueGrant(wanted: GrantRequest) {
    // Views are not declared by this server's fixture; leave those cases skipped.
    if (wanted.streams.some((stream) => stream.view !== undefined)) {
      return null;
    }
    const verifier = randomBytes(32).toString("base64url");
    const authorized = await step(
      "authorize",
      await fetch(`${baseUrl}/pdpp/v1/authorize`, {
        method: "POST",
        headers: { ...ownerAuth, "content-type": "application/json" },
        body: JSON.stringify({
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT,
          code_challenge: computeS256Challenge(verifier),
          code_challenge_method: "S256",
          client_display: { name: "pdpp-conformance-suite" },
          authorization_details: [authorizationDetail(wanted)],
        }),
      }),
    );
    const sessionId = String(authorized.session_id);
    const review = (await step(
      "review",
      await fetch(`${baseUrl}/pdpp/v1/authorize/${sessionId}/review`, {
        headers: ownerAuth,
      }),
    )) as { review?: { review_digest?: string } };
    const approval = (await step(
      "approve",
      await fetch(`${baseUrl}/pdpp/v1/authorize/${sessionId}/approve`, {
        method: "POST",
        headers: { ...ownerAuth, "content-type": "application/json" },
        body: JSON.stringify({ review_digest: review.review?.review_digest }),
      }),
    )) as { redirect_uri: string; grant_id: string };
    const code = new URL(approval.redirect_uri).searchParams.get("code");
    if (!code) {
      throw new PreconditionFailed("approval returned no authorization code");
    }
    const tokenResponse = await fetch(`${baseUrl}/pdpp/v1/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT,
        code_verifier: verifier,
      }).toString(),
    });
    const body = (await step("token", tokenResponse)) as {
      access_token: string;
      grant?: unknown;
    };
    return {
      grantId: approval.grant_id,
      accessToken: body.access_token,
      streams: wanted.streams.map(({ name, fields }) => ({ name, fields })),
      tokenResponseBody: body,
      ...(body.grant === undefined ? {} : { rawGrant: body.grant }),
    };
  }

  const streams = [
    {
      name: "top_artists",
      fields: ["id", "name", "genres", "source_created_at"],
      primaryKey: ["id"],
      consentTimeField: "source_created_at",
      consentTimeFieldFormat: "date-time" as const,
      semantics: "mutable_state" as const,
      recordCount: SEED.top_artists.length,
    },
    {
      name: "plays",
      fields: ["id", "track", "played_at"],
      primaryKey: ["id"],
      semantics: "append_only" as const,
      recordCount: SEED.plays.length,
    },
  ];

  const roles = ["resource-server", "authorization-server"] as const;
  const capabilities = {
    blobs: false,
    incrementalSync: true,
    ownerTokens: true,
    refreshTokens: false,
    selfExport: true,
    separatedDeployment: false,
    singleUseGrants: true,
    views: false,
  };
  const fixtureManifest = JSON.stringify({
    adapter: "vana-suite-adapter.harness.ts",
    adapter_source_sha256: sha256(
      readFileSync(fileURLToPath(import.meta.url), "utf8"),
    ),
    declaration_sha256: sha256(declarationText),
    seed_sha256: sha256(JSON.stringify(SEED)),
    roles,
    capabilities,
    streams: streams.map(({ name, recordCount }) => ({ name, recordCount })),
  });

  if (process.env.PDPP_ADAPTER_MANIFEST_PATH) {
    writeFileSync(process.env.PDPP_ADAPTER_MANIFEST_PATH, fixtureManifest);
  }

  return {
    targetId: "personal-server-ts-loopback",
    targetVersion: process.env.PDPP_TARGET_REVISION ?? "unpinned",
    baseUrl,
    roles,
    capabilities,
    reviewIdentity: process.env.PDPP_TARGET_DEPLOYMENT_SHA256
      ? {
          deploymentSha256: process.env.PDPP_TARGET_DEPLOYMENT_SHA256,
          adapterFixtureSha256: sha256(fixtureManifest),
        }
      : undefined,
    fixtureManifest,
    async setup() {
      await seed();
      return { streams };
    },
    async teardown() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await ctx.cleanup();
      rmSync(tempDir, { recursive: true, force: true });
    },
    issueGrant,
    async revokeGrant(grantId: string) {
      const response = await fetch(`${baseUrl}/pdpp/v1/revoke`, {
        method: "POST",
        headers: {
          ...ownerAuth,
          "content-type": "application/x-www-form-urlencoded",
        },
        // `disposition` is required by locked Core's revocation; older servers ignore it.
        body: new URLSearchParams({
          grant_id: grantId,
          disposition: "keep",
        }).toString(),
      });
      if (!response.ok) {
        throw new PreconditionFailed(`revoke answered HTTP ${response.status}`);
      }
    },
    async ownerToken() {
      return owner;
    },
    /** This server's introspection route takes the owner bearer, not RS client credentials. */
    coLocatedIntrospect(accessToken: string) {
      return request(baseUrl, "/pdpp/v1/introspect", {
        method: "POST",
        token: owner,
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token: accessToken }).toString(),
      });
    },
  };
}
