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
 *
 * Hooks supplied, and where each reads from:
 * - `issueGrant`, `stageApproval`, `reviewedStreams`: the ordinary authorize,
 *   review, approve and token routes. The review is the server's own, passed
 *   through; no grant is rebuilt from the request.
 * - `submitSelection`, `submitRetentionSelection`: the authorization endpoint,
 *   approving nothing.
 * - `selectionFixture`: the declaration the suite documents, configured as a
 *   second source with its own owner connection. `submit` posts details
 *   verbatim. `choose` and `approve` use the owner review and approve routes
 *   with the owner's choices. A refusal the server gives on those owner routes
 *   is reported as the outcome, because this server returns it there and
 *   redirects the client only when an owner declines.
 * - `sparseProjectionFixture`, `expectedOwnerMetadata`: values seeded or
 *   declared by this file. The client's instance handle is read from the
 *   grant the server resolved.
 * - `submitDeclaration`, `submitDeclarationDocument`: the operator
 *   submission route, with a per-run credential.
 *
 * Not supplied (reported as skipped): the shared declaration the suite calls
 * public, lifecycle and separated deployments, blobs, multiple instances,
 * record-operator fixtures, and the grant artifact in the approval response.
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
        required: ["id"],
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

interface SelectionRequest {
  processingPermissions?: readonly string[];
  purposeCode?: string;
  purposeDescription?: string;
  selectionPreset?: string;
  streams?: readonly {
    name: string;
    fields?: readonly string[];
    view?: string;
  }[];
  timeRange?: { since?: string; until?: string };
}

interface SelectionOutcome {
  body: string;
  errorCode?: string;
  status: number;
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

/** The names the suite asks a disposable target to provision for selection cases. */
interface SelectionNames {
  readonly source: string;
  readonly revision: string;
  readonly stream: string;
  readonly optional: string;
  readonly dateTime: string;
  readonly floor: string;
  readonly minimum: string;
  readonly removable: string;
  readonly outside: string;
  readonly timeField: string;
  readonly instantField: string;
}

async function loadSuiteHelpers(): Promise<{
  PreconditionFailed: PreconditionFailedCtor;
  request: SuiteRequest;
  selectionNames: SelectionNames;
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
  const fixture = (await import(
    pathToFileURL(join(suite, "src/harness/selection-fixture.ts")).href
  )) as { SELECTION_FIXTURE: SelectionNames };
  return {
    PreconditionFailed: adapter.PreconditionFailed,
    request: http.request,
    selectionNames: fixture.SELECTION_FIXTURE,
  };
}

/**
 * The owner-independent declaration the suite documents for selection cases:
 * a main stream with one date consent field and a floor of `id`, an optional
 * stream with no consent field, and a date-time stream. The main stream gets
 * no records, so the fixture owner has exactly one eligible instance with none.
 */
function selectionDeclaration(names: SelectionNames) {
  const text = { type: "string" };
  const stream = (
    name: string,
    properties: Record<string, unknown>,
    consentTimeField?: string,
  ) => ({
    name,
    fields: Object.keys(properties),
    required_fields: [names.floor],
    ...(consentTimeField === undefined
      ? {}
      : { consent_time_field: consentTimeField }),
    schema: { properties, required: [names.floor] },
    selection: { fields: true },
    primary_key: [names.floor],
  });
  return {
    source_id: names.source,
    source_kind: "connector",
    version: names.revision,
    streams: [
      stream(
        names.stream,
        {
          [names.floor]: text,
          [names.minimum]: text,
          [names.removable]: text,
          [names.outside]: text,
          [names.timeField]: { type: "string", format: "date" },
        },
        names.timeField,
      ),
      stream(names.optional, { [names.floor]: text }),
      stream(
        names.dateTime,
        {
          [names.floor]: text,
          [names.minimum]: text,
          [names.instantField]: { type: "string", format: "date-time" },
        },
        names.instantField,
      ),
    ],
  };
}

/** Return the approved redirect and grant, or null for a refused revision. */
export async function readApprovalDecision(
  response: Response,
  PreconditionFailed: PreconditionFailedCtor,
): Promise<{ redirect_uri: string; grant_id: string } | null> {
  const body = await response.json().catch(() => null);
  if (response.status === 409 && body?.error === "stale_review") return null;
  if (!response.ok) {
    throw new PreconditionFailed(
      `approval answered HTTP ${response.status} without a stale-review decision`,
    );
  }
  if (
    typeof body?.redirect_uri !== "string" ||
    typeof body?.grant_id !== "string"
  ) {
    throw new PreconditionFailed(
      "approval omitted its redirect or grant identifier",
    );
  }
  return { redirect_uri: body.redirect_uri, grant_id: body.grant_id };
}

export default async function createVanaSuiteAdapter() {
  const { PreconditionFailed, request, selectionNames } =
    await loadSuiteHelpers();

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
  const selectionPath = join(tempDir, "selection.json");
  const selectionText = JSON.stringify(selectionDeclaration(selectionNames));
  writeFileSync(selectionPath, selectionText);

  // An operator credential for declaration submission, private to this run.
  const operatorToken = `pdpp-suite-operator-${randomBytes(24).toString("hex")}`;
  process.env.PS_ACCESS_TOKEN = operatorToken;

  const config = ServerConfigSchema.parse({
    tunnel: { enabled: false },
    pdpp: {
      enabled: true,
      declarationPaths: [declarationPath, selectionPath],
      methods: [
        { method_id: "spotify", declaration_path: declarationPath },
        { method_id: "selection", declaration_path: selectionPath },
      ],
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

  const subject = (ctx.serverOwner ?? "").toLowerCase();
  const owner = await registerTestConnection(
    ctx.app,
    ctx.devToken,
    subject,
    SOURCE_ID,
  );
  const ownerAuth = { authorization: `Bearer ${owner}` };
  // The selection fixture's source has its own owner connection and token.
  const selectionOwner = await registerTestConnection(
    ctx.app,
    ctx.devToken,
    subject,
    selectionNames.source,
  );
  const selectionAuth = { authorization: `Bearer ${selectionOwner}` };
  const reviewedBySession = new Map<
    string,
    { name: string; fields: string[] }[]
  >();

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

  /** A started authorization: the session, and the PKCE verifier only this client holds. */
  async function startAuthorization(details: Record<string, unknown>) {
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
          authorization_details: [details],
        }),
      }),
    );
    return { sessionId: String(authorized.session_id), verifier };
  }

  /** The server's own consent review for a started authorization, exactly as published. */
  async function reviewAuthorization(sessionId: string) {
    return (await step(
      "review",
      await fetch(`${baseUrl}/pdpp/v1/authorize/${sessionId}/review`, {
        headers: ownerAuth,
      }),
    )) as {
      review?: {
        data?: { streams?: { name?: string; fields?: string[] }[] };
        review_digest?: string;
      };
    };
  }

  function redeemCode(code: string, verifier: string): Promise<Response> {
    return fetch(`${baseUrl}/pdpp/v1/token`, {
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
  }

  /**
   * Approve a started authorization with the digest the owner reviewed, then
   * redeem the code. Only the server's stale-review decision establishes
   * that it refused the supplied revision.
   */
  async function approveAuthorization(
    wanted: GrantRequest,
    started: { sessionId: string; verifier: string },
    reviewDigest: string | undefined,
  ) {
    const approved = await fetch(
      `${baseUrl}/pdpp/v1/authorize/${started.sessionId}/approve`,
      {
        method: "POST",
        headers: { ...ownerAuth, "content-type": "application/json" },
        body: JSON.stringify({ review_digest: reviewDigest }),
      },
    );
    const approval = await readApprovalDecision(approved, PreconditionFailed);
    if (!approval) return null;
    const code = new URL(approval.redirect_uri).searchParams.get("code");
    if (!code) {
      throw new PreconditionFailed("approval returned no authorization code");
    }
    const tokenResponse = await redeemCode(code, started.verifier);
    const tokenResponseHeaders = Object.fromEntries(
      [...tokenResponse.headers].map(([name, value]) => [
        name.toLowerCase(),
        value,
      ]),
    );
    const body = (await step("token", tokenResponse)) as {
      access_token: string;
      grant?: unknown;
    };
    return {
      code,
      grant: {
        grantId: approval.grant_id,
        accessToken: body.access_token,
        streams: wanted.streams.map(({ name, fields }) => ({ name, fields })),
        tokenResponseBody: body,
        tokenResponseHeaders,
        ...(body.grant === undefined ? {} : { rawGrant: body.grant }),
      },
    };
  }

  async function issueGrant(wanted: GrantRequest) {
    // Views are not declared by this server's fixture; leave those cases skipped.
    if (wanted.streams.some((stream) => stream.view !== undefined)) {
      return null;
    }
    const started = await startAuthorization(authorizationDetail(wanted));
    const review = await reviewAuthorization(started.sessionId);
    const approved = await approveAuthorization(
      wanted,
      started,
      review.review?.review_digest,
    );
    if (!approved) {
      throw new PreconditionFailed(
        "approve answered a refusal for this grant shape",
      );
    }
    return approved.grant;
  }

  /**
   * Stage an authorization short of approval. The review is the server's own
   * published review, and the digest is the one it bound the reviewed terms to.
   */
  async function stageApproval(wanted: GrantRequest) {
    if (wanted.streams.some((stream) => stream.view !== undefined)) {
      return null;
    }
    const started = await startAuthorization(authorizationDetail(wanted));
    const review = await reviewAuthorization(started.sessionId);
    reviewedBySession.set(
      started.sessionId,
      (review.review?.data?.streams ?? []).flatMap((s) =>
        typeof s.name === "string"
          ? [{ name: s.name, fields: s.fields ?? [] }]
          : [],
      ),
    );
    let lastCode: { code: string; verifier: string } | null = null;
    return {
      handle: started.sessionId,
      approvalArtifact: () => Promise.resolve(review),
      reviewRevision: review.review?.review_digest,
      approve: async (revision?: string) => {
        const approved = await approveAuthorization(
          wanted,
          started,
          revision ?? review.review?.review_digest,
        );
        if (!approved) return null;
        lastCode = { code: approved.code, verifier: started.verifier };
        return approved.grant;
      },
      replayLastCode: async () => {
        if (!lastCode) return null;
        const replay = await redeemCode(lastCode.code, lastCode.verifier);
        const replayBody = (await replay.json().catch(() => null)) as {
          error?: string;
          access_token?: string;
        } | null;
        return {
          status: replay.status,
          ...(replayBody?.error === undefined
            ? {}
            : { errorCode: replayBody.error }),
          ...(typeof replayBody?.access_token === "string"
            ? { accessToken: replayBody.access_token }
            : {}),
        };
      },
    };
  }

  /**
   * The instance handle a client sees for a stream under this grant. A server
   * that hands clients its own handle for the ingested instance lists it in the
   * resolved grant's `instance_ids`; one that does not shows the instance the
   * owner ingest named. The handle is an opaque id the server assigns, so it is
   * read from the grant it resolved, not guessed.
   */
  async function clientInstanceHandle(
    grant: { accessToken: string },
    stream: string,
  ): Promise<string> {
    const introspected = await request(baseUrl, "/pdpp/v1/introspect", {
      method: "POST",
      token: owner,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: grant.accessToken }).toString(),
    });
    const details = (
      introspected as {
        json?: {
          authorization_details?: {
            grant?: { streams?: { name?: string; instance_ids?: string[] }[] };
          }[];
        };
      }
    ).json?.authorization_details;
    const handle = details
      ?.flatMap((detail) => detail.grant?.streams ?? [])
      .find((entry) => entry.name === stream)?.instance_ids?.[0];
    return handle ?? `spotify:${subject}`;
  }

  /** Offer one declaration document to the operator submission route and report the decision. */
  async function offerDeclaration(document: string) {
    const response = await fetch(`${baseUrl}/pdpp/declarations`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${operatorToken}`,
        "content-type": "application/json",
      },
      body: document,
    });
    const outcome = await outcomeOf(response);
    return {
      accepted: response.ok,
      status: response.status,
      body: outcome.body,
      ...(outcome.errorCode === undefined
        ? {}
        : { errorCode: outcome.errorCode }),
    };
  }

  /** Carry a selection request to the authorization endpoint and report the answer, approving nothing. */
  async function submitSelection(
    request: SelectionRequest,
    retention?: Record<string, unknown>,
  ): Promise<SelectionOutcome> {
    const detail = {
      type: DATA_ACCESS,
      source: { id: SOURCE_ID },
      purpose_code: request.purposeCode ?? DEFAULT_PURPOSE,
      ...(request.purposeDescription === undefined
        ? {}
        : { purpose_description: request.purposeDescription }),
      ...(request.processingPermissions === undefined
        ? {}
        : { processing_permissions: [...request.processingPermissions] }),
      access_mode: "continuous",
      ...(retention === undefined ? {} : { retention }),
      ...(request.selectionPreset === undefined
        ? {}
        : { selection_preset: request.selectionPreset }),
      ...(request.streams === undefined
        ? {}
        : {
            streams: request.streams.map((stream) => ({
              name: stream.name,
              ...(stream.fields === undefined
                ? {}
                : { fields: [...stream.fields] }),
              ...(stream.view === undefined ? {} : { view: stream.view }),
              ...(request.timeRange === undefined
                ? {}
                : { time_range: { ...request.timeRange } }),
            })),
          }),
    };
    const response = await fetch(`${baseUrl}/pdpp/v1/authorize`, {
      method: "POST",
      headers: { ...ownerAuth, "content-type": "application/json" },
      body: JSON.stringify({
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT,
        code_challenge: computeS256Challenge(
          randomBytes(32).toString("base64url"),
        ),
        code_challenge_method: "S256",
        client_display: { name: "pdpp-conformance-suite" },
        authorization_details: [detail],
      }),
    });
    const text = await response.text();
    let errorCode: string | undefined;
    try {
      const parsed = JSON.parse(text) as { error?: unknown };
      if (typeof parsed.error === "string") errorCode = parsed.error;
    } catch {
      // A non-JSON body carries no error code.
    }
    return {
      status: response.status,
      body: text,
      ...(errorCode === undefined ? {} : { errorCode }),
    };
  }

  type Json = Record<string, unknown>;
  const asObject = (value: unknown): Json | undefined =>
    typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Json)
      : undefined;

  /**
   * What the target answered to one request, as the suite's selection outcome.
   * A JSON body is parsed (the suite reads grant members from it); anything
   * else stays text.
   */
  async function outcomeOf(response: Response) {
    const text = await response.text();
    let body: unknown = text;
    let errorCode: string | undefined;
    try {
      body = JSON.parse(text) as unknown;
      const error = asObject(body)?.error;
      if (typeof error === "string") errorCode = error;
    } catch {
      // A non-JSON body carries no error code.
    }
    return {
      status: response.status,
      body,
      ...(errorCode === undefined ? {} : { errorCode }),
    };
  }

  /** The decision fields of the server's own review, copied as published. */
  function reviewTerms(review: Json | undefined) {
    const requester = asObject(review?.requester);
    const data = asObject(review?.data);
    const policy = asObject(review?.policy);
    const text = (value: unknown) =>
      typeof value === "string" ? value : undefined;
    return {
      ...(text(requester?.client_id) === undefined
        ? {}
        : { clientId: text(requester?.client_id) }),
      ...(text(requester?.display_name) === undefined
        ? {}
        : { requesterLabel: text(requester?.display_name) }),
      ...(text(policy?.purpose_code) === undefined
        ? {}
        : { purposeCode: text(policy?.purpose_code) }),
      ...(text(policy?.purpose_description) === undefined
        ? {}
        : { purposeDescription: text(policy?.purpose_description) }),
      ...(policy?.retention === undefined
        ? {}
        : { retention: policy.retention }),
      ...(data?.streams === undefined ? {} : { streams: data.streams }),
      ...(text(data?.expires_at) === undefined
        ? {}
        : { expiresAt: text(data?.expires_at) }),
    };
  }

  interface OwnerChoice {
    proposedCondition?: string;
    proposedRetention?: { max_duration: string; on_expiry: string };
    streams: readonly {
      name: string;
      fields?: readonly string[];
      timeRange?: { since: string; until?: string };
    }[];
  }

  /** Redeem an authorization code at the token endpoint and report the client's result. */
  async function redeemOutcome(code: string, verifier: string) {
    return outcomeOf(await redeemCode(code, verifier));
  }

  /**
   * One ordinary owner interaction over a started authorization: review with
   * the owner's choices, then approve exactly that review. Whatever the owner
   * routes answer is what is reported; nothing is corrected on the way.
   */
  function ownerInteraction(
    started: { sessionId: string; verifier: string },
    requested: readonly { name?: unknown; necessity?: unknown }[],
  ) {
    return async (choice: OwnerChoice) => {
      if (choice.proposedCondition !== undefined) return null;
      const kept = new Map(choice.streams.map((entry) => [entry.name, entry]));
      const query = new URLSearchParams();
      const ownerChoices: {
        declined_streams: string[];
        approved_streams: string[];
        fields: Record<string, string[]>;
        time_ranges: Record<string, { since?: string; until?: string }>;
      } = {
        declined_streams: [],
        approved_streams: [],
        fields: {},
        time_ranges: {},
      };
      for (const entry of requested) {
        const name = String(entry.name);
        const keep = kept.get(name);
        if (!keep) {
          query.append(`decline[${name}]`, "true");
          ownerChoices.declined_streams.push(name);
          continue;
        }
        if (entry.necessity !== "required") {
          query.append(`approve[${name}]`, "true");
          ownerChoices.approved_streams.push(name);
        }
        for (const field of keep.fields ?? []) {
          query.append(`field[${name}]`, field);
        }
        if (keep.fields) ownerChoices.fields[name] = [...keep.fields];
        if (keep.timeRange) {
          query.append(`since[${name}]`, keep.timeRange.since);
          if (keep.timeRange.until) {
            query.append(`until[${name}]`, keep.timeRange.until);
          }
          ownerChoices.time_ranges[name] = { ...keep.timeRange };
        }
      }
      const conditions = choice.proposedRetention;
      if (conditions) {
        query.append("retention_max_duration", conditions.max_duration);
        query.append("retention_on_expiry", conditions.on_expiry);
      }
      const reviewed = await fetch(
        `${baseUrl}/pdpp/v1/authorize/${started.sessionId}/review?${query}`,
        { headers: selectionAuth },
      );
      if (!reviewed.ok)
        return { refusal: { outcome: await outcomeOf(reviewed) } };
      const reviewBody = (await reviewed.json()) as Json;
      const review = asObject(reviewBody.review);
      return {
        review: {
          shown: reviewTerms(review),
          approve: async () => {
            const approved = await fetch(
              `${baseUrl}/pdpp/v1/authorize/${started.sessionId}/approve`,
              {
                method: "POST",
                headers: {
                  ...selectionAuth,
                  "content-type": "application/json",
                },
                body: JSON.stringify({
                  review_digest: review?.review_digest,
                  owner_choices: ownerChoices,
                  ...(conditions
                    ? {
                        owner_conditions: {
                          retention: {
                            max_duration: conditions.max_duration,
                            on_expiry: conditions.on_expiry,
                          },
                        },
                      }
                    : {}),
                }),
              },
            );
            if (!approved.ok) return { outcome: await outcomeOf(approved) };
            const result = (await approved.json()) as { redirect_uri: string };
            const code = new URL(result.redirect_uri).searchParams.get("code");
            if (!code) return null;
            return { outcome: await redeemOutcome(code, started.verifier) };
          },
        },
      };
    };
  }

  /**
   * Submit authorization details to the selection fixture's source, verbatim,
   * in a fresh transaction. An owner interaction exists only when the
   * authorization endpoint accepted the request.
   */
  async function submitFixtureDetails(
    details: readonly unknown[],
    options?: { readonly clientDisplay: Readonly<Record<string, string>> },
  ) {
    const verifier = randomBytes(32).toString("base64url");
    const response = await fetch(`${baseUrl}/pdpp/v1/authorize`, {
      method: "POST",
      headers: { ...selectionAuth, "content-type": "application/json" },
      body: JSON.stringify({
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT,
        code_challenge: computeS256Challenge(verifier),
        code_challenge_method: "S256",
        client_display: options?.clientDisplay ?? {
          name: "pdpp-conformance-suite",
        },
        authorization_details: details,
      }),
    });
    const outcome = await outcomeOf(response);
    if (response.status !== 201) return { outcome };
    const sessionId = String(asObject(outcome.body)?.session_id);
    const requested = (asObject(details[0])?.streams ?? []) as {
      name?: unknown;
      necessity?: unknown;
    }[];
    return {
      outcome,
      choose: ownerInteraction({ sessionId, verifier }, requested),
    };
  }

  /**
   * The main stream's instance handle as this client receives it. A server
   * that gives each client its own handle shows it only in an issued grant, so
   * one ordinary grant is issued and then revoked; the handle is read from the
   * grant the server resolved. A server whose grants carry no handle list
   * falls back to the instance its own review showed the owner.
   */
  async function fixtureInstanceHandle(): Promise<string | null> {
    const attempt = await submitFixtureDetails([
      {
        type: DATA_ACCESS,
        source: { id: selectionNames.source },
        purpose_code: DEFAULT_PURPOSE,
        access_mode: "continuous",
        streams: [
          { name: selectionNames.stream, fields: [selectionNames.floor] },
        ],
      },
    ]);
    const reviewed = await attempt.choose?.({
      streams: [{ name: selectionNames.stream }],
    });
    if (!reviewed || !("review" in reviewed)) return null;
    const shown = asObject(
      (reviewed.review.shown.streams as unknown[] | undefined)?.[0],
    );
    const stored = (shown?.instance_ids as string[] | undefined)?.[0];
    const decision = await reviewed.review.approve();
    const body = decision ? asObject(decision.outcome.body) : undefined;
    const grant = asObject(
      asObject((body?.authorization_details as unknown[] | undefined)?.[0])
        ?.grant,
    );
    const handle = (
      asObject((grant?.streams as unknown[] | undefined)?.[0])?.instance_ids as
        string[] | undefined
    )?.[0];
    if (typeof body?.grant_id === "string") {
      await fetch(`${baseUrl}/pdpp/v1/revoke`, {
        method: "POST",
        headers: {
          ...selectionAuth,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_id: body.grant_id,
          disposition: "keep",
        }).toString(),
      });
    }
    return handle ?? stored ?? null;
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
      // What the declaration above says, not what the metadata route answers.
      expectedOwnerMetadata: {
        schemaFieldTypes: {
          id: "string",
          name: "string",
          genres: "array",
          source_created_at: "string",
        },
        schemaFieldItemTypes: { genres: "string" },
        schemaRequired: ["id"],
      },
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
    selection_declaration_sha256: sha256(selectionText),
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
    // The AS endpoints live under this path of the same listener.
    authorizationServerUrl: `${baseUrl}/pdpp/v1`,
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
    stageApproval,
    async selectionFixture() {
      const instanceId = await fixtureInstanceHandle();
      if (instanceId === null) return null;
      return {
        clientId: CLIENT_ID,
        instanceId,
        submit: submitFixtureDetails,
      };
    },
    /**
     * One real grant over three fields and the record the owner ingest seeded
     * (`SEED`), so expected data comes from the seed and the declaration, not
     * from any read. The floor is the declaration's `required_fields`.
     */
    async sparseProjectionFixture() {
      const [seeded] = SEED.top_artists;
      const grant = await issueGrant({
        streams: [{ name: "top_artists", fields: ["id", "name", "genres"] }],
      });
      if (!seeded || !grant) return null;
      return {
        grant,
        stream: "top_artists",
        record: {
          id: seeded.id,
          instanceId: await clientInstanceHandle(grant, "top_artists"),
          data: seeded,
        },
        requestedField: "name",
        omittedField: "genres",
        requiredFields: ["id"],
      };
    },
    /**
     * Offer a declaration to the operator submission route. The document is
     * this server's own declaration shape: names, fields, keys and schema as
     * offered; a missing primary key defaults to `id`, the one this server
     * requires of every stream.
     */
    submitDeclaration(declaration: {
      declarationVersion: string;
      selectionPresets?: readonly {
        name: string;
        streams: readonly string[];
      }[];
      source: { kind: string; id: string };
      streams: readonly {
        consentTimeField?: string;
        cursorField?: string;
        fields: readonly string[];
        name: string;
        primaryKey?: readonly string[];
        schema?: unknown;
      }[];
    }) {
      return offerDeclaration(
        JSON.stringify({
          source_id: declaration.source.id,
          source_kind: declaration.source.kind,
          version: declaration.declarationVersion,
          streams: declaration.streams.map((stream) => ({
            name: stream.name,
            fields: [...stream.fields],
            required_fields: [],
            primary_key: stream.primaryKey ? [...stream.primaryKey] : ["id"],
            ...(stream.cursorField === undefined
              ? {}
              : { cursor_field: stream.cursorField }),
            ...(stream.consentTimeField === undefined
              ? {}
              : { consent_time_field: stream.consentTimeField }),
            ...(stream.schema === undefined ? {} : { schema: stream.schema }),
          })),
          ...(declaration.selectionPresets === undefined
            ? {}
            : {
                selection_presets: declaration.selectionPresets.map(
                  (preset) => ({
                    name: preset.name,
                    streams: preset.streams.map((name) => ({
                      name,
                      fields: ["id"],
                    })),
                  }),
                ),
              }),
        }),
      );
    },
    /**
     * Offer the exact document. A refusal for authority (a source this server
     * holds no data for) is not a validity decision, so it reports nothing.
     */
    async submitDeclarationDocument(document: Record<string, unknown>) {
      const outcome = await offerDeclaration(JSON.stringify(document));
      return outcome.errorCode === "untrusted_source" ? null : outcome;
    },
    reviewedStreams(handle: string) {
      return Promise.resolve(reviewedBySession.get(handle) ?? null);
    },
    submitSelection(request: SelectionRequest) {
      return submitSelection(request);
    },
    submitRetentionSelection(request: SelectionRequest, maxDuration: unknown) {
      return submitSelection(request, {
        max_duration: maxDuration,
        on_expiry: "delete",
      });
    },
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
