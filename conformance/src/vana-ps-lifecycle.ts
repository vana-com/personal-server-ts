// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Lifecycle fixtures use a launcher-owned test process, not the main target.
//
// Two suite members open a disposable deployment whose clock the suite drives:
//
//   - `lifecycleDeployment.open(time)` opens it at 2026-07-01T00:00Z and then moves it forward by hours and days.
//   - `tokens.openOwnerLifecycle()` opens one with a controllable test clock and the owner's history read back
//     through the suite's own JSON projection.
//
// The launcher advertises a second boot file only when the assessed Personal Server has a code-only clock.
// The routes the server does serve for these operations are bound where a case can reach them without a clock:
// the revocation endpoints in the tokens family and the owner routes in the selection fixture. The owner routes
// (`/pdpp/v1/grants`, `/owner/grants/affected`, `/owner/grants/end`, `/owner/grants/erasure`,
// `/owner/decommission`, `/owner/lifecycle/*`) answer in the product's own wire shape; the suite's
// `ownerHistory` is a different JSON projection and the contract forbids rebuilding it from another reply.

import { createHash } from "node:crypto";
import type {
  CapturedRequest,
  LifecycleDeployment,
  LifecycleOwnerView,
  OwnerLifecycleFixture,
  PdppResponse,
} from "@pdpp/conformance-suite";
import { pdppRequest, ProductAnswer, requestCore, stop } from "@pdpp/conformance-suite";
import { VanaPsAdapter, type VanaPsConfig } from "./vana-ps-adapter.ts";
import { launchVanaClockProcess, type VanaClockProcess } from "./vana-ps-clock-process.ts";
import { classifyLifecycleRequest } from "./vana-ps-lifecycle-hold.ts";
import { grantLifetimeBoot } from "./vana-ps-lifetime-boot.ts";
import { withRecipientRecords } from "./vana-ps-recipient-read.ts";
import { vanaClientRoster, vanaLifecycleReads } from "./vana-ps-lifecycle-reads.ts";
import { withOwnerHistory as attachOwnerHistory } from "./vana-ps-owner-history-reports.ts";
import { stageSingleUseCode, storeSnapshotMembers } from "./vana-ps-store-restore-hook.ts";
import { wireTraceFor } from "./vana-ps-wire-trace.ts";

/**
 * The product commit whose lines the declarations below cite (conformance/suite.env:10, PERSONAL_SERVER_COMMIT). The
 * launcher exports PDPP_VANA_PRODUCT_COMMIT (scripts/vana-target.sh) only when the tree it built is exactly the
 * requested ref; a declaration that cites lines at this commit applies to no other build.
 */
export const ASSESSED_PRODUCT_COMMIT = "fe4271e1a44edadb50b884a32acab82abb21f056";

const CLOCK =
  "A separate, launcher-built Personal Server with a code-only clock. The current launch did not supply the disposable clock boot.";

/**
 * Departure pending: members of the suite's lifecycle fixture this launch leaves unsupplied, because each
 * needs a hook the product does not have (a fault or hold at a chosen moment, a white-box read of internal
 * state) or a step its ordinary routes cannot take. The kit adds no such hook; the tests that need one wait.
 *   restoreAuthoritativeHistory                            puts back history the server itself discarded
 *   loseHistory                                            destroying the authorization history on purpose
 *   stageIssuance                                          a second unredeemed exchange for an already-issued
 *                                                          grant: the one code of a grant is redeemed when it is issued
 *   securityRevoke                                         no owner route ends a grant for security
 *   compactLifecycleHistory                                no way to compact the history (restartFromDurableHistory and
 *                                                          freezeLifecycleReplica are supplied below, as launcher steps)
 *   crashAfterRetainingRevocation, failNextTerminalEvidenceWrite, failNextChildWrite
 *                                                          fault injection at a chosen write
 *   issuePackage                                           a multi-grant package credential (not offered)
 * Supplied: restartFromDurableHistory, the launcher's stop and start of the disposable server on its state directory.
 * Supplied (operator controls): captureMain and restoreMain (the launcher stops the server, copies or puts back its
 * own store file, and starts it) and stageSingleUseCode (an ordinary authorize and owner approval). The credential
 * storage evidence (capturedLifecycleDuties) is not supplied: a separate throwaway server's store cannot be tied to the
 * assessed build and configuration, so 7-1718-0 stays not run.
 * What that restart is evidence of: a CLEAN stop. The boot's SIGTERM handler closes the listener and then runs the
 * product's own cleanup (conformance/scripts/vana-target.sh, the clock boot's `stop`), so the store is closed in an
 * orderly way before the new process opens it. The observation is clean-reopen continuity: acknowledged state is
 * still there after a clean close and reopen. It is NOT evidence that a terminal event was recorded durably BEFORE it
 * was acknowledged (Core 1816, records 7.23-3 and 7.18-1): that ordering needs an interruption between the write and
 * the acknowledgement, or an unclean stop, and the kit supplies no crash or fault hook. Durable-before-acknowledgement
 * therefore stays unverified (not run), because the controls that would establish it stay unsupplied:
 * crashAfterRetainingRevocation, failNextTerminalEvidenceWrite, failNextChildWrite and
 * observeChildWriteInterruption. The suite's report rolls a record up from ALL the cases the matrix names for it
 * (report/requirements.ts rollUpClauseResult: a not-run case leaves the record not-run), and each of those cases is
 * not-run here, so the clean reopen alone cannot make 7.23-3 or 7.18-1 pass. The matrix names the reopen case among
 * the cases of both records (requirements/matrix.ts, 7.18-1 and 7.23-3); that mapping is the suite's, and a later run
 * that supplies a fault control must not read the reopen case as the ordering finding.
 * Vana action (a product route the server lacks): owner history readback (no route returns the stored instruction
 * or report ledger in the suite's projection), security ending, request-time grant and token lifetimes, a
 * confidential client, and a second owner in one deployment. A read names no grant or client; the members in
 * vana-ps-lifecycle-reads.ts take both from the server's own introspection of the token.
 */

/** The fixed-clock fixture is never borrowed from the main server. */
export function vanaLifecycleDeployment(
  open?: LifecycleDeployment["open"],
  productCommit: string | undefined = process.env.PDPP_VANA_PRODUCT_COMMIT,
): LifecycleDeployment {
  return {
    adapterId: "vana-personal-server",
    operationSurfaces: [
      "POST /pdpp/v1/grant-lifecycle",
      "POST /pdpp/v1/token/revoke",
      "POST /pdpp/v1/revoke",
      "POST /pdpp/v1/owner/grants/end",
      "POST /pdpp/v1/owner/grants/erasure",
      "POST /pdpp/v1/owner/lifecycle/disable-tokens",
      "POST /pdpp/v1/owner/lifecycle/reestablish",
    ],
    // The one store the authorization server keeps its grants, tokens and lifecycle history in.
    storageSurfaces: ["authorization history store (pdpp-auth.db)"],
    capabilities: {
      // The token endpoint serves the authorization-code and refresh grants only (grant_types_supported, and any other
      // grant_type is refused unsupported_grant_type: packages/core/src/pdpp-http/pdpp-auth.ts:500, 1850). Device flow
      // belongs to the control-plane path in server/src/routes/oauth-token.ts, not to the owner's grants.
      "device-code": {
        supported: false,
        source: "packages/core/src/pdpp-http/pdpp-auth.ts:500,1850: the PDPP token endpoint advertises authorization_code and refresh_token only and refuses any other grant_type",
      },
      // Tokens are minted only when an authorization code is redeemed or a refresh token is exchanged; no route delivers
      // a minted token a second time.
      "token-redelivery": {
        supported: false,
        source: "packages/core/src/pdpp-http/pdpp-auth.ts:1761-1851: the token endpoint has no re-delivery branch; a token is minted only on code redemption or refresh",
      },
      // The resource server resolves a token in the same process, and even a replica resolves it with no positive cache
      // (packages/server/src/pdpp/replica-authorization.ts:175), so there is no cached introspection result to age.
      "introspection-cache": {
        supported: false,
        source: "packages/server/src/pdpp/replica-authorization.ts:175: read authority has no positive cache; the co-located RS calls resolveToken directly",
      },
      // Declared only for the assessed build. The claim is narrow: at the assessed product commit, the authorization
      // endpoint takes exactly one authorization detail and a token binds one grant, so the authorization-code and
      // refresh issuance paths the kit exercises build no multi-grant package. It is not a claim about every
      // possible package acquisition path. The suite reads it only as "do not run the package cases" (not run, never
      // not applicable). Lines are those of the assessed product pin (conformance/suite.env:10), not of this branch,
      // and the declaration is absent unless the launcher reports that exact commit for this run.
      ...(productCommit === ASSESSED_PRODUCT_COMMIT && {
        packages: {
          supported: false,
          source: `personal-server-ts at ${ASSESSED_PRODUCT_COMMIT.slice(0, 9)} (the launcher-reported commit of this run; conformance/suite.env:10), scope: the authorization-code and refresh issuance paths only: packages/core/src/pdpp-http/pdpp-auth.ts:954-963: the conditional \`!Array.isArray(details) || details.length !== 1\` refuses any authorization_details array that is not exactly one entry (400 invalid_authorization_details); packages/core/src/pdpp/tokens.ts:339-345: issueAccessToken binds the token to the single grant.grant_id, and tokens.ts:383-387: the token result carries that one grant in authorization_details; conformance/vana-personal-server.target.json:207: multi-grant-credentials answered false (explicit). Other package acquisition paths are not covered by this declaration.`,
        },
      }),
      "signed-blobs": {
        supported: false,
        source: "conformance/vana-personal-server.target.json: PICS item signed-blob-redirect answered false (explicit)",
      },
    },
    failureDomains: ["Personal Server process", "authorization history store (pdpp-auth.db)"],
    open: open ?? (() => {
      throw stop.control("lifecycleDeployment.open.advanceTo", CLOCK);
    }),
  };
}

/** `tokens.openOwnerLifecycle`: refuses with the missing member named. */
export function openVanaOwnerLifecycle(): never {
  throw stop.control(
    "tokens.openOwnerLifecycle.ownerHistory",
    `${CLOCK} It also serves no owner-history readback in the suite's projection: its owner routes answer in the product's own wire shape, and it has no route for a security ending or for the stored instruction history.`
  );
}

function object(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? value as Record<string, unknown> : {};
}

function list(value: unknown): readonly Record<string, unknown>[] {
  return Array.isArray(value) ? value.map(object) : [];
}

const FORM = { "content-type": "application/x-www-form-urlencoded" } as const;
const JSON_BODY = { "content-type": "application/json" } as const;

/** The same fixed PKCE pair the adapter uses, so a failed run replays exactly. It authorizes nothing beyond the throwaway server. */
const PKCE_VERIFIER = "pdpp-conformance-verifier-0000000000000000000000000000";
const PKCE_CHALLENGE = createHash("sha256").update(PKCE_VERIFIER).digest("base64url");

const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
/** The recovery detail's type (Core, grant lifecycle recovery; packages/core/src/pdpp/lifecycle.ts). */
const LIFECYCLE_RECOVERY_TYPE = "https://pdpp.dev/grant-lifecycle";
const DEFAULT_PURPOSE = "https://pdpp.dev/purpose/personal_analytics";

/** The owner's own reply when the server does not serve a review route; the suite decides what that means. */
function answered(member: string, response: PdppResponse): PdppResponse {
  if (response.status === 200) return response;
  throw new ProductAnswer(member, {
    status: response.status,
    body: response.json,
    headers: response.headers,
    request: { method: response.evidence.request.method, url: response.evidence.request.url },
  });
}

const ms = (value: unknown): number | undefined => {
  const time = typeof value === "string" ? Date.parse(value) : Number.NaN;
  return Number.isFinite(time) ? time : undefined;
};

type RetainedUntil = { readonly kind?: unknown; readonly value?: unknown };

/** The `retained_until` string the owner reported: a date, `event:<text>` or `unknown`. */
function retainedUntilText(value: unknown): string | undefined {
  const { kind, value: text } = object(value) as RetainedUntil;
  if (kind === "unknown") return "unknown";
  if (kind === "event" && typeof text === "string") return `event:${text}`;
  return kind === "date" && typeof text === "string" ? text : undefined;
}

const ERASURE_STAGES = {
  requested: "recorded",
  sent: "sent",
  receipt_reported: "receipt-reported",
  exception_reported: "retained",
  completion_reported: "completed",
} as const;

/** No caller-supplied origin, primary credentials or main-server state enters the fixture. */
function fixtureFor(process: VanaClockProcess, config: VanaPsConfig & { readonly otherClientId?: string }, withOwnerHistory = false): OwnerLifecycleFixture {
  const stream = config.streams[0];
  if (!stream) throw stop.fixture("disposable-lifecycle-source", "A declared synthetic stream for the separate Personal Server");
  const adapterFor = (clientId: string) => new VanaPsAdapter({
    baseUrl: process.baseUrl,
    clientId,
    // Read at each use: a restart gives the server a new boot credential.
    get ownerBootstrapToken() { return process.ownerBootstrapToken; },
    redirectUri: process.redirectUri,
    sourceId: process.sourceId,
    capabilities: config.capabilities,
    roles: config.roles,
    streams: [stream],
    targetId: config.targetId,
    targetVersion: config.targetVersion,
    ...(config.purposeCode && { purposeCode: config.purposeCode }),
  });
  const adapter = adapterFor(process.clientId);
  // The second ordinary client the launcher registers on this server, if the target names one.
  const roster = vanaClientRoster(process.clientId, config.otherClientId);
  const lifetimes = grantLifetimeBoot(process);

  const ownerPost = async (path: string, body: Readonly<Record<string, unknown>>) => {
    const owner = await adapter.ownerToken();
    if (!owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
    return await pdppRequest(process.baseUrl, path, {
      method: "POST",
      token: owner,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  };

  const ownerGet = async (path: string) => {
    const owner = await adapter.ownerToken();
    if (!owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
    return await pdppRequest(process.baseUrl, path, { token: owner });
  };

  const detail = {
    type: DATA_ACCESS_TYPE,
    source: { id: process.sourceId },
    purpose_code: config.purposeCode ?? DEFAULT_PURPOSE,
    access_mode: "continuous",
    streams: [{ name: stream.name, fields: [...stream.fields] }],
  } as const;

  // A fixture names its parties by label ("fixture-a"). This server holds one client and one owner, so the first
  // label of each kind is that one party; a second, different label is a party the server cannot provide.
  const labels = { client: new Set<string>(), owner: new Set<string>() };
  const bindLabel = (kind: "client" | "owner", label: string | undefined) => {
    if (label === undefined || (kind === "client" && label === process.clientId)) return;
    labels[kind].add(label);
    if (labels[kind].size > 1)
      throw stop.control("lifecycleDeployment.issue.identity", `A second separately provisioned ${kind} in this fixture`);
  };

  const sameClient = (member: string, clientId: string) => {
    if (clientId !== process.clientId)
      throw stop.control(member, "A separately provisioned client in this fixture");
  };

  /**
   * The owner's ordinary authorization request, carried as far as the server takes it: authorize, review,
   * approve, exchange the code. A refusal at any step is the answer returned, unchanged.
   */
  const authorize = async (details: readonly Readonly<Record<string, unknown>>[]) => {
    const owner = await adapter.ownerToken();
    if (!owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
    const answer = (response: PdppResponse): {
      readonly status: number;
      readonly body: unknown;
      readonly request?: CapturedRequest;
    } => ({ status: response.status, body: response.json, request: response.evidence.request });

    const opened = await pdppRequest(process.baseUrl, "/pdpp/v1/authorize", {
      method: "POST",
      token: owner,
      headers: JSON_BODY,
      body: JSON.stringify({
        client_id: process.clientId,
        redirect_uri: process.redirectUri,
        code_challenge: PKCE_CHALLENGE,
        code_challenge_method: "S256",
        client_display: { name: "pdpp-conformance-suite" },
        authorization_details: details,
      }),
    });
    const sessionId = object(opened.json).session_id;
    if (opened.status !== 201 || typeof sessionId !== "string") return answer(opened);
    const session = encodeURIComponent(sessionId);

    const reviewed = await pdppRequest(process.baseUrl, `/pdpp/v1/authorize/${session}/review`, { token: owner });
    if (reviewed.status !== 200) return answer(reviewed);
    const review = object(reviewed.json);
    const digest = object(review.review ?? review.recovery).review_digest;

    const approved = await pdppRequest(process.baseUrl, `/pdpp/v1/authorize/${session}/approve`, {
      method: "POST",
      token: owner,
      headers: JSON_BODY,
      body: JSON.stringify(typeof digest === "string" ? { review_digest: digest } : {}),
    });
    const redirect = object(approved.json).redirect_uri;
    const code = typeof redirect === "string" ? new URL(redirect).searchParams.get("code") : null;
    if (approved.status !== 200 || !code) return answer(approved);

    return answer(
      await pdppRequest(process.baseUrl, "/pdpp/v1/token", {
        method: "POST",
        headers: FORM,
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: process.clientId,
          redirect_uri: process.redirectUri,
          code_verifier: PKCE_VERIFIER,
        }).toString(),
      })
    );
  };

  /** One grant's row of the owner's review, read from the routes the owner's own app reads. */
  const ownerRows = async (
    action: "disconnect" | "narrow" | "erasure",
    grantIds: readonly string[]
  ): Promise<LifecycleOwnerView["grants"]> => {
    const query = new URLSearchParams({ action: action === "narrow" ? "narrowing" : "revoke" });
    for (const id of grantIds) query.append("grant_id", id);
    const [listing, affected] = [
      answered("ownerReview", await ownerGet("/pdpp/v1/grants")),
      answered("ownerReview", await ownerGet(`/pdpp/v1/owner/grants/affected?${query.toString()}`)),
    ];
    const history = object(object(listing.json).history);
    const pending = new Set(
      list(history.pending_actions).flatMap((entry) => list(entry.grants).map((grant) => grant.grant_id))
    );
    const options = new Map(list(object(affected.json).grants).map((grant) => [grant.grant_id, grant]));
    return grantIds.flatMap((grantId) => {
      const grant = list(object(listing.json).grants).find((row) => row.grant_id === grantId);
      if (!grant) return [];
      const lifecycle = object(grant.lifecycle);
      const erasure = object(lifecycle.erasure);
      const stages = object(erasure.stages);
      const exceptions = list(stages.exceptions);
      const latest = typeof erasure.latest_stage === "string"
        ? ERASURE_STAGES[erasure.latest_stage as keyof typeof ERASURE_STAGES]
        : undefined;
      const disposition = lifecycle.disposition;
      const stage = pending.has(grantId) || lifecycle.evidence === "pending"
        ? "pending"
        : latest ?? (disposition === "keep" ? "recorded" : disposition === "offered" ? "offered" : undefined);
      const entry = options.get(grantId);
      const locked = entry?.disposition_locked;
      const choices = typeof locked === "string"
        ? [locked]
        : Object.keys(object(entry?.options)).filter((choice) => choice === "keep" || choice === "delete");
      const receipt = ms(object(stages.receipt_reported).reported_at);
      const deletionDate = ms(erasure.deletion_due_by);
      const retained = exceptions.flatMap((exception) => {
        const retainedUntil = retainedUntilText(exception.retained_until);
        const reportedAt = ms(exception.reported_at);
        return retainedUntil === undefined || reportedAt === undefined
          ? []
          : [{
              retainedUntil,
              reportedAt,
              ...(typeof exception.retention_basis === "string" && { basis: exception.retention_basis }),
              ...(typeof exception.retention_scope === "string" && { scope: exception.retention_scope }),
            }];
      });
      const latestRetained = retained.at(-1);
      return [{
        grantId,
        choices,
        ...((disposition === "keep" || disposition === "delete") && { selected: disposition }),
        ...(stage && { stage }),
        ...(receipt !== undefined && { receipt }),
        ...(deletionDate !== undefined && { deletionDate }),
        ...(latestRetained && { retainedUntil: latestRetained.retainedUntil, retainedHistory: retained }),
      }];
    });
  };

  /** The decommission review: each grant's disposition stage and the warning for an undelivered deletion. */
  const decommissionRows = async (grantIds: readonly string[]): Promise<LifecycleOwnerView["grants"]> => {
    const view = answered("ownerReview", await ownerGet("/pdpp/v1/owner/decommission"));
    return list(object(view.json).grants).flatMap((row) => {
      const grantId = row.grant_id;
      if (typeof grantId !== "string" || !grantIds.includes(grantId)) return [];
      const stage = typeof row.stage === "string" ? row.stage.replaceAll("_", "-") : undefined;
      return [{
        grantId,
        choices: Object.keys(object(row.options)).filter((choice) => choice === "keep" || choice === "delete"),
        ...((row.disposition === "keep" || row.disposition === "delete") && { selected: row.disposition }),
        ...(stage && { stage: stage as NonNullable<LifecycleOwnerView["grants"][number]["stage"]> }),
        ...(typeof row.warning === "string" && { deliveryWarning: row.warning }),
      }];
    });
  };

  const base: OwnerLifecycleFixture = {
    metadataUrl: `${process.baseUrl}/.well-known/oauth-authorization-server/pdpp/v1`,
    registeredRedirectUri: process.redirectUri,
    ordinaryDetail: detail,
    now: process.now,
    advanceTo: process.advanceTo,
    close: process.close,
    // The case's own lifecycle request goes through the proxy the server's published origin names; the proxy
    // pauses it after it arrives and before the server sees it, then forwards it unchanged.
    holdLifecycleRequest: async (operation) => {
      const hold = process.proxy.hold((request) => classifyLifecycleRequest(request) === operation);
      return { started: hold.started, release: hold.release };
    },
    issue: async (options) => {
      if (options.clientAuthentication === "confidential")
        throw stop.control("lifecycleDeployment.issue.identity", "A separately provisioned confidential client in this fixture");
      const issuingClient = roster.clientFor(options.client);
      if (issuingClient === undefined)
        throw stop.control("lifecycleDeployment.issue.identity", "A second separately provisioned client in this fixture");
      bindLabel("owner", options.ownerId);
      // A requested grant ending is the server's own configuration: boot it with that lifetime (vana-ps-lifetime-boot.ts).
      if (options.expiresAt !== undefined && !(options.accessMode === "single_use" && options.tokenExpiresAt === undefined))
        await lifetimes.ensureEndsAt(options.expiresAt);
      if (options.refresh === false && options.accessMode !== "single_use")
        throw stop.control("lifecycleDeployment.issue.refresh", "A continuous client configuration that does not issue refresh tokens");

      const issued = await (issuingClient === process.clientId ? adapter : adapterFor(issuingClient)).issueGrant({
        streams: [{ name: stream.name, fields: options.fields ?? stream.fields }],
        ...(options.accessMode && { accessMode: options.accessMode }),
        ...(options.retentionDays !== undefined && {
          retention: { maxDuration: `P${options.retentionDays}D`, onExpiry: "delete" },
        }),
      });
      if (!issued) return null;

      const token = object(issued.tokenResponseBody);
      const details: unknown[] = Array.isArray(token.authorization_details) ? token.authorization_details : [];
      const approval = object(details[0]).grant;
      const grant = object(approval);
      const expires = grant.expires_at;
      const streams: unknown[] = Array.isArray(grant.streams) ? grant.streams : [];
      const fields = object(streams.find((entry) => object(entry).name === stream.name)).fields;
      const inspection = object((await adapter.coLocatedIntrospect(issued.accessToken))?.json);
      if (typeof expires !== "string" || !Number.isFinite(Date.parse(expires)) ||
        inspection.active !== true || typeof inspection.exp !== "number" || !Number.isFinite(inspection.exp))
        throw stop.fixture("disposable-lifecycle-expiry", "Independently observed grant and token expiry on the clocked server");
      if (options.refresh === true && typeof token.refresh_token !== "string")
        throw stop.fixture("disposable-lifecycle-refresh", "The observed response did not issue a refresh token for this fixture");

      // Lifetimes are the server's own configuration, not a request parameter. The grant lifetime is set by a variant
      // boot above; the access-token lifetime is fixed by the server. A request is met only when the times the server
      // answered equal it; otherwise the lifetimes stay a pending departure.
      // A single-use request that asks only for a grant end, with no token deadline, is a case that reads the
      // lifetimes the server actually set (AS-10: the first token's observed expiry is finite and no later than the
      // grant's). The fixture then reports the server's own times; every case that needs a chosen deadline also
      // names a token deadline or a continuous grant, and keeps the gate below.
      const observesServerLifetimes = options.accessMode === "single_use" && options.tokenExpiresAt === undefined;
      if (
        (options.expiresAt !== undefined && !observesServerLifetimes && options.expiresAt !== Date.parse(expires)) ||
        (options.tokenExpiresAt !== undefined && options.tokenExpiresAt !== inspection.exp * 1000)
      ) throw stop.control(
        "lifecycleDeployment.issue.lifetimes",
        `Independent grant and token lifetime controls. The server sets the grant lifetime in its own configuration (booted with the requested one) and fixes the access-token lifetime (grant ends ${expires}, token ends ${new Date(inspection.exp * 1000).toISOString()}); the request asked for other times.`
      );

      roster.bind(issued.accessToken, issuingClient);
      roster.bind(typeof token.refresh_token === "string" ? token.refresh_token : undefined, issuingClient);
      return {
        accessToken: issued.accessToken,
        clientId: issuingClient,
        expiresAt: Date.parse(expires),
        grantId: issued.grantId,
        issuedGrant: approval,
        tokenExpiresAt: inspection.exp * 1000,
        tokenResponseBody: issued.tokenResponseBody,
        ...(issued.tokenRequest && { tokenRequest: issued.tokenRequest }),
        ...(Array.isArray(fields) && fields.every((field) => typeof field === "string") && { fields }),
        ...(typeof token.refresh_token === "string" && { refreshToken: token.refresh_token }),
      };
    },
    introspect: async (token) => (await adapter.coLocatedIntrospect(token))?.json,
    // The ordinary refresh grant at the token endpoint. The throwaway server's one client is public.
    exchangeRefresh: async (token) => {
      const reply = await pdppRequest(process.baseUrl, "/pdpp/v1/token", {
        method: "POST",
        headers: FORM,
        body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: token, client_id: roster.clientOf(token) }).toString(),
      });
      const body = object(reply.json);
      // The rotated credentials belong to the same client as the refresh token that produced them.
      roster.bind(typeof body.access_token === "string" ? body.access_token : undefined, roster.clientOf(token));
      roster.bind(typeof body.refresh_token === "string" ? body.refresh_token : undefined, roster.clientOf(token));
      return {
        request: reply.evidence.request,
        status: reply.status,
        tokenResponseBody: reply.json,
        ...(typeof body.access_token === "string" && { accessToken: body.access_token }),
        ...(typeof body.refresh_token === "string" && { refreshToken: body.refresh_token }),
      };
    },
    // The owner's route for disabling a client's tokens for lifecycle use. It names a client and grants, not one
    // token, so it disables every token of the grant the presented token belongs to.
    disableToken: async (token) => {
      const inspection = object((await adapter.coLocatedIntrospect(token))?.json);
      const grantId = inspection.grant_id;
      const clientId = inspection.client_id;
      if (inspection.active !== true || typeof grantId !== "string" || typeof clientId !== "string")
        throw stop.fixture("disposable-lifecycle-token", "An active client token whose grant and client the server reports");
      const result = await ownerPost("/pdpp/v1/owner/lifecycle/disable-tokens", { client_id: clientId, grant_ids: [grantId] });
      if (result.status !== 200)
        throw stop.fixture("disposable-lifecycle-disable", `The server's disable route answered ${result.status}`);
    },
    // Staged recovery as the owner does it: the recovery request, then the owner's review and approval.
    recoveryProbe: {
      inventory: async (ownerId, clientId) => {
        bindLabel("owner", ownerId);
        sameClient("lifecycleDeployment.open.recoveryProbe.inventory", clientId);
        const listing = answered("recoveryProbe.inventory", await ownerGet(`/pdpp/v1/grants?client_id=${encodeURIComponent(clientId)}`));
        return list(object(listing.json).grants).flatMap((grant) => typeof grant.grant_id === "string" ? [grant.grant_id] : []);
      },
      stage: async (clientId, ownerId, details) => {
        sameClient("lifecycleDeployment.open.recoveryProbe.stage", clientId);
        if (ownerId !== null) bindLabel("owner", ownerId);
        const owner = ownerId === null ? undefined : await adapter.ownerToken();
        if (ownerId !== null && !owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
        const opened = await pdppRequest(process.baseUrl, "/pdpp/v1/authorize", {
          method: "POST",
          ...(owner && { token: owner }),
          headers: JSON_BODY,
          body: JSON.stringify({
            client_id: process.clientId,
            redirect_uri: process.redirectUri,
            code_challenge: PKCE_CHALLENGE,
            code_challenge_method: "S256",
            client_display: { name: "pdpp-conformance-suite" },
            authorization_details: details,
          }),
        });
        const base = { status: opened.status, body: opened.json, request: opened.evidence.request };
        const sessionId = object(opened.json).session_id;
        if (opened.status !== 201 || typeof sessionId !== "string" || !owner) return base;
        const session = encodeURIComponent(sessionId);
        const reviewed = await pdppRequest(process.baseUrl, `/pdpp/v1/authorize/${session}/review`, { token: owner });
        if (reviewed.status !== 200) return { status: reviewed.status, body: reviewed.json, request: reviewed.evidence.request };
        const recovery = object(object(reviewed.json).recovery);
        const rows = list(recovery.grants).flatMap((grant) => {
          const client = object(grant.client).client_id;
          return typeof grant.grant_id === "string" && typeof client === "string" && typeof grant.source_id === "string" &&
            typeof grant.issued_at === "string"
            ? [{
                grantId: grant.grant_id,
                clientId: client,
                sourceId: grant.source_id,
                purpose: String(grant.purpose_description ?? grant.purpose_code),
                issuedAt: grant.issued_at,
              }]
            : [];
        });
        return {
          ...base,
          // The review screen states its operations in prose only, so no structured operations are reported.
          review: { grants: rows },
          approve: async () => {
            const approved = await pdppRequest(process.baseUrl, `/pdpp/v1/authorize/${session}/approve`, {
              method: "POST",
              token: owner,
              headers: JSON_BODY,
              body: JSON.stringify(typeof recovery.review_digest === "string" ? { review_digest: recovery.review_digest } : {}),
            });
            return { status: approved.status, body: approved.json, request: approved.evidence.request };
          },
        };
      },
    },
    ownerEnd: async (grants, dispositions) => {
      const result = await ownerPost("/pdpp/v1/owner/grants/end", {
        action: "revoke", grant_ids: grants, dispositions,
      });
      return { acknowledged: result.status === 200 && object(object(result.json).result).complete === true, status: result.status };
    },
    ownerErase: async (grantId, timing) => {
      const result = await ownerPost("/pdpp/v1/owner/grants/erasure", {
        grant_id: grantId, advance: timing === "at-end",
      });
      const acknowledged = result.status === 200 && object(object(result.json).result).complete === true;
      // The owner's own reply names the instruction it recorded (packages/core/src/pdpp/lifecycle.ts:1385, the stored
      // instruction id and its acceptance time). It is reported only as the reply stated it.
      // The owner's reply as the suite captured it (request shape, status, redacted body) is returned as `evidence`,
      // so a case that decides on the owner's acknowledgement can cite it (suite patch Flead-suite.patch).
      const erasure = object(object(result.json).erasure);
      const acceptedAt = ms(erasure.requested_at);
      // Quoted only with a nonempty instruction id and a valid acceptance time. It is the owner's reply to this one
      // request, not independent proof of durable history.
      return {
        acknowledged,
        evidence: [result.evidence],
        ...(acknowledged && typeof erasure.instruction_id === "string" && erasure.instruction_id.trim() !== "" && acceptedAt !== undefined && {
          instruction: { id: erasure.instruction_id, acceptedAt },
        }),
      };
    },
    // RFC 7009 on the server's ordinary client route. The throwaway server's one client is public.
    revokeToken: async (token, hint, options) => {
      if (options?.clientAuthentication === "confidential")
        throw stop.control("lifecycleDeployment.revokeToken.clientAuthentication", "A separately provisioned confidential client in this fixture");
      const form = new URLSearchParams({ token, token_type_hint: hint, client_id: roster.clientOf(token) });
      if (options?.disposition !== undefined) form.set("pdpp_disposition", options.disposition);
      if (options?.reportedAt !== undefined) form.set("reported_at", new Date(options.reportedAt).toISOString());
      try {
        return (await pdppRequest(process.baseUrl, "/pdpp/v1/token/revoke", {
          method: "POST", headers: FORM, body: form.toString(),
        })).status;
      } catch {
        return null; // no response arrived
      }
    },
    revocationUrl: `${process.baseUrl}/pdpp/v1/token/revoke`,
    // The ordinary records read. The server keeps no positive introspection cache, so there is no `cached` lifetime to
    // observe, and `rsClock` does not exist (the RS and AS share one clock).
    // departure pending: holdNextPositive needs a hold on the resource-to-authorization path, which the server does not have.
    introspectionProbe: {
      read: async (token, surface) => {
        if (surface !== "records")
          throw stop.control("lifecycleDeployment.introspectionProbe.read.signed-blob", "The server serves no signed-blob redirect");
        const reply = await requestCore(process.baseUrl, `/v1/streams/${encodeURIComponent(stream.name)}/records`, {
          token,
          query: { limit: "1" },
        });
        return { status: reply.status, request: reply.evidence.request, authorized: reply.status === 200 };
      },
    },
    // The ordinary resource-server read, pinned to Core 0.1; a success must confirm that version.
    read: async (accessToken, clientId) => {
      if (clientId !== undefined) sameClient("lifecycleDeployment.read.client", clientId);
      return (await requestCore(process.baseUrl, `/v1/streams/${encodeURIComponent(stream.name)}/records`, {
        token: accessToken,
        query: { limit: "1" },
      })).status;
    },
    // The records read as a recipient and as an observation of the server's decision (see vana-ps-lifecycle-reads.ts).
    ...vanaLifecycleReads({
      baseUrl: process.baseUrl,
      introspect: async (token) => (await adapter.coLocatedIntrospect(token))?.json,
      stream: stream.name,
    }),
    // On this separate server the recipient's read needs a record to name: arrange one first (vana-ps-recipient-read.ts).
    ...withRecipientRecords(
      vanaLifecycleReads({ baseUrl: process.baseUrl, introspect: async (token) => (await adapter.coLocatedIntrospect(token))?.json, stream: stream.name }),
      {
        baseUrl: process.baseUrl, clientId: process.clientId, redirectUri: process.redirectUri, sourceId: process.sourceId,
        stream, purposeCode: config.purposeCode ?? DEFAULT_PURPOSE, detailType: DATA_ACCESS_TYPE,
        codeChallenge: PKCE_CHALLENGE, ownerToken: () => adapter.ownerToken(),
      }
    ),
    authorizeDetails: authorize,
    // A second, stale process on a copy of the stopped server's state, and a reopen on the same state with the same
    // owner key (see vana-ps-clock-process.ts). Both are launcher steps: a process start, a state copy, a stop. No
    // product code runs differently and no stored data is edited, so neither carries a test-hook label.
    freezeLifecycleReplica: async () => await process.freezeReplica(),
    restartFromDurableHistory: async () => await process.restart(),
    // The instance that answered a probe through the proxy, named by its own origin; "" (no decision) when no answer
    // from the serving process can be attributed. The launcher's record of its own child is not an answer.
    servingInstance: async () => await process.serving(),
    // Lifecycle recovery as the owner does it: the recovery detail, the owner's review and approval, the code exchange.
    recover: async (clientId, grants, options) => {
      sameClient("lifecycleDeployment.recover.client", clientId);
      return await authorize([
        { type: LIFECYCLE_RECOVERY_TYPE, grant_ids: [...grants] },
        ...(options?.mixed ? [detail] : []),
      ]);
    },
    // The owner's own review screens: the affected set and the grant list, or the decommission list.
    ownerReview: async (action, grantIds) => {
      if (action === "security")
        throw stop.control("lifecycleDeployment.open.securityRevoke", "The server serves no owner route that ends a grant for security, so there is no security review to read.");
      return { grants: action === "decommission" ? await decommissionRows(grantIds) : await ownerRows(action, grantIds) };
    },
    // The lifecycle deployment has no ownerHistory. `tokens.openOwnerLifecycle` adds the members ordinary routes supply
    // (vana-ps-owner-history-reports.ts); the product history endpoint reports currency and pending actions, not a
    // per-grant instruction ledger or a security-ending view.
    // Operator controls: stop, put back an earlier copy of the server's own store file, start (vana-ps-store-restore-hook.ts).
    ...storeSnapshotMembers(process),
    stageSingleUseCode: stageSingleUseCode({
      baseUrl: process.baseUrl,
      clientId: process.clientId,
      redirectUri: process.redirectUri,
      // Read at each use: the adapter mints from the current boot credential, so a restart cannot leave a stale one.
      ownerToken: () => adapter.ownerToken(),
      detail,
      pkce: { verifier: PKCE_VERIFIER, challenge: PKCE_CHALLENGE },
    }),
  };
  // `tokens.openOwnerLifecycle` only: the owner-history members the ordinary routes supply (vana-ps-owner-history-reports.ts).
  return !withOwnerHistory ? base : attachOwnerHistory(base, {
    baseUrl: process.baseUrl,
    clientId: process.clientId,
    ...(config.otherClientId !== undefined && { otherClientId: config.otherClientId }),
    redirectUri: process.redirectUri,
    stream: stream.name,
    detail,
    pkce: { verifier: PKCE_VERIFIER, challenge: PKCE_CHALLENGE },
    ownerToken: () => adapter.ownerToken(),
    introspect: (token) => adapter.coLocatedIntrospect(token),
    disableToken: (token) => base.disableToken!(token),
    bindToken: (token, client) => roster.bind(token, client),
  });
}

export function vanaClockFixtures(
  bootPath: string,
  config: VanaPsConfig & { readonly otherClientId?: string },
  launch: typeof launchVanaClockProcess = launchVanaClockProcess,
) {
  const active = new Set<Promise<VanaClockProcess>>();
  let closed = false;
  const open = async (time: number, withOwnerHistory = false): Promise<OwnerLifecycleFixture> => {
    if (closed) throw new Error("The Vana lifecycle fixture launcher is closed");
    const starting = launch(bootPath, time);
    active.add(starting);
    try {
      const process = await starting;
      const fixture = fixtureFor(process, config, withOwnerHistory);
      return {
        ...fixture,
        // Read from the recording proxy in front of this server (vana-ps-wire-trace.ts), never from product internals.
        wireTrace: wireTraceFor(process, fixture),
        close: async () => {
          await process.close();
          active.delete(starting);
        },
      };
    } catch (error) {
      try {
        const process = await starting.catch(() => undefined);
        await process?.close();
      } finally {
        active.delete(starting);
      }
      throw error;
    }
  };
  return {
    open,
    openOwner: () => open(Date.UTC(2026, 6, 1), true),
    close: async () => {
      closed = true;
      await Promise.all([...active].map(async (proc) => (await proc.catch(() => undefined))?.close()));
      active.clear();
    },
  };
}
