import {
  assertGatewayGrantShape,
  gatewayGrantLiveness,
} from "../grants/gateway-grant.js";
import { encodeBase64Url } from "../encoding/base64url.js";
/**
 * Owner-only MCP connection management. Implements the four endpoints listed
 * in §2 of 260604-PLAN-vana-mcp-personal-server.md:
 *
 *   POST   /v1/mcp/connections
 *   GET    /v1/mcp/connections
 *   POST   /v1/mcp/connections/:id/approve
 *   DELETE /v1/mcp/connections/:id
 *
 * plus the server-signed answer to an MCP client's `request_scope_access`:
 *
 *   POST   /v1/mcp/connections/:id/scope-request/approve
 *   POST   /v1/mcp/connections/:id/scope-request/deny
 *   PUT    /v1/mcp/connections/:id/access (opt-in owner narrowing)
 *
 * and one read that is NOT owner-signed, because the owner's page needs it
 * before it asks for any signature:
 *
 *   GET    /v1/mcp/connections/:id/scope-request
 *          (header `X-Vana-Scope-Request-Token`, from the approval link)
 *
 * These endpoints DO NOT read user data. They only manage connection records
 * — create the per-connection grantee/token, store grant ids after the user
 * approves them, and mark connections revoked.
 */

import { McpGrantRegistrationError } from "./grant-registration.js";
import { generateMcpGrantee } from "./grantee.js";
import { mcpConnectionStateView } from "./store.js";
import { createGrantContract } from "../contracts/index.js";
import { isWriteScopeEntry, WRITE_SCOPE_PREFIX } from "../policy/data-write.js";
import { isMemoryScope, isSystemScope } from "../policy/reserved-scopes.js";
import {
  isPhysicalScope,
  streamReadScope,
} from "../stream-sync-read/routing.js";
import {
  ScopeSchema,
  type DataPortabilityGatewayConfig,
  type GatewayClient,
} from "@opendatalabs/vana-sdk/browser";
import type { ServerSigner } from "../signing/index.js";
import {
  appUrlFromOAuthRedirectUri,
  ensureMcpGranteeRegistered,
  McpGranteeRegistrationError,
} from "./builder-registration.js";
import type {
  McpConnectionRecord,
  McpConnectionStore,
  McpConnectionGrant,
  McpIngress,
  McpScopeAccessDecision,
  McpScopeAccessRequest,
  McpScopeAccessRequestView,
  McpOAuthAuthorizationRecord,
  McpOAuthAuthorizationStore,
} from "./types.js";
import { MCP_SCOPE_ACCESS_REQUEST_LIMIT } from "./types.js";
import { isAllowedOAuthRedirectUri } from "./oauth-redirect.js";
import {
  isMcpRefreshExpired,
  MCP_TOKEN_TTL_MS,
  mcpRefreshExpiry,
  mcpTokenExpiry,
} from "./token-expiry.js";

const TOKEN_BYTES = 32;
const OAUTH_AUTHORIZATION_TTL_MS = 10 * 60 * 1000;
const pendingOAuthReplacements = new WeakMap<
  McpConnectionStore,
  Promise<void>
>();

/**
 * Default lifetime of a grant the server signs itself for an MCP connection
 * (OAuth approve, or a scope-request approve with no live grant to inherit
 * an expiry from): 0, a perpetual grant, as before this option existed.
 * Hosts opt into a dated grant with `mcpGrantTtlSeconds`, for example
 * 365 * 24 * 60 * 60 for one year from signing.
 */
export const DEFAULT_MCP_GRANT_TTL_SECONDS = 0;

/**
 * Unix-seconds expiry for a freshly signed MCP grant, or undefined for a
 * perpetual one (ttl 0).
 */
export function mcpGrantDefaultExpiry(
  ttlSeconds: number | undefined,
  now?: () => Date,
): number | undefined {
  const ttl = ttlSeconds ?? DEFAULT_MCP_GRANT_TTL_SECONDS;
  if (!Number.isFinite(ttl) || ttl < 0) {
    throw new RangeError(
      `mcpGrantTtlSeconds must be a non-negative number, got ${ttlSeconds}`,
    );
  }
  if (ttl === 0) return undefined;
  return Math.floor(nowMs(now) / 1000) + Math.floor(ttl);
}

/**
 * Request header carrying the scope-request read token. The token travels in
 * the approval link's URL fragment, so the page reads it client-side and
 * sends it here; it never reaches a web server log or a Referer.
 */
export const MCP_SCOPE_REQUEST_TOKEN_HEADER = "X-Vana-Scope-Request-Token";

/**
 * errorCode for every failed token read: unknown connection, nothing
 * pending, wrong, missing or expired token. One answer for all of them, so
 * the route does not reveal which connections or requests exist.
 */
export const MCP_SCOPE_REQUEST_NOT_FOUND = "MCP_SCOPE_REQUEST_NOT_FOUND";

/** How long an approval link can load its request without a signature. */
export const MCP_SCOPE_REQUEST_READ_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

/** 32 random bytes encode to 43 base64url chars; anything far longer is junk. */
const MAX_READ_TOKEN_CHARS = 128;

/** Store patch that drops every refresh token a connection still answers to. */
const CLEARED_REFRESH_FAMILY = {
  refreshTokenHash: undefined,
  previousRefreshTokenHash: undefined,
  refreshExpiresAt: undefined,
} as const;

function nowIso(now?: () => Date): string {
  return (now ? now() : new Date()).toISOString();
}

function nowMs(now?: () => Date): number {
  return (now ? now() : new Date()).getTime();
}

function randomBytes(byteLength: number): Uint8Array {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return encodeBase64Url(bytes);
}

export async function hashConnectionToken(token: string): Promise<string> {
  const data = new TextEncoder().encode(token);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

function randomId(): string {
  return (
    globalThis.crypto?.randomUUID?.() ?? `mcp-${bytesToHex(randomBytes(8))}`
  );
}

function randomToken(): string {
  return bytesToBase64Url(randomBytes(TOKEN_BYTES));
}

export interface CreateMcpConnectionInput {
  displayName?: string;
  ingress?: McpIngress;
  /** OAuth client asking for this connection, if any. */
  clientId?: string;
}

export interface CreateMcpConnectionOutput {
  connectionId: string;
  granteeAddress: `0x${string}`;
  /** Raw token. Returned ONCE — the store keeps only the SHA-256 hash. */
  connectionToken: string;
  /** Convenience: the full URL Claude should call. */
  mcpUrl: string;
  createdAt: string;
}

export interface CreateMcpConnectionOptions {
  store: McpConnectionStore;
  /**
   * Public origin Claude will hit. Used to build the returned `mcpUrl`. The
   * caller (route handler) typically resolves this from the request's public
   * URL (relay) at call time.
   */
  publicOrigin: string;
  now?: () => Date;
}

export async function createMcpConnection(
  input: CreateMcpConnectionInput,
  options: CreateMcpConnectionOptions,
): Promise<CreateMcpConnectionOutput> {
  const { record, output } = await buildMcpConnection(input, options);
  await options.store.create(record);
  return output;
}

async function buildMcpConnection(
  input: CreateMcpConnectionInput,
  options: Pick<CreateMcpConnectionOptions, "publicOrigin" | "now">,
): Promise<{ record: McpConnectionRecord; output: CreateMcpConnectionOutput }> {
  const grantee = generateMcpGrantee();
  const token = randomToken();
  const tokenHash = await hashConnectionToken(token);
  const id = randomId();
  const createdAt = nowIso(options.now);

  const record: McpConnectionRecord = {
    id,
    displayName: input.displayName?.trim() || "Claude",
    granteeAddress: grantee.key.address,
    granteePublicKey: grantee.key.publicKey,
    encryptedGranteePrivateKey: grantee.key.encryptedPrivateKey,
    tokenHash,
    tokenExpiresAt: mcpTokenExpiry(nowMs(options.now)),
    status: "pending",
    grants: [],
    createdAt,
    ...(input.ingress ? { ingress: input.ingress } : {}),
    ...(input.clientId ? { clientId: input.clientId } : {}),
  };

  return {
    record,
    output: {
      connectionId: id,
      granteeAddress: grantee.key.address,
      connectionToken: token,
      mcpUrl: buildMcpUrl(options.publicOrigin, token),
      createdAt,
    },
  };
}

export function buildMcpUrl(publicOrigin: string, token: string): string {
  const base = publicOrigin.endsWith("/")
    ? publicOrigin.slice(0, -1)
    : publicOrigin;
  return `${base}/mcp/${encodeURIComponent(token)}`;
}

export function buildStableMcpUrl(publicOrigin: string): string {
  const base = publicOrigin.endsWith("/")
    ? publicOrigin.slice(0, -1)
    : publicOrigin;
  return `${base}/mcp`;
}

export function buildMcpProtectedResourceMetadataUrl(
  publicOrigin: string,
): string {
  const base = publicOrigin.endsWith("/")
    ? publicOrigin.slice(0, -1)
    : publicOrigin;
  return `${base}/.well-known/oauth-protected-resource/mcp`;
}

export interface ApproveMcpConnectionInput {
  connectionId: string;
  grants: McpConnectionGrant[];
  /**
   * What the owner saw of the pending request while deciding. The ones the
   * grants leave out are recorded as not granted; a scope asked for since then
   * stays pending. Absent: nothing says what the owner saw, so every scope the
   * grants leave out stays pending.
   */
  reviewedScopes?: readonly string[];
}

/**
 * Rules for a connection whose page the owner answers over minutes and in
 * several tabs: a request keeps its identity while it is repeated, denials add
 * up, and an approval records what it answers. Only the always-on server sets
 * it. Desktop and PS-Lite check and sign on the server and leave it off.
 */
export interface McpAnswerRules {
  isAlwaysOn?: boolean;
}

/**
 * What the owner had in front of them when they approved more access. A page
 * waits minutes for the network, and the owner can decline elsewhere meanwhile.
 */
export interface McpApprovalContext {
  /** `requestedAt` of the request the approval answers. */
  requestedAt?: string;
  /**
   * `decidedAt` of the last decision a page that adds access without a request
   * showed; null for none. Lets the owner take back an earlier denial there.
   */
  decidedAt?: string | null;
}

/**
 * Whether an approval is one the connection already has: its answer was lost
 * and the page sent it again. There is nothing left to write, and what came
 * after it stands.
 */
export function isMcpApprovalRepeated(
  { scopeAccessDecision, grants }: McpConnectionRecord,
  approval: McpApprovalContext & { grants: readonly McpConnectionGrant[] },
): boolean {
  return (
    approval.requestedAt !== undefined &&
    scopeAccessDecision?.decision === "approved" &&
    scopeAccessDecision.requestedAt === approval.requestedAt &&
    approval.grants.every(({ grantId, scopes }) =>
      grants.some(
        (own) =>
          own.grantId.toLowerCase() === grantId.toLowerCase() &&
          scopes.every((scope) => own.scopes.includes(scope)),
      ),
    )
  );
}

/**
 * Whether the owner answered otherwise after an approval was given: the request
 * it answers is no longer pending, or it adds a scope the owner declined
 * without showing that it knows. `live` is what the connection can read now.
 */
export function isMcpApprovalOutdated(
  { scopeAccessRequest, scopeAccessDecision }: McpConnectionRecord,
  approval: McpApprovalContext & { grants: readonly McpConnectionGrant[] },
  live: readonly McpConnectionGrant[],
): boolean {
  const { requestedAt } = approval;
  const scopes = approval.grants.flatMap((grant) => grant.scopes);
  if (
    requestedAt !== undefined &&
    scopeAccessRequest?.requestedAt !== requestedAt
  )
    return true;
  if (
    !scopeAccessDecision ||
    approval.decidedAt === scopeAccessDecision.decidedAt
  )
    return false;
  const asked = requestedAt === undefined ? [] : scopeAccessRequest!.scopes;
  return scopes.some(
    (scope) =>
      !asked.includes(scope) &&
      !live.some((grant) => grantCoversScope(grant, scope)) &&
      scopeAccessDecision.deniedScopes.some((denied) =>
        overlaps(scope, denied),
      ),
  );
}

function overlaps(left: string, right: string): boolean {
  const covers = (entry: string, scope: string) =>
    grantCoversScope({ grantId: "", scopes: [entry] }, scope);
  return covers(left, right) || covers(right, left);
}

/**
 * Live grants without what the owner has not said yes to: the scopes of an open
 * request, and those declined since the last approval. The Gateway may name
 * them, because the owner signs before the connection is approved, and the
 * record may still list one the owner had removed at the Gateway before.
 */
export function withoutUnapprovedScopes(
  live: readonly McpConnectionGrant[],
  {
    scopeAccessRequest,
    scopeAccessDecision,
    approvedAt,
  }: Pick<
    McpConnectionRecord,
    "scopeAccessRequest" | "scopeAccessDecision" | "approvedAt"
  >,
): McpConnectionGrant[] {
  const isDeclinedSince =
    scopeAccessDecision &&
    !(Date.parse(scopeAccessDecision.decidedAt) < Date.parse(approvedAt ?? ""));
  const withheld = [
    ...(scopeAccessRequest?.scopes ?? []),
    ...(isDeclinedSince ? scopeAccessDecision.deniedScopes : []),
  ];
  return live.flatMap((grant) => {
    const scopes = grant.scopes.filter(
      (entry) =>
        !withheld.some((scope) =>
          grantCoversScope({ ...grant, scopes: [entry] }, scope),
        ),
    );
    return scopes.length > 0 ? [{ ...grant, scopes }] : [];
  });
}

/** Bounds a record that a client could make grow by asking again and again. */
const MAX_DENIED_SCOPES = 100;

/** Earlier denials stand until an approval grants the scope. */
function withEarlierDenials(
  denied: readonly string[],
  earlier: McpScopeAccessDecision | undefined,
  isLeftOut: (scope: string) => boolean,
): string[] {
  const kept = earlier?.deniedScopes.filter(isLeftOut) ?? [];
  return Array.from(new Set([...denied, ...kept])).slice(0, MAX_DENIED_SCOPES);
}

export interface ApproveMcpConnectionOptions extends McpAnswerRules {
  store: Pick<McpConnectionStore, "mutate">;
  now?: () => Date;
  /**
   * The caller has the owner's own word that nothing is shared yet. Such a
   * connection reads nothing until a later approval adds a grant.
   */
  allowsNoGrants?: boolean;
}

/**
 * errorCode for an unknown connection id on the single-connection and
 * scope-request routes. Distinct from the generic `NOT_FOUND` a server
 * answers for a route it does not have, so a caller (Vana Web) can tell
 * "this request is gone" from "this server predates the route".
 */
export const MCP_CONNECTION_NOT_FOUND = "MCP_CONNECTION_NOT_FOUND";

export class McpConnectionNotFoundError extends Error {
  constructor(public connectionId: string) {
    super(`mcp connection ${connectionId} not found`);
  }
}

export class McpConnectionStateError extends Error {
  constructor(
    public connectionId: string,
    public state: string,
    public expected: string,
  ) {
    super(`mcp connection ${connectionId} is ${state}; expected ${expected}`);
  }
}

export async function approveMcpConnection(
  input: ApproveMcpConnectionInput,
  options: ApproveMcpConnectionOptions,
): Promise<McpConnectionRecord> {
  if (!input.grants.length && !options.allowsNoGrants) {
    throw new Error(
      "approveMcpConnection requires at least one grant; the consent flow must mint grants first",
    );
  }
  assertStorableScopes(input.grants.flatMap((grant) => grant.scopes ?? []));
  const approvedAt = nowIso(options.now);
  const updated = await options.store.mutate(input.connectionId, (existing) => {
    if (existing.status === "revoked") {
      throw new McpConnectionStateError(
        input.connectionId,
        existing.status,
        "pending or approved",
      );
    }
    const pendingRequest = existing.scopeAccessRequest;
    const isLeftOut = (scope: string) =>
      !input.grants.some((grant) => grantCoversScope(grant, scope));
    const leftOut = pendingRequest?.scopes.filter(isLeftOut);
    const remainingRequestScopes = leftOut?.filter(
      (scope) => !input.reviewedScopes?.includes(scope),
    );
    // A narrowed request is a different request: its old link stops loading
    // it (the read token is dropped) and the page falls back to a signed read.
    return {
      ...existing,
      status: "approved",
      grants: input.grants,
      approvedAt,
      scopeAccessRequest:
        pendingRequest &&
        remainingRequestScopes &&
        remainingRequestScopes.length > 0
          ? {
              ...toMcpScopeAccessRequestView(pendingRequest),
              scopes: remainingRequestScopes,
            }
          : undefined,
      scopeAccessDecision: options.isAlwaysOn
        ? decisionAfterApproval(
            existing,
            approvedAt,
            isLeftOut,
            leftOut?.filter((scope) => input.reviewedScopes?.includes(scope)),
          )
        : existing.scopeAccessDecision,
    };
  });
  if (!updated) throw new McpConnectionNotFoundError(input.connectionId);
  return updated;
}

/**
 * The owner's last answer once new grants are in. An approval that answers a
 * request replaces it; any other one takes back the denials it overrides.
 */
function decisionAfterApproval(
  { scopeAccessRequest, scopeAccessDecision }: McpConnectionRecord,
  decidedAt: string,
  isLeftOut: (scope: string) => boolean,
  deniedScopes: string[] = [],
): McpScopeAccessDecision | undefined {
  const approvedScopes =
    scopeAccessRequest?.scopes.filter((scope) => !isLeftOut(scope)) ?? [];
  if (scopeAccessRequest && approvedScopes.length + deniedScopes.length > 0)
    return {
      decision: approvedScopes.length > 0 ? "approved" : "denied",
      approvedScopes,
      deniedScopes: withEarlierDenials(
        deniedScopes,
        scopeAccessDecision,
        isLeftOut,
      ),
      requestedAt: scopeAccessRequest.requestedAt,
      decidedAt,
    };
  if (!scopeAccessDecision) return undefined;
  const stillDenied = scopeAccessDecision.deniedScopes.filter(isLeftOut);
  if (stillDenied.length === scopeAccessDecision.deniedScopes.length)
    return scopeAccessDecision;
  return stillDenied.length > 0 || scopeAccessDecision.decision === "approved"
    ? { ...scopeAccessDecision, deniedScopes: stillDenied }
    : undefined;
}

function grantCoversScope(grant: McpConnectionGrant, scope: string): boolean {
  // A `write:` request is covered only by the same exact write entry: not by
  // a read wildcard such as `*`, and not by a write wildcard, which `remember`
  // ignores (the agent must still be able to ask for the exact grant).
  if (isWriteScopeEntry(scope)) return grant.scopes.includes(scope);
  return grant.scopes.some(
    (granted) =>
      granted === "*" ||
      granted === scope ||
      (granted.endsWith(".*") && scope.startsWith(granted.slice(0, -1))),
  );
}

/** A grant the gateway holds live now, with the scopes it holds for it. */
export interface LiveGrant {
  grantId: string;
  scopes: string[];
}

/**
 * The stored grants, cut down to what the gateway says is live now. The
 * gateway keeps one grant id per (owner, grantee) and a re-registration
 * replaces its scopes under the same id, so a live id says nothing about
 * which scopes still stand. A scope survives only when both the record and
 * the gateway name it (a wildcard on one side covers a narrower scope on the
 * other); a scope only the gateway names is never added; a grant left with no
 * scope, or not live, is dropped.
 */
export function narrowGrants(
  stored: readonly McpConnectionGrant[],
  live: readonly LiveGrant[],
): McpConnectionGrant[] {
  const current = new Map(live.map((grant) => [grant.grantId, grant.scopes]));
  return stored.flatMap((grant) => {
    const gateway = current.get(grant.grantId);
    if (!gateway) return [];
    const scopes = Array.from(
      new Set([
        ...grant.scopes.filter((scope) =>
          grantCoversScope({ ...grant, scopes: gateway }, scope),
        ),
        ...gateway.filter((scope) => grantCoversScope(grant, scope)),
      ]),
    );
    return scopes.length > 0 ? [{ ...grant, scopes }] : [];
  });
}

/**
 * `requestedAt` names a request. One made in the same millisecond as an
 * earlier one, or by a host whose clock is behind, still gets its own.
 */
function laterThan(
  at: string,
  earlier: readonly (string | undefined)[],
): string {
  const times = earlier.map((time) => Date.parse(time ?? "") + 1);
  const latest = times.filter(Number.isFinite);
  return new Date(Math.max(Date.parse(at), ...latest)).toISOString();
}

export interface RequestMcpScopeAccessOutput {
  connection: McpConnectionRecord;
  requestRecorded: boolean;
  /**
   * Raw read token for the request just written, returned ONCE so it can go
   * into the approval link; the record keeps only its hash. Absent when the
   * request was not (re)written. Every write mints a new token and kills the
   * previous one.
   */
  readToken?: string;
}

export async function requestMcpScopeAccess(
  input: {
    connectionId: string;
    scopes: string[];
    reason?: string;
    /** Grants live now; filters the request instead of the stored grants. */
    liveGrants?: McpConnectionRecord["grants"];
  },
  options: McpAnswerRules & {
    store: Pick<McpConnectionStore, "mutate">;
    now?: () => Date;
  },
): Promise<RequestMcpScopeAccessOutput> {
  const requestedAt = nowIso(options.now);
  const readToken = randomToken();
  const readTokenHash = await hashConnectionToken(readToken);
  const readTokenExpiresAt = new Date(
    nowMs(options.now) + MCP_SCOPE_REQUEST_READ_TOKEN_TTL_MS,
  ).toISOString();
  const inputScopes = Array.from(
    new Set(input.scopes.map((scope) => scope.trim()).filter(Boolean)),
  ).sort();
  let storedGrantIds = new Set<string>();
  const updated = await options.store.mutate(input.connectionId, (existing) => {
    storedGrantIds = new Set(existing.grants.map((grant) => grant.grantId));
    if (existing.status !== "approved") {
      throw new McpConnectionStateError(
        input.connectionId,
        existing.status,
        "approved",
      );
    }
    const scopes = Array.from(
      new Set(
        [...(existing.scopeAccessRequest?.scopes ?? []), ...inputScopes]
          .map((scope) => scope.trim())
          .filter(
            (scope) =>
              scope.length > 0 &&
              !(input.liveGrants ?? existing.grants).some((grant) =>
                grantCoversScope(grant, scope),
              ),
          ),
      ),
    ).sort();
    if (scopes.length === 0) return existing;
    if (scopes.length > MCP_SCOPE_ACCESS_REQUEST_LIMIT) return existing;
    const previous = existing.scopeAccessRequest;
    // A client repeats its call to look for an answer. That is the same
    // request, so a page that has it open can still answer it, for the reason
    // it shows.
    const isRepeated =
      options.isAlwaysOn &&
      previous?.scopes.length === scopes.length &&
      scopes.every((scope) => previous.scopes.includes(scope));
    const reason = isRepeated
      ? previous.reason
      : input.reason?.trim() || previous?.reason;
    const request: McpScopeAccessRequest = {
      scopes,
      ...(reason ? { reason } : {}),
      requestedAt: isRepeated
        ? previous.requestedAt
        : options.isAlwaysOn
          ? laterThan(requestedAt, [
              previous?.requestedAt,
              existing.scopeAccessDecision?.requestedAt,
            ])
          : requestedAt,
      readTokenHash,
      readTokenExpiresAt,
    };
    return { ...existing, scopeAccessRequest: request };
  });
  if (!updated) throw new McpConnectionNotFoundError(input.connectionId);
  const missingInputScopes = inputScopes.filter(
    (scope) =>
      !(input.liveGrants ?? updated.grants).some((grant) =>
        grantCoversScope(grant, scope),
      ),
  );
  // Grants the caller found dead stay out of the answer, so it does not call
  // them granted; a grant added while the request was written still counts.
  const liveById = input.liveGrants
    ? new Map(input.liveGrants.map((grant) => [grant.grantId, grant]))
    : undefined;
  return {
    connection: liveById
      ? {
          ...updated,
          grants: updated.grants.flatMap((grant) => {
            if (!storedGrantIds.has(grant.grantId)) return [grant];
            const live = liveById.get(grant.grantId);
            return live ? [live] : [];
          }),
        }
      : updated,
    requestRecorded:
      missingInputScopes.length > 0 &&
      missingInputScopes.every((scope) =>
        updated.scopeAccessRequest?.scopes.includes(scope),
      ),
    ...(updated.scopeAccessRequest?.readTokenHash === readTokenHash
      ? { readToken }
      : {}),
  };
}

/**
 * What a holder of the approval link may see without signing: who is asking,
 * for what, and what it already has. Nothing that identifies the grantee or
 * the connection's tokens.
 */
export interface McpScopeRequestReadView {
  id: string;
  displayName: string;
  scopeAccessRequest: McpScopeAccessRequestView;
  grantedScopes: string[];
}

/** Constant-time equality for two hex digests of the same algorithm. */
function digestsEqual(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (a.charCodeAt(i) | 0) ^ (b.charCodeAt(i) | 0);
  }
  return diff === 0;
}

/**
 * Load one pending scope request with the read token from its approval link.
 * Returns null for an unknown or non-approved connection, no pending request,
 * a request without a token, a wrong or missing token, or an expired one, so
 * a caller can answer all of them the same way.
 */
export async function readMcpScopeRequestWithToken(
  input: { connectionId: string; token: string | null | undefined },
  options: {
    store: McpConnectionStore;
    /** Required: dead grants must not show, and no gateway shows none. */
    gateway: Pick<GatewayClient, "getGrant"> | undefined;
    now?: () => Date;
  },
): Promise<McpScopeRequestReadView | null> {
  const token = input.token?.trim() ?? "";
  if (!token || token.length > MAX_READ_TOKEN_CHARS || !input.connectionId) {
    return null;
  }
  const presentedHash = await hashConnectionToken(token);
  const record = await options.store.getById(input.connectionId);
  const request = record?.scopeAccessRequest;
  if (!record || record.status !== "approved" || !request) return null;
  if (!request.readTokenHash || !request.readTokenExpiresAt) return null;
  if (!digestsEqual(presentedHash, request.readTokenHash)) return null;
  const expiresAt = Date.parse(request.readTokenExpiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= nowMs(options.now)) {
    return null;
  }
  if (request.scopes.length === 0) return null;
  const liveGrants = narrowGrants(
    record.grants,
    await liveMcpGrants(record, options.gateway, options.now),
  );
  return {
    id: record.id,
    displayName: record.displayName,
    scopeAccessRequest: toMcpScopeAccessRequestView(request),
    grantedScopes: sortedUnique(liveGrants.flatMap((grant) => grant.scopes)),
  };
}

/** A scope-request answer the owner cannot give in the connection's state. */
export class McpScopeRequestError extends Error {
  constructor(
    public code: string,
    message: string,
    public status: 400 | 409 | 500 | 502 = 400,
    public body?: unknown,
  ) {
    super(message);
    this.name = "McpScopeRequestError";
  }
}

export interface ApproveMcpScopeAccessRequestInput {
  connectionId: string;
  /** Scopes the owner approves; must be a subset of the pending request. */
  scopes: unknown;
}

export interface ApproveMcpScopeAccessRequestOptions {
  store: McpConnectionStore;
  /** Registration must reject failed writes; wrap SDK clients with withStrictMcpGrantRegistration. */
  gateway: Pick<GatewayClient, "getBuilder" | "getGrant" | "createGrant">;
  serverOwner?: `0x${string}`;
  serverSigner?: Pick<ServerSigner, "signGrantRegistration">;
  now?: () => Date;
  /**
   * Lifetime of the re-signed grant when the connection has no live grant
   * to inherit an expiry from. Defaults to DEFAULT_MCP_GRANT_TTL_SECONDS
   * (0, perpetual). A live grant's expiry (or perpetuity) always wins.
   */
  grantTtlSeconds?: number;
}

export interface ApproveMcpScopeAccessRequestOutput {
  connection: McpConnectionRecord;
  grantId: string;
  /** Every scope the connection's grant now covers. */
  grantedScopes: string[];
  approvedScopes: string[];
  deniedScopes: string[];
}

/**
 * Owner approves (part of) a pending `request_scope_access` without an
 * external signer: the server signs the grant itself, as the OAuth approve
 * path does.
 *
 * The gateway keeps ONE grant per (owner, grantee) and a new registration
 * replaces its scopes, so the grant is re-signed over the scopes the
 * connection still holds (see `retainedScopes`) plus the approved ones.
 * Signing only the new scopes would silently revoke the old ones.
 */
export async function approveMcpScopeAccessRequest(
  input: ApproveMcpScopeAccessRequestInput,
  options: ApproveMcpScopeAccessRequestOptions,
): Promise<ApproveMcpScopeAccessRequestOutput> {
  const connection = await options.store.getById(input.connectionId);
  if (!connection) throw new McpConnectionNotFoundError(input.connectionId);
  const pending = requirePendingScopeRequest(connection);
  const approvedScopes = parseApprovedScopes(input.scopes, pending);

  const live = await readLiveGrantState(
    connection,
    options.gateway,
    options.now,
  );
  // Keep only what reads serve (record AND gateway), as edit does. A scope on
  // the gateway but not in the record is a write whose local commit was lost;
  // the owner may have denied it since (deny is local and does not touch the
  // gateway), so it is never re-signed. Reads never serve it meanwhile.
  const grantedScopes = sortedUnique([
    ...retainedScopes(connection, live),
    ...approvedScopes,
  ]);

  const decidedAt = nowIso(options.now);
  const deniedScopes = pending.scopes.filter(
    (scope) => !approvedScopes.includes(scope),
  );
  const { connection: updated, grantId } = await writeConnectionGrantScopes(
    connection,
    grantedScopes,
    options,
    live,
    (latest) => ({
      ...latest,
      scopeAccessRequest: undefined,
      scopeAccessDecision: {
        decision: "approved",
        approvedScopes,
        deniedScopes,
        requestedAt: pending.requestedAt,
        decidedAt,
      },
    }),
  );
  return {
    connection: updated,
    grantId,
    grantedScopes,
    approvedScopes,
    deniedScopes,
  };
}

/**
 * Scopes a replacement grant may keep: exactly what reads serve now
 * (`narrowGrants`: the record and the live gateway grant must both cover a
 * scope, wildcards included). Neither side alone is enough: the record can lag
 * a lost commit, and the gateway can hold a scope the owner has since denied.
 */
function retainedScopes(
  connection: McpConnectionRecord,
  live: LiveGrantState,
): string[] {
  if (live.expiry.kind === "none") return [];
  return sortedUnique(
    narrowGrants(connection.grants, live.grants).flatMap(
      (grant) => grant.scopes,
    ),
  );
}

/** Register exact scopes, then commit only over the record version read before signing. */
async function writeConnectionGrantScopes(
  connection: McpConnectionRecord,
  exactScopes: string[],
  options: ApproveMcpScopeAccessRequestOptions,
  liveState?: LiveGrantState,
  finish: (record: McpConnectionRecord) => McpConnectionRecord = (record) =>
    record,
): Promise<{ connection: McpConnectionRecord; grantId: string }> {
  // Approve and edit pass the snapshot their scopes came from, so the version
  // and expiry signed match it (never a newer re-read).
  const live =
    liveState ??
    (await readLiveGrantState(connection, options.gateway, options.now));
  // Approve and edit sign record ∩ live gateway plus the approved scopes; the
  // whole array must still be storable, before any gateway call or store write.
  try {
    assertStorableScopes(exactScopes);
  } catch (err) {
    if (err instanceof McpInvalidScopeError) {
      throw new McpScopeRequestError("INVALID_SCOPE", err.message, 400);
    }
    throw err;
  }
  // Keep the live grant's expiry so approval never extends it (a perpetual
  // live grant stays perpetual). Only a connection with no live grant gets
  // the default lifetime from now.
  const expiresAt =
    live.expiry.kind === "inherit"
      ? live.expiry.expiresAt
      : mcpGrantDefaultExpiry(options.grantTtlSeconds, options.now);

  let grantResult: Awaited<ReturnType<typeof createGrantContract>>;
  try {
    grantResult = await createGrantContract({
      gateway: options.gateway,
      serverOwner: options.serverOwner,
      serverSigner: options.serverSigner,
      body: {
        granteeAddress: connection.granteeAddress,
        scopes: exactScopes,
        grantVersion: live.nextGrantVersion,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
      },
    });
  } catch (err) {
    throw new McpScopeRequestError(
      err instanceof McpGrantRegistrationError && err.retryable
        ? "RETRY"
        : "GRANT_CREATION_FAILED",
      err instanceof Error ? err.message : String(err),
      err instanceof McpGrantRegistrationError && err.retryable ? 409 : 502,
    );
  }
  if (!grantResult.ok) {
    throw new McpScopeRequestError(
      grantResult.status === 409 ? "RETRY" : "GRANT_CREATION_FAILED",
      extractGrantErrorMessage(grantResult.body),
      grantResult.status >= 500 ? 502 : grantResult.status === 409 ? 409 : 400,
      grantResult.body,
    );
  }
  const grantId = (grantResult.body as { grantId?: string }).grantId;
  if (!grantId) {
    throw new McpScopeRequestError(
      "GRANT_CREATION_FAILED",
      "Gateway did not return a grant id.",
      502,
      grantResult.body,
    );
  }

  const updated = await options.store.mutate(connection.id, (latest) => {
    if (
      (latest.revision ?? 0) !== (connection.revision ?? 0) ||
      mcpConnectionStateView(latest) !== mcpConnectionStateView(connection)
    ) {
      throw new McpScopeRequestError(
        "CONCURRENT_UPDATE",
        "The connection changed during the grant write; retry.",
        409,
      );
    }
    return finish({ ...latest, grants: [{ grantId, scopes: exactScopes }] });
  });
  if (!updated) throw new McpConnectionNotFoundError(connection.id);
  return { connection: updated, grantId };
}

/** Owner replaces an approved connection's access with a non-empty subset. */
export async function editMcpConnectionAccess(
  input: { connectionId: string; scopes: unknown },
  options: ApproveMcpScopeAccessRequestOptions,
): Promise<McpConnectionRecord> {
  const connection = await options.store.getById(input.connectionId);
  if (!connection) throw new McpConnectionNotFoundError(input.connectionId);
  if (connection.status !== "approved") {
    throw new McpConnectionStateError(
      connection.id,
      connection.status,
      "approved",
    );
  }
  if (
    !Array.isArray(input.scopes) ||
    input.scopes.length === 0 ||
    !input.scopes.every(
      (scope) => typeof scope === "string" && scope.length > 0,
    )
  ) {
    throw new McpScopeRequestError(
      "INVALID_SCOPE",
      "Provide a non-empty scopes array. Use Disconnect to remove all access.",
    );
  }
  const scopes = sortedUnique(input.scopes as string[]);
  const stored = sortedUnique(
    connection.grants.flatMap((grant) => grant.scopes),
  );
  if (scopes.some((scope) => !stored.includes(scope))) {
    throw new McpScopeRequestError(
      "INVALID_SCOPE",
      "Edits may only remove stored scopes. Request access to add a scope.",
    );
  }
  if (JSON.stringify(scopes) === JSON.stringify(stored)) return connection;
  // The stored grant can lag the gateway (a gateway write accepted, the local
  // commit lost). Judge the edit against the gateway's scopes at the version
  // the write will advance past: the gateway's version check then guarantees
  // nothing lands in between, so an edit can never re-sign a removed scope.
  const live = await readLiveGrantState(
    connection,
    options.gateway,
    options.now,
  );
  const effective = retainedScopes(connection, live);
  if (scopes.some((scope) => !effective.includes(scope))) {
    throw new McpScopeRequestError(
      "RETRY",
      "The connection's access changed on the gateway. Refresh and try again.",
      409,
    );
  }
  return (await writeConnectionGrantScopes(connection, scopes, options, live))
    .connection;
}

/** Owner declines the pending request; the decision stays for the client. */
export async function denyMcpScopeAccessRequest(
  input: { connectionId: string },
  options: McpAnswerRules & {
    store: Pick<McpConnectionStore, "mutate">;
    now?: () => Date;
  },
): Promise<McpConnectionRecord> {
  const decidedAt = nowIso(options.now);
  const updated = await options.store.mutate(input.connectionId, (latest) => {
    const pending = requirePendingScopeRequest(latest);
    const decision: McpScopeAccessDecision = {
      decision: "denied",
      approvedScopes: [],
      deniedScopes: options.isAlwaysOn
        ? withEarlierDenials(
            pending.scopes,
            latest.scopeAccessDecision,
            (scope) =>
              !latest.grants.some((grant) => grantCoversScope(grant, scope)),
          )
        : pending.scopes,
      requestedAt: pending.requestedAt,
      decidedAt,
    };
    return {
      ...latest,
      // An older always-on host may have kept a scope the owner had removed at
      // the Gateway, and one that knows no decisions would read it. Elsewhere
      // a request can name a held scope just because the Gateway was down.
      ...(options.isAlwaysOn && {
        grants: withoutScopes(latest.grants, pending.scopes),
      }),
      scopeAccessRequest: undefined,
      scopeAccessDecision: decision,
    };
  });
  if (!updated) throw new McpConnectionNotFoundError(input.connectionId);
  return updated;
}

function withoutScopes(
  grants: readonly McpConnectionGrant[],
  declined: readonly string[],
): McpConnectionGrant[] {
  return grants.flatMap((grant) => {
    const scopes = grant.scopes.filter((scope) => !declined.includes(scope));
    return scopes.length > 0 ? [{ ...grant, scopes }] : [];
  });
}

function requirePendingScopeRequest(
  connection: McpConnectionRecord,
): McpScopeAccessRequest {
  if (connection.status !== "approved") {
    throw new McpConnectionStateError(
      connection.id,
      connection.status,
      "approved",
    );
  }
  const pending = connection.scopeAccessRequest;
  if (!pending || pending.scopes.length === 0) {
    throw new McpScopeRequestError(
      "NO_PENDING_REQUEST",
      `mcp connection ${connection.id} has no pending scope request`,
      409,
    );
  }
  return pending;
}

/**
 * A scope the owner may approve on a connection: a read scope the SDK accepts,
 * or `write:` plus one concrete agent-memory scope (`memory.<app>`, never a
 * wildcard). MCP clients only ever write memories.
 */
function isApprovableScope(scope: string): boolean {
  if (isPhysicalScope(scope)) return false;
  if (!isWriteScopeEntry(scope)) {
    return (
      ScopeSchema.safeParse(scope).success || streamReadScope(scope) === scope
    );
  }
  const target = scope.slice(WRITE_SCOPE_PREFIX.length);
  return (
    !target.includes("*") &&
    !isSystemScope(target) &&
    isMemoryScope(target) &&
    ScopeSchema.safeParse(target).success
  );
}

function parseApprovedScopes(
  value: unknown,
  pending: McpScopeAccessRequest,
): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new McpScopeRequestError(
      "SCOPES_REQUIRED",
      "Approve requires a non-empty scopes array; use deny to decline all.",
    );
  }
  const scopes: string[] = [];
  for (const raw of value) {
    const scope = typeof raw === "string" ? raw.trim() : "";
    if (!isApprovableScope(scope)) {
      throw new McpScopeRequestError(
        "INVALID_SCOPE",
        `Invalid scope: ${JSON.stringify(raw)}`,
      );
    }
    if (!pending.scopes.includes(scope)) {
      throw new McpScopeRequestError(
        "SCOPE_NOT_REQUESTED",
        `Scope ${scope} is not part of the pending request`,
      );
    }
    if (!scopes.includes(scope)) scopes.push(scope);
  }
  return scopes.sort();
}

interface LiveGrantState {
  /** Each grant the gateway holds live now, with its own scopes. */
  grants: LiveGrant[];
  nextGrantVersion: string;
  /**
   * The expiry approval must carry over so it never extends access:
   * `inherit` when a live (unrevoked) grant exists, with its unix-seconds
   * expiry or undefined when it is perpetual; `none` when there is no live
   * grant to inherit from.
   */
  expiry: { kind: "inherit"; expiresAt?: number } | { kind: "none" };
}

/**
 * Read what the gateway holds for this connection's grantee: the scopes the
 * replacement grant must keep, the version counter it must advance past, and
 * the expiry it must not outlive. A revoked grant contributes its version but
 * no scopes, so approval never resurrects access the owner already pulled.
 */
async function readLiveGrantState(
  connection: McpConnectionRecord,
  gateway: Pick<GatewayClient, "getGrant">,
  now?: () => Date,
): Promise<LiveGrantState> {
  const grantIds = sortedUnique(
    connection.grants.map((grant) => grant.grantId),
  );
  let maxVersion = 0n;
  let anyLive = false;
  let anyPerpetual = false;
  let expiresAt: number | undefined;
  const looked: {
    grantId: string;
    live: NonNullable<Awaited<ReturnType<typeof gateway.getGrant>>>;
  }[] = [];
  for (const grantId of grantIds) {
    let live: Awaited<ReturnType<typeof gateway.getGrant>>;
    try {
      live = await gateway.getGrant(grantId);
    } catch (err) {
      throw new McpScopeRequestError(
        "GATEWAY_UNAVAILABLE",
        `Could not read grant ${grantId}: ${err instanceof Error ? err.message : String(err)}`,
        502,
      );
    }
    if (!live) continue;
    const version = parseUint(live.grantVersion);
    if (version !== null && version > maxVersion) maxVersion = version;
    looked.push({ grantId, live });
  }
  // One clock reading after ALL the lookups: a grant that expired while a
  // later lookup ran must not pass its scopes on. Only a grant that is live
  // now does; a revoked, expired or missing one counts as never granted.
  const checkedAt = nowMs(now);
  const liveGrants: LiveGrant[] = [];
  for (const { grantId, live } of looked) {
    try {
      assertGatewayGrantShape(live);
    } catch {
      throw new McpScopeRequestError(
        "GATEWAY_UNAVAILABLE",
        `Malformed grant ${grantId}`,
        502,
      );
    }
    const result = gatewayGrantLiveness(live, checkedAt);
    if (result.status !== "live") continue;
    liveGrants.push({ grantId, scopes: [...live.scopes] });
    anyLive = true;
    if (result.unixSeconds === null) {
      anyPerpetual = true;
    } else {
      const seconds = Number(result.unixSeconds);
      if (!Number.isSafeInteger(seconds) || seconds <= 0) {
        throw new McpScopeRequestError(
          "GATEWAY_UNAVAILABLE",
          `Grant ${grantId} has an expiry that cannot be carried over`,
          502,
        );
      }
      expiresAt =
        expiresAt === undefined ? seconds : Math.max(expiresAt, seconds);
    }
  }
  return {
    grants: liveGrants,
    nextGrantVersion: (maxVersion + 1n).toString(),
    expiry: !anyLive
      ? { kind: "none" }
      : anyPerpetual
        ? { kind: "inherit" }
        : { kind: "inherit", expiresAt },
  };
}

function parseUint(value: unknown): bigint | null {
  if (typeof value !== "string" || !/^\d+$/u.test(value)) return null;
  return BigInt(value);
}

/**
 * The connection's grants that are still live at the gateway (present, not
 * revoked, not expired), each with the scopes the gateway holds for it now.
 * Looked up in parallel, one `getGrant` per grant. Not approved, no grants, or
 * any failed lookup gives none, so callers fail closed. A connection token
 * outlives its grants, so a feature that reveals data must check this first
 * and cut the stored scopes down with `narrowGrants`.
 */
export async function liveMcpGrants(
  connection: McpConnectionRecord,
  gateway: Pick<GatewayClient, "getGrant"> | undefined,
  now: () => Date = () => new Date(),
): Promise<LiveGrant[]> {
  // No gateway means no authority to say a grant still stands: no grants.
  if (!gateway) return [];
  return lookUpLiveMcpGrants(connection, gateway, now).catch(() => []);
}

/** `liveMcpGrants` that rejects when a lookup fails. */
export async function lookUpLiveMcpGrants(
  connection: McpConnectionRecord,
  gateway: Pick<GatewayClient, "getGrant">,
  now: () => Date = () => new Date(),
): Promise<LiveGrant[]> {
  const grantIds = sortedUnique(
    connection.grants.map((grant) => grant.grantId),
  );
  if (connection.status !== "approved") return [];
  const looked = await Promise.all(
    grantIds.map(async (grantId) => ({
      grantId,
      live: await gateway.getGrant(grantId),
    })),
  );
  // One clock reading after ALL the lookups: a grant that expired while a
  // later lookup ran is not live.
  const checkedAt = now().getTime();
  return looked.flatMap(({ grantId, live }) => {
    if (!live) return [];
    assertGatewayGrantShape(live);
    return gatewayGrantLiveness(live, checkedAt).status === "live"
      ? [{ grantId, scopes: [...live.scopes] }]
      : [];
  });
}

/** True when the connection has grants and every one is live. */
export async function areMcpConnectionGrantsLive(
  connection: McpConnectionRecord,
  gateway: Pick<GatewayClient, "getGrant">,
  now: () => Date = () => new Date(),
): Promise<boolean> {
  const live = await liveMcpGrants(connection, gateway, now);
  return (
    live.length > 0 &&
    live.length === sortedUnique(connection.grants.map((g) => g.grantId)).length
  );
}

function sortedUnique(values: Iterable<string>): string[] {
  return Array.from(new Set(values)).sort();
}

export interface RevokeMcpConnectionOptions {
  store: McpConnectionStore;
  now?: () => Date;
}

export async function revokeMcpConnection(
  connectionId: string,
  options: RevokeMcpConnectionOptions,
): Promise<McpConnectionRecord> {
  const existing = await options.store.getById(connectionId);
  if (!existing) throw new McpConnectionNotFoundError(connectionId);
  if (existing.status === "revoked") return existing;
  const revokedAt = nowIso(options.now);
  // The refresh token outlives the access token by weeks, so a revoke that
  // left it in place would hand the holder a fresh bearer minutes later.
  const updated = await options.store.update(connectionId, {
    status: "revoked",
    revokedAt,
    ...CLEARED_REFRESH_FAMILY,
  });
  if (!updated) throw new McpConnectionNotFoundError(connectionId);
  return updated;
}

/**
 * Public representation of a connection — never includes the encrypted
 * private key or token hash. Safe to return to owner clients (Vana Web).
 */
export interface McpConnectionView {
  id: string;
  displayName: string;
  granteeAddress: `0x${string}`;
  status: "pending" | "approved" | "revoked";
  grants: McpConnectionGrant[];
  /** Every scope the connection's grants cover, deduplicated and sorted. */
  grantedScopes: string[];
  /** Scopes the MCP client is still asking for, if any. */
  scopeAccessRequest?: McpScopeAccessRequestView;
  /** Owner's answer to the most recent scope request. */
  scopeAccessDecision?: McpScopeAccessDecision;
  createdAt: string;
  approvedAt?: string;
  revokedAt?: string;
  lastUsedAt?: string;
}

/** A scope request without its read token, for anything that leaves the server. */
export function toMcpScopeAccessRequestView(
  request: McpScopeAccessRequest,
): McpScopeAccessRequestView {
  return {
    scopes: request.scopes,
    ...(request.reason !== undefined ? { reason: request.reason } : {}),
    requestedAt: request.requestedAt,
  };
}

export function toMcpConnectionView(
  record: McpConnectionRecord,
): McpConnectionView {
  return {
    id: record.id,
    displayName: record.displayName,
    granteeAddress: record.granteeAddress,
    status: record.status,
    grants: record.grants,
    grantedScopes: sortedUnique(record.grants.flatMap((grant) => grant.scopes)),
    scopeAccessRequest: record.scopeAccessRequest
      ? toMcpScopeAccessRequestView(record.scopeAccessRequest)
      : undefined,
    scopeAccessDecision: record.scopeAccessDecision,
    createdAt: record.createdAt,
    approvedAt: record.approvedAt,
    revokedAt: record.revokedAt,
    lastUsedAt: record.lastUsedAt,
  };
}

/** One connection as the owner sees it; throws when the id is unknown. */
export async function getMcpConnectionView(
  connectionId: string,
  store: McpConnectionStore,
): Promise<McpConnectionView> {
  const record = await store.getById(connectionId);
  if (!record) throw new McpConnectionNotFoundError(connectionId);
  return toMcpConnectionView(record);
}

export async function listMcpConnectionViews(
  store: McpConnectionStore,
): Promise<McpConnectionView[]> {
  const records = await store.list();
  return records.map(toMcpConnectionView);
}

export interface CreateMcpOAuthAuthorizationInput {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope?: string;
  state?: string;
  /** Listener the authorize request arrived on; binds the connection to it. */
  ingress?: McpIngress;
  /** From the client's registration; names the connection. */
  clientName?: string;
  clientUri?: string;
}

/** Connection label when the client never told this server its name. */
const DEFAULT_MCP_CLIENT_NAME = "MCP client";

export interface CreateMcpOAuthAuthorizationOptions {
  connectionStore: McpConnectionStore;
  authorizationStore: McpOAuthAuthorizationStore;
  publicOrigin: string;
  now?: () => Date;
}

export interface CreateMcpOAuthAuthorizationOutput {
  authorizationId: string;
  connectionId: string;
  granteeAddress: `0x${string}`;
  expiresAt: string;
}

export class McpOAuthAuthorizationError extends Error {
  constructor(
    public code: string,
    message: string,
    public status = 400,
    public body?: unknown,
  ) {
    super(message);
    this.name = "McpOAuthAuthorizationError";
  }
}

/** A scope no grant may store. A 400 on every route that stores scopes. */
export class McpInvalidScopeError extends McpOAuthAuthorizationError {
  constructor(scope: unknown) {
    super("invalid_scope", `Invalid scope: ${JSON.stringify(scope)}`);
  }
}

/**
 * The one check for scopes about to be stored on a connection, whichever
 * route they arrive by. A read entry must name something (never blank or a
 * bare "*"); a `write:` entry must be one concrete memory scope.
 */
export function assertStorableScopes(scopes: readonly unknown[]): void {
  for (const scope of scopes) {
    const bad =
      typeof scope !== "string" ||
      scope.trim() === "" ||
      scope === "*" ||
      (isWriteScopeEntry(scope) && !isApprovableScope(scope));
    if (bad) throw new McpInvalidScopeError(scope);
  }
}

/** Checks an authorize request and builds its pending records. Stores nothing. */
export async function buildMcpOAuthAuthorization(
  input: CreateMcpOAuthAuthorizationInput,
  options: Pick<CreateMcpOAuthAuthorizationOptions, "publicOrigin" | "now">,
): Promise<{
  connection: McpConnectionRecord;
  authorization: McpOAuthAuthorizationRecord;
}> {
  if (!input.clientId.trim()) {
    throw new McpOAuthAuthorizationError(
      "invalid_client",
      "client_id is required",
    );
  }
  if (!input.redirectUri.trim()) {
    throw new McpOAuthAuthorizationError(
      "invalid_request",
      "redirect_uri is required",
    );
  }
  if (!isAllowedOAuthRedirectUri(input.redirectUri)) {
    throw new McpOAuthAuthorizationError(
      "invalid_request",
      "redirect_uri is not an allowed redirect URI",
    );
  }
  if (!input.codeChallenge.trim()) {
    throw new McpOAuthAuthorizationError(
      "invalid_request",
      "code_challenge is required",
    );
  }
  if (input.codeChallengeMethod !== "S256") {
    throw new McpOAuthAuthorizationError(
      "invalid_request",
      "Only S256 PKCE is supported",
    );
  }

  const now = options.now ? options.now() : new Date();
  const expiresAt = new Date(
    now.getTime() + OAUTH_AUTHORIZATION_TTL_MS,
  ).toISOString();
  const { record: connection, output: created } = await buildMcpConnection(
    {
      displayName: input.clientName ?? DEFAULT_MCP_CLIENT_NAME,
      ingress: input.ingress,
      clientId: input.clientId,
    },
    {
      publicOrigin: options.publicOrigin,
      now: () => now,
    },
  );
  const authorization: McpOAuthAuthorizationRecord = {
    id: randomId(),
    clientId: input.clientId,
    ...(input.clientName ? { clientName: input.clientName } : {}),
    ...(input.clientUri ? { clientUri: input.clientUri } : {}),
    redirectUri: input.redirectUri,
    codeChallenge: input.codeChallenge,
    codeChallengeMethod: "S256",
    ...(input.scope ? { scope: input.scope } : {}),
    ...(input.state ? { state: input.state } : {}),
    connectionId: created.connectionId,
    granteeAddress: created.granteeAddress,
    status: "pending",
    createdAt: now.toISOString(),
    expiresAt,
  };

  return { connection, authorization };
}

export async function createMcpOAuthAuthorization(
  input: CreateMcpOAuthAuthorizationInput,
  options: CreateMcpOAuthAuthorizationOptions,
): Promise<CreateMcpOAuthAuthorizationOutput> {
  const { connection, authorization } = await buildMcpOAuthAuthorization(
    input,
    options,
  );
  await replacePendingOAuthConnections(
    options.connectionStore,
    input.clientId,
    Date.parse(authorization.createdAt) - OAUTH_AUTHORIZATION_TTL_MS,
    connection,
  );
  await options.authorizationStore.create(authorization);

  return {
    authorizationId: authorization.id,
    connectionId: authorization.connectionId,
    granteeAddress: authorization.granteeAddress,
    expiresAt: authorization.expiresAt,
  };
}

async function replacePendingOAuthConnections(
  store: McpConnectionStore,
  clientId: string,
  expiredBefore: number,
  replacement: McpConnectionRecord,
): Promise<void> {
  if (store.replacePendingOAuthConnections) {
    await store.replacePendingOAuthConnections(
      clientId,
      expiredBefore,
      replacement,
    );
    return;
  }

  const previous = pendingOAuthReplacements.get(store) ?? Promise.resolve();
  const operation = previous.then(async () => {
    for (const connection of await store.list()) {
      const expired = Date.parse(connection.createdAt) <= expiredBefore;
      if (
        connection.status !== "pending" ||
        !connection.clientId ||
        (connection.clientId !== clientId && !expired)
      ) {
        continue;
      }
      await store.mutate(connection.id, (latest) =>
        latest.status === "pending"
          ? {
              ...latest,
              status: "revoked",
              revokedAt: replacement.createdAt,
            }
          : latest,
      );
    }
    await store.create(replacement);
  });
  pendingOAuthReplacements.set(
    store,
    operation.then(
      () => undefined,
      () => undefined,
    ),
  );
  await operation;
}

/** A superseded or removed authorization has a revoked connection; refuse it. */
function requireLive(connection: McpConnectionRecord | null): void {
  if (connection?.status !== "revoked") return;
  throw new McpOAuthAuthorizationError(
    "invalid_state",
    "MCP OAuth authorization was superseded or removed; connect again",
  );
}

export interface McpOAuthAuthorizationView {
  id: string;
  clientId: string;
  clientName?: string;
  clientUri?: string;
  redirectUri: string;
  scope?: string;
  state?: string;
  connectionId: string;
  granteeAddress: `0x${string}`;
  status: McpOAuthAuthorizationRecord["status"];
  createdAt: string;
  expiresAt: string;
}

export function toMcpOAuthAuthorizationView(
  record: McpOAuthAuthorizationRecord,
): McpOAuthAuthorizationView {
  return {
    id: record.id,
    clientId: record.clientId,
    ...(record.clientName ? { clientName: record.clientName } : {}),
    ...(record.clientUri ? { clientUri: record.clientUri } : {}),
    redirectUri: record.redirectUri,
    ...(record.scope ? { scope: record.scope } : {}),
    ...(record.state ? { state: record.state } : {}),
    connectionId: record.connectionId,
    granteeAddress: record.granteeAddress,
    status: record.status,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
  };
}

export interface ApproveMcpOAuthAuthorizationInput {
  authorizationId: string;
  grants: McpConnectionGrant[];
}

export interface ApproveMcpOAuthAuthorizationScopesInput {
  authorizationId: string;
  scopes: string[];
  expiresAt?: number;
  nonce?: number;
}

export interface ApproveMcpOAuthAuthorizationOptions {
  connectionStore: McpConnectionStore;
  authorizationStore: McpOAuthAuthorizationStore;
  now?: () => Date;
}

export interface ApproveMcpOAuthAuthorizationOutput {
  redirectTo: string;
  authorizationCode: string;
}

export async function approveMcpOAuthAuthorization(
  input: ApproveMcpOAuthAuthorizationInput,
  options: ApproveMcpOAuthAuthorizationOptions,
): Promise<ApproveMcpOAuthAuthorizationOutput> {
  const record = await options.authorizationStore.getById(
    input.authorizationId,
  );
  if (!record) {
    throw new McpOAuthAuthorizationError(
      "not_found",
      `mcp oauth authorization ${input.authorizationId} not found`,
    );
  }
  if (record.status !== "pending") {
    throw new McpOAuthAuthorizationError(
      "invalid_state",
      `mcp oauth authorization ${input.authorizationId} is ${record.status}; expected pending`,
    );
  }
  if (
    Date.parse(record.expiresAt) <= (options.now?.() ?? new Date()).getTime()
  ) {
    await options.authorizationStore.update(record.id, { status: "expired" });
    throw new McpOAuthAuthorizationError(
      "expired",
      "MCP OAuth authorization expired before approval",
    );
  }
  if (input.grants.length === 0) {
    throw new McpOAuthAuthorizationError(
      "grants_required",
      "Approve requires at least one grant",
    );
  }
  requireLive(await options.connectionStore.getById(record.connectionId));

  await approveMcpConnection(
    { connectionId: record.connectionId, grants: input.grants },
    { store: options.connectionStore, now: options.now },
  );

  const authorizationCode = randomToken();
  const authorizationCodeHash =
    await hashMcpOAuthAuthorizationCode(authorizationCode);
  const approvedAt = (options.now ? options.now() : new Date()).toISOString();
  await options.authorizationStore.update(record.id, {
    status: "approved",
    approvedAt,
    authorizationCodeHash,
  });

  const redirectTo = new URL(record.redirectUri);
  redirectTo.searchParams.set("code", authorizationCode);
  if (record.state) {
    redirectTo.searchParams.set("state", record.state);
  }

  return { redirectTo: redirectTo.toString(), authorizationCode };
}

export interface ApproveMcpOAuthAuthorizationScopesOptions extends ApproveMcpOAuthAuthorizationOptions {
  gateway: Pick<GatewayClient, "getBuilder" | "createGrant">;
  gatewayConfig: DataPortabilityGatewayConfig;
  gatewayUrl: string;
  serverOwner?: `0x${string}`;
  serverSigner?: Pick<ServerSigner, "signGrantRegistration">;
  fetch?: typeof fetch;
  /**
   * Lifetime of the signed grant when the approve body names no
   * `expiresAt`. Defaults to DEFAULT_MCP_GRANT_TTL_SECONDS (0,
   * perpetual).
   */
  grantTtlSeconds?: number;
}

export async function approveMcpOAuthAuthorizationWithScopes(
  input: ApproveMcpOAuthAuthorizationScopesInput,
  options: ApproveMcpOAuthAuthorizationScopesOptions,
): Promise<ApproveMcpOAuthAuthorizationOutput> {
  const record = await options.authorizationStore.getById(
    input.authorizationId,
  );
  if (!record) {
    throw new McpOAuthAuthorizationError(
      "not_found",
      `mcp oauth authorization ${input.authorizationId} not found`,
      404,
    );
  }
  if (!Array.isArray(input.scopes) || input.scopes.length === 0) {
    throw new McpOAuthAuthorizationError(
      "scopes_required",
      "Approve requires at least one scope",
    );
  }
  // Read entries are signed as before. A `write:` entry follows the same rule
  // as a scope-request approval: one concrete scope, never a wildcard, since
  // `remember` makes a write grant on this connection usable.
  // A bare "*" or an empty entry names no source; it must never be stored.
  assertStorableScopes(input.scopes);

  const connection = await options.connectionStore.getById(record.connectionId);
  if (!connection) {
    throw new McpOAuthAuthorizationError(
      "connection_not_found",
      `mcp connection ${record.connectionId} not found`,
      404,
    );
  }
  requireLive(connection);

  try {
    await ensureMcpGranteeRegistered({
      connection,
      gateway: options.gateway,
      gatewayConfig: options.gatewayConfig,
      gatewayUrl: options.gatewayUrl,
      appUrl: appUrlFromOAuthRedirectUri(record.redirectUri, record.clientId),
      fetch: options.fetch,
    });
  } catch (err) {
    if (err instanceof McpGranteeRegistrationError) {
      throw new McpOAuthAuthorizationError(
        err.code,
        err.message,
        err.status ?? 502,
        err.body,
      );
    }
    throw err;
  }

  const expiresAt =
    input.expiresAt ??
    mcpGrantDefaultExpiry(options.grantTtlSeconds, options.now);
  const grantResult = await createGrantContract({
    gateway: options.gateway,
    serverOwner: options.serverOwner,
    serverSigner: options.serverSigner,
    body: {
      granteeAddress: connection.granteeAddress,
      scopes: input.scopes,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      ...(input.nonce !== undefined ? { nonce: input.nonce } : {}),
    },
  });
  if (!grantResult.ok) {
    throw new McpOAuthAuthorizationError(
      "grant_creation_failed",
      extractGrantErrorMessage(grantResult.body),
      grantResult.status,
      grantResult.body,
    );
  }

  const grantId = (grantResult.body as { grantId?: string }).grantId;
  if (!grantId) {
    throw new McpOAuthAuthorizationError(
      "grant_creation_failed",
      "Personal Server did not return a grant id.",
      500,
      grantResult.body,
    );
  }

  return approveMcpOAuthAuthorization(
    {
      authorizationId: input.authorizationId,
      grants: [
        {
          grantId,
          scopes: input.scopes,
        },
      ],
    },
    options,
  );
}

export interface RedeemMcpOAuthAuthorizationCodeInput {
  authorizationCode: string;
  codeVerifier: string;
  clientId: string;
  redirectUri: string;
}

export interface RedeemMcpOAuthAuthorizationCodeOptions {
  authorizationStore: McpOAuthAuthorizationStore;
  connectionStore: McpConnectionStore;
  now?: () => Date;
}

export interface McpOAuthTokenOutput {
  accessToken: string;
  /** Presented to `grant_type=refresh_token` for the next pair. Single use. */
  refreshToken: string;
  /** Seconds until the bearer stops resolving — RFC 6749 `expires_in`. */
  expiresIn: number;
  scope?: string;
}

export type RedeemMcpOAuthAuthorizationCodeOutput = McpOAuthTokenOutput;

export async function redeemMcpOAuthAuthorizationCode(
  input: RedeemMcpOAuthAuthorizationCodeInput,
  options: RedeemMcpOAuthAuthorizationCodeOptions,
): Promise<RedeemMcpOAuthAuthorizationCodeOutput> {
  const codeHash = await hashMcpOAuthAuthorizationCode(input.authorizationCode);
  const record = await options.authorizationStore.getByCodeHash(codeHash);
  if (!record) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "Unknown MCP authorization code",
    );
  }
  if (record.status !== "approved") {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP authorization code has already been used or is not approved",
    );
  }
  if (record.clientId !== input.clientId) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "client_id does not match authorization request",
    );
  }
  if (record.redirectUri !== input.redirectUri) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "redirect_uri does not match authorization request",
    );
  }
  if (
    Date.parse(record.expiresAt) <= (options.now?.() ?? new Date()).getTime()
  ) {
    await options.authorizationStore.update(record.id, { status: "expired" });
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP authorization code expired",
    );
  }
  if (
    !(await verifyPkceS256({
      codeVerifier: input.codeVerifier,
      expectedChallenge: record.codeChallenge,
    }))
  ) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "PKCE verification failed",
    );
  }

  const issued = await issueMcpTokenPair(
    {
      connectionId: record.connectionId,
      clientId: record.clientId,
      issuedAtMs: nowMs(options.now),
    },
    options.connectionStore,
  );
  if (!issued) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP connection for authorization no longer exists",
    );
  }

  await options.authorizationStore.update(record.id, {
    status: "redeemed",
    redeemedAt: (options.now ? options.now() : new Date()).toISOString(),
  });

  return {
    ...issued,
    ...(record.scope ? { scope: record.scope } : {}),
  };
}

export interface RefreshMcpOAuthTokenInput {
  refreshToken: string;
  clientId: string;
}

export interface RefreshMcpOAuthTokenOptions {
  connectionStore: McpConnectionStore;
  now?: () => Date;
}

/**
 * RFC 6749 §6 refresh grant with RFC 9700 §4.14.2 rotation: every exchange
 * mints a new pair and retires the presented refresh token, so the MCP client
 * renews silently instead of re-consenting once an hour.
 */
export async function refreshMcpOAuthToken(
  input: RefreshMcpOAuthTokenInput,
  options: RefreshMcpOAuthTokenOptions,
): Promise<McpOAuthTokenOutput> {
  const presentedHash = await hashMcpRefreshToken(input.refreshToken);
  const connection =
    await options.connectionStore.getByRefreshTokenHash(presentedHash);
  if (!connection) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "Unknown MCP refresh token",
    );
  }

  // Reuse detection. A rotated-out token still matching means two holders have
  // the family — the legitimate client and a thief — and we cannot tell which
  // one is calling, so the whole family dies. The access token keeps its own
  // expiry: cutting it short would only punish the client that behaved.
  if (connection.refreshTokenHash !== presentedHash) {
    await options.connectionStore.update(connection.id, CLEARED_REFRESH_FAMILY);
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP refresh token was already rotated; the refresh family is revoked",
    );
  }

  if (connection.status !== "approved") {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP connection is not approved",
    );
  }
  if (connection.clientId !== input.clientId) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "client_id does not match the issued refresh token",
    );
  }
  if (isMcpRefreshExpired(connection, nowMs(options.now))) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP refresh token expired",
    );
  }

  const issued = await issueMcpTokenPair(
    {
      connectionId: connection.id,
      clientId: input.clientId,
      issuedAtMs: nowMs(options.now),
      retiredRefreshHash: presentedHash,
    },
    options.connectionStore,
  );
  if (!issued) {
    throw new McpOAuthAuthorizationError(
      "invalid_grant",
      "MCP connection no longer exists",
    );
  }

  return issued;
}

interface IssueMcpTokenPairInput {
  connectionId: string;
  clientId: string;
  issuedAtMs: number;
  /** Hash of the refresh token this pair replaces, kept for reuse detection. */
  retiredRefreshHash?: string;
}

/**
 * Mint one access/refresh pair. The rotation is a single store `update`, so a
 * concurrent refresh either sees the old pair or the new one — never a
 * connection with the old refresh already dead and no new one issued.
 */
async function issueMcpTokenPair(
  input: IssueMcpTokenPairInput,
  store: McpConnectionStore,
): Promise<Omit<McpOAuthTokenOutput, "scope"> | null> {
  const accessToken = randomToken();
  const refreshToken = randomToken();

  const updated = await store.update(input.connectionId, {
    clientId: input.clientId,
    tokenHash: await hashConnectionToken(accessToken),
    tokenExpiresAt: mcpTokenExpiry(input.issuedAtMs),
    refreshTokenHash: await hashMcpRefreshToken(refreshToken),
    previousRefreshTokenHash: input.retiredRefreshHash,
    refreshExpiresAt: mcpRefreshExpiry(input.issuedAtMs),
  });
  if (!updated) return null;

  return {
    accessToken,
    refreshToken,
    expiresIn: Math.floor(MCP_TOKEN_TTL_MS / 1000),
  };
}

/** Domain-separated so a refresh token can never resolve as a bearer. */
async function hashMcpRefreshToken(token: string): Promise<string> {
  return hashConnectionToken(`mcp-oauth-refresh:${token}`);
}

async function hashMcpOAuthAuthorizationCode(code: string): Promise<string> {
  return hashConnectionToken(`mcp-oauth-code:${code}`);
}

export async function verifyPkceS256(input: {
  codeVerifier: string;
  expectedChallenge: string;
}): Promise<boolean> {
  const data = new TextEncoder().encode(input.codeVerifier);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return bytesToBase64Url(new Uint8Array(digest)) === input.expectedChallenge;
}

function extractGrantErrorMessage(body: unknown): string {
  if (body && typeof body === "object") {
    const record = body as Record<string, unknown>;
    if (typeof record.message === "string") return record.message;
    const nested = record.error;
    if (nested && typeof nested === "object") {
      const message = (nested as Record<string, unknown>).message;
      if (typeof message === "string") return message;
    }
  }
  return "Could not create MCP grant";
}
