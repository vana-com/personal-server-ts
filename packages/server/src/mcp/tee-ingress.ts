import { Hono } from "hono";
import type { Context } from "hono";
import { isAddress, type Address } from "viem";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  asksToWrite,
  handleMcpHandshake,
  includesMcpGrants,
  isMcpApprovalRepeated,
  isMcpHandshake,
  McpOAuthConflictError,
  McpScopeRequestError,
  parseScopeAccessRequestArguments,
  toMcpConnectionView,
  toMcpOAuthAuthorizationView,
  type McpCheckedGrants,
  type McpConnectionGrant,
  type McpConnectionRecord,
  type McpOAuthTransactions,
  type McpProfile,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { authenticateRequest } from "@opendatalabs/personal-server-ts-core/auth";
import {
  ExpiredTokenError,
  ProtocolError,
} from "@opendatalabs/personal-server-ts-core/errors";
import { mcpOAuthRoutes } from "../routes/mcp.js";
import { createBodyLimit } from "../middleware/body-limit.js";
import type { McpDurableState, McpOwnerBinding } from "./durable-state.js";
import { isGrantList, McpGrantRejectedError } from "./grants.js";
import { ingressCors, type IngressCorsSettings } from "./ingress-cors.js";
import { durableIngressStore, type IngressStore } from "./ingress-store.js";

/** Stable, non-retryable code for a caller whose owner withdrew enclave access
 * (server deregistered, identity epoch bumped, delegation revoked). Retrying
 * cannot help; the owner has to approve this enclave again. */
export const OWNER_ACCESS_REVOKED_CODE = "OWNER_ACCESS_REVOKED";
/** A management claim authorizes one request; the signer picks its own `exp`,
 * so cap what a captured header is worth rather than trusting that choice. */
const MAX_CLAIM_AGE_SECONDS = 300;
const OWNER_ACCESS_REVOKED_MESSAGE =
  "Owner access to this enclave was revoked; ask the owner to approve it again";

export function parseMcpScopeAccessRequest(
  body: unknown,
): { scopes: string[]; reason?: string } | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const message = body as Record<string, unknown>;
  if (
    message.jsonrpc !== "2.0" ||
    (typeof message.id !== "string" && typeof message.id !== "number") ||
    message.method !== "tools/call"
  )
    return null;
  const params = message.params;
  if (!params || typeof params !== "object" || Array.isArray(params))
    return null;
  const call = params as Record<string, unknown>;
  if (call.name !== "request_scope_access") return null;
  return parseScopeAccessRequestArguments(call.arguments);
}

/** Thrown by `dispatch`/`ownerReady` providers when the live protocol identity
 * shows the owner no longer authorizes this enclave. */
export class McpOwnerAccessRevokedError extends Error {
  constructor() {
    super(OWNER_ACCESS_REVOKED_MESSAGE);
    this.name = "McpOwnerAccessRevokedError";
  }
}

/** One writer's durable state, or state shared by several front doors. */
export type TeeMcpIngressState =
  | { state: McpDurableState; transactions?: undefined }
  | { transactions: McpOAuthTransactions; state?: undefined };

export type TeeMcpIngressDeps = TeeMcpIngressHooks & TeeMcpIngressState;

export interface TeeMcpIngressHooks extends IngressCorsSettings {
  origin: string;
  allowedRedirectUris: string[];
  allowNativeCallbacks?: boolean;
  gateway: GatewayClient;
  registerGrantee(
    connection: McpConnectionRecord,
    redirectUri: string,
  ): Promise<void>;
  /** Returns only live grants. An indeterminate lookup must throw. */
  verifyCurrentGrants?(
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
  ): Promise<McpConnectionGrant[]>;
  verifyGrants(
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
    grants: McpConnectionGrant[],
  ): Promise<void>;
  dispatch(
    request: Request,
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
  ): Promise<Response>;
  /** What `dispatch` offers: the handshake is answered here. Default: all. */
  profile?: McpProfile;
  ownerActivity?(owner: Address): Promise<readonly unknown[]>;
  /** After grant verification and before either approval commits. */
  admitApproval?(binding: McpOwnerBinding): Promise<Response | undefined>;
  /** After grant verification and before a scope request can change state. */
  admitCall?(
    binding: McpOwnerBinding,
    message: unknown,
    connection: McpConnectionRecord,
  ): Promise<Response | undefined>;
  ownerReady?(binding: McpOwnerBinding): Promise<boolean>;
}

function hostedRedirects(deps: TeeMcpIngressHooks) {
  const allowed = new Set(deps.allowedRedirectUris);
  // Match Claude Code and Codex literally. Normalization would admit aliases,
  // userinfo or extra paths. Client names are self-asserted.
  function nativeCallback(uri: string): string | undefined {
    if (!deps.allowNativeCallbacks) return;
    const match =
      /^http:\/\/(localhost|127\.0\.0\.1|\[::1\]):([1-9]\d{0,4})(\/callback(?:\/[A-Za-z0-9_-]{12})?)$/.exec(
        uri,
      );
    if (!match || Number(match[2]) > 65535) return;
    return match[1] + match[3]!;
  }
  return {
    registration(uris: string[]) {
      if (uris.length === 1 && nativeCallback(uris[0]!)) return true;
      return uris.length > 0 && uris.every((uri) => allowed.has(uri));
    },
    authorization(uri: string, registered: string[] | undefined) {
      if (allowed.has(uri)) return !registered || registered.includes(uri);
      // RFC 8252 §7.3 permits a new listener port. Redemption still checks
      // the complete URI from this authorization, including that port.
      const callback = nativeCallback(uri);
      return (
        !!callback &&
        registered?.length === 1 &&
        nativeCallback(registered[0]!) === callback
      );
    },
  };
}

/** Public MCP ingress for the hosted front door. */
export function createTeeMcpIngress(deps: TeeMcpIngressDeps): Hono {
  const app = new Hono();
  const store: IngressStore =
    deps.transactions ?? durableIngressStore(deps.state);
  // Connecting with nothing shared yet needs a host that tells "none" from
  // "ended", which only the current-grant check does.
  const canShareNothing = !!(deps.transactions && deps.verifyCurrentGrants);
  // Transactions are safe against each other; only the one-writer state needs
  // its multi-step updates put one after another.
  const exclusive = <T>(operation: () => Promise<T>): Promise<T> =>
    deps.transactions ? operation() : deps.state.exclusive(operation);
  app.use("*", createBodyLimit(256 * 1024));
  app.use("*", ingressCors(deps));
  app.use("*", async (c, next) => {
    c.header("Cache-Control", "no-store");
    c.header("X-Content-Type-Options", "nosniff");
    await next();
  });
  // One ingress writer serializes the core engine's multi-step OAuth updates.
  app.use("/mcp/oauth/*", (_, next) => exclusive(next));
  // The front door serves many owners. Scope each answer to the signer
  // and the connection's durable owner binding.
  if (deps.ownerActivity) {
    const list = deps.ownerActivity;
    app.get("/v1/mcp/activity", async (c) => {
      const owner = await authorizeOwner(c, deps.origin);
      if (owner instanceof Response) return owner;
      return c.json({ activity: await list(owner) });
    });
  }
  app.get("/v1/mcp/connections", async (c) => {
    const owner = await authorizeOwner(c, deps.origin);
    if (owner instanceof Response) return owner;
    const owned = await store.ownerConnections(owner);
    return c.json({
      capabilities: { widen: true },
      connections: owned.map(toMcpConnectionView),
    });
  });
  app.post("/v1/mcp/connections/:id/approve", async (c) => {
    const owner = await authorizeOwner(c, deps.origin);
    if (owner instanceof Response) return owner;

    return exclusive(async () => {
      let body: {
        grants?: unknown;
        reviewedScopes?: unknown;
        requestedAt?: unknown;
        decidedAt?: unknown;
      };
      try {
        body = await c.req.json();
      } catch {
        return c.json({ error: "Invalid JSON" }, 400);
      }
      if (!isGrantList(body.grants))
        return c.json({ error: "Grants required" }, 400);
      const { reviewedScopes } = body;
      if (reviewedScopes !== undefined && !isScopeList(reviewedScopes))
        return c.json({ error: "Invalid reviewed scopes" }, 400);
      const { requestedAt, decidedAt } = body;
      if (
        (requestedAt !== undefined && typeof requestedAt !== "string") ||
        (decidedAt !== undefined &&
          decidedAt !== null &&
          typeof decidedAt !== "string")
      )
        return c.json({ error: "Invalid approval" }, 400);

      const id = c.req.param("id");
      const { binding, connection } = (await store.getConnection(id)) ?? {};
      if (!binding || !connection || !isSameOwner(binding.owner, owner))
        return c.json({ error: "Connection not found" }, 404);
      if (connection.status !== "approved")
        return c.json({ error: "Connection is not approved" }, 409);
      if (
        isMcpApprovalRepeated(connection, { requestedAt, grants: body.grants })
      )
        return c.json(toMcpConnectionView(connection));
      let grants = body.grants;
      let checked: McpCheckedGrants | undefined;
      try {
        if (deps.transactions && deps.verifyCurrentGrants) {
          const live = await deps.verifyCurrentGrants(connection, binding);
          if (connection.grants.length && !live.length)
            return c.json({ error: "Access ended" }, 403);
          checked = { live, revision: connection.revision ?? 0 };
          const ended = new Set(
            connection.grants
              .filter((g) => !live.some((l) => l.grantId === g.grantId))
              .map((g) => g.grantId.toLowerCase()),
          );
          grants = grants.filter((g) => !ended.has(g.grantId.toLowerCase()));
        }
        if (!includesMcpGrants(grants, checked?.live ?? connection.grants))
          return c.json({ error: "Existing grants required" }, 400);
        await deps.verifyGrants(connection, binding, grants);
      } catch (err) {
        return grantCheckFailed(c, err, "Owner grant verification failed");
      }
      const refused = await deps.admitApproval?.(binding);
      if (refused) return refused;
      try {
        const approved = await store.widen({
          connectionId: id,
          grants,
          checked,
          reviewedScopes,
          approval: { requestedAt, decidedAt },
        });
        return c.json(toMcpConnectionView(approved));
      } catch (err) {
        if (err instanceof McpOAuthConflictError)
          return c.json({ error: "Connection changed; load it again" }, 409);
        throw err;
      }
    });
  });
  // The owner approves a request with `/approve` and the wider grant; saying no
  // changes no grant, so it needs only this. It answers as the same route of a
  // Desktop server does, so one page can call both.
  app.post("/v1/mcp/connections/:id/scope-request/deny", async (c) => {
    const owner = await authorizeOwner(c, deps.origin);
    if (owner instanceof Response) return owner;
    return exclusive(async () => {
      const id = c.req.param("id");
      const binding = (await store.getConnection(id))?.binding;
      if (!binding || !isSameOwner(binding.owner, owner))
        return c.json(
          {
            error: {
              code: 404,
              errorCode: "MCP_CONNECTION_NOT_FOUND",
              message: "Connection not found",
            },
          },
          404,
        );
      try {
        const connection = toMcpConnectionView(await store.denyAccess(id));
        return c.json({ connection });
      } catch (err) {
        if (
          err instanceof McpScopeRequestError ||
          err instanceof McpOAuthConflictError
        )
          return c.json(
            {
              error: {
                code: 409,
                errorCode: "NO_PENDING_REQUEST",
                message: "No pending request",
              },
            },
            409,
          );
        throw err;
      }
    });
  });
  app.delete("/v1/mcp/connections/:id", async (c) => {
    const owner = await authorizeOwner(c, deps.origin);
    if (owner instanceof Response) return owner;
    // Revoking only kills this client's token. The on-chain grant it reads
    // under stands until the owner revokes that separately on the Gateway.
    return exclusive(async () => {
      const id = c.req.param("id");
      const binding = (await store.getConnection(id))?.binding;
      if (!binding || !isSameOwner(binding.owner, owner))
        return c.json({ error: "Connection not found" }, 404);
      const revoked = await store.revoke(id);
      return c.json(toMcpConnectionView(revoked));
    });
  });
  // The random pending authorization ID reveals only the new grantee's public
  // consent metadata. It does not authorize approval or return a private key.
  app.get("/v1/mcp/readiness", async (c) => {
    const owner = c.req.query("owner");
    const chainId = Number(c.req.query("chainId"));
    if (!owner || !isAddress(owner) || !Number.isSafeInteger(chainId))
      return c.json({ error: "Owner and chain required" }, 400);
    return c.json({
      ready: (await deps.ownerReady?.({ owner, chainId })) ?? false,
    });
  });
  app.get("/v1/mcp/oauth/authorizations/:id", async (c) => {
    const record = await store.getAuthorization(c.req.param("id"));
    if (
      !record ||
      record.status !== "pending" ||
      Date.parse(record.expiresAt) <= Date.now()
    )
      return c.json({ error: "Authorization not found" }, 404);
    const connection = (await store.getConnection(record.connectionId))
      ?.connection;
    if (!connection) return c.json({ error: "Connection not found" }, 404);
    await deps.registerGrantee(connection, record.redirectUri);
    return c.json({
      ...toMcpOAuthAuthorizationView(record),
      ...(canShareNothing
        ? { capabilities: { approveWithoutGrants: true } }
        : {}),
    });
  });
  app.post("/v1/mcp/oauth/authorizations/:id/approve", (c) =>
    exclusive(async () => {
      // A grant proves its owner. An approval without one needs a signature.
      const signer =
        canShareNothing && c.req.header("authorization")
          ? await authorizeOwner(c, deps.origin)
          : undefined;
      if (signer instanceof Response) return signer;
      let body: {
        owner?: string;
        chainId?: number;
        grants?: McpConnectionGrant[];
      };
      try {
        body = await c.req.json();
      } catch {
        return c.json({ error: "Invalid JSON" }, 400);
      }
      if (
        !body.owner ||
        !isAddress(body.owner) ||
        !Number.isSafeInteger(body.chainId) ||
        !Array.isArray(body.grants) ||
        (body.grants.length === 0 && !signer) ||
        body.grants.some(
          (grant) =>
            !grant ||
            typeof grant.grantId !== "string" ||
            !Array.isArray(grant.scopes) ||
            grant.scopes.length === 0 ||
            grant.scopes.some((scope) => typeof scope !== "string"),
        )
      ) {
        return c.json({ error: "Owner, chain and grants required" }, 400);
      }
      if (signer && !isSameOwner(signer, body.owner))
        return c.json({ error: "Not this owner's approval" }, 403);
      const authorization = await store.getAuthorization(c.req.param("id"));
      if (
        !authorization ||
        authorization.status !== "pending" ||
        Date.parse(authorization.expiresAt) <= Date.now()
      )
        return c.json({ error: "Authorization unavailable" }, 409);
      const connection = (await store.getConnection(authorization.connectionId))
        ?.connection;
      if (!connection) return c.json({ error: "Connection unavailable" }, 404);
      const binding: McpOwnerBinding = {
        owner: body.owner,
        chainId: body.chainId!,
      };
      try {
        await deps.verifyGrants(connection, binding, body.grants);
      } catch (err) {
        return grantCheckFailed(c, err, "Owner grant verification failed");
      }
      if (deps.ownerReady && !(await deps.ownerReady(binding)))
        return c.json(
          {
            error: "OWNER_NOT_READY",
            message:
              "Owner access is unavailable. Try approving MCP again later.",
          },
          503,
        );
      const refused = await deps.admitApproval?.(binding);
      if (refused) return refused;
      try {
        const approved = await store.approve({
          authorizationId: authorization.id,
          binding,
          grants: body.grants,
        });
        return c.json({ redirectTo: approved.redirectTo });
      } catch (err) {
        if (err instanceof McpOAuthConflictError)
          return c.json({ error: "Authorization unavailable" }, 409);
        throw err;
      }
    }),
  );
  app.all("/mcp", async (c) => {
    const header = c.req.header("authorization");
    const token = header?.startsWith("Bearer ") ? header.slice(7).trim() : "";
    const resolved = token ? await store.resolve(token) : null;
    if (!resolved) {
      c.header(
        "WWW-Authenticate",
        `Bearer resource_metadata="${deps.origin}/.well-known/oauth-protected-resource/mcp", scope="vana:read"`,
      );
      return c.json({ error: "MCP authorization required" }, 401);
    }
    const { connection, binding } = resolved;
    if (c.req.method !== "POST") return c.body(null, 405, { Allow: "POST" });
    let body: unknown;
    try {
      body = await c.req.raw.clone().json();
    } catch {
      body = undefined;
    }
    if (!Array.isArray(body) && isMcpHandshake(body))
      return handleMcpHandshake(c.req.raw.clone(), deps.profile);
    let checked: McpCheckedGrants | undefined;
    try {
      if (deps.transactions && deps.verifyCurrentGrants) {
        checked = {
          live: await deps.verifyCurrentGrants(connection, binding),
          revision: connection.revision ?? 0,
        };
        if (connection.grants.length && !checked.live.length)
          throw new McpGrantRejectedError("Access ended");
      } else await deps.verifyGrants(connection, binding, connection.grants);
    } catch (err) {
      return grantCheckFailed(c, err, "MCP grants are no longer valid");
    }
    const refused = await deps.admitCall?.(binding, body, connection);
    if (refused) return refused;
    // Never dispatch a batch. Authorization can
    // change between calls while it buffers earlier reads.
    if (Array.isArray(body))
      return c.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "JSON-RPC batches are unsupported" },
        },
        400,
      );
    const asked = parseMcpScopeAccessRequest(body);
    // `dispatch` refuses a request to save where nothing can be saved, so the
    // owner must not be asked for it.
    const scopeRequest =
      asked && deps.profile?.readOnly && asksToWrite(asked.scopes)
        ? null
        : asked;
    const dispatchConnection = scopeRequest
      ? await exclusive(async () => {
          const outcome = await store.requestAccess({
            connectionId: connection.id,
            ...scopeRequest,
            checked,
          });
          return outcome.connection;
        })
      : connection;
    return deps.dispatch(c.req.raw, dispatchConnection, binding);
  });
  app.route(
    "/",
    mcpOAuthRoutes({
      gateway: deps.gateway,
      serverOrigin: deps.origin,
      oauthApprovalUrl: deps.approvalUrl,
      redirectPolicy: hostedRedirects(deps),
      ...(deps.transactions
        ? { oauthTransactions: deps.transactions }
        : {
            oauthClientStore: deps.state.clients,
            connectionStore: deps.state.connections,
            oauthAuthorizationStore: deps.state.authorizations,
          }),
    }),
  );
  app.onError((error) => {
    // A revoked owner is a terminal answer, not the transient 503 every other
    // ingress failure gets: the MCP client must stop retrying this connection.
    if (error instanceof McpOwnerAccessRevokedError)
      return jsonError(403, {
        error: OWNER_ACCESS_REVOKED_CODE,
        message: OWNER_ACCESS_REVOKED_MESSAGE,
      });

    return jsonError(503, { error: "MCP request unavailable" });
  });
  return app;
}

/**
 * Owner-signed (EIP-191 `Web3Signed`) identity for one management request.
 * Deliberately no dev / control-plane / session bearer: on a shared ingress
 * such a token would authenticate as every owner at once.
 */
async function authorizeOwner(
  c: Context,
  origin: string,
): Promise<Address | Response> {
  try {
    const authenticated = await authenticateRequest({
      request: c.req.raw,
      serverOrigin: origin,
    });
    const { exp = 0, iat = 0 } = authenticated.auth.payload;
    const age = Math.floor(Date.now() / 1000) - iat;
    if (exp - iat > MAX_CLAIM_AGE_SECONDS || age > MAX_CLAIM_AGE_SECONDS)
      throw new ExpiredTokenError();
    return authenticated.auth.signer;
  } catch (error) {
    if (error instanceof ProtocolError)
      return c.json(error.toJSON(), error.code as 401 | 403);
    throw error;
  }
}

/** Only a confirmed rejection is final. An outage must not read as one. */
function grantCheckFailed(c: Context, err: unknown, rejected: string) {
  if (err instanceof McpGrantRejectedError)
    return c.json({ error: rejected }, 403);
  return c.json(
    {
      error: "MCP_GRANT_CHECK_UNAVAILABLE",
      message: "Vana could not check the grants. Try again shortly.",
      retryable: true,
    },
    503,
    { "cache-control": "no-store" },
  );
}

function isScopeList(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((scope) => typeof scope === "string")
  );
}

function isSameOwner(left: Address, right: Address): boolean {
  return left.toLowerCase() === right.toLowerCase();
}

function jsonError(status: number, body: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}
