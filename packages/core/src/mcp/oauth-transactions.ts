/**
 * The sign-in state of a server that several processes share. Each change is
 * one call that takes effect completely or not at all, so two processes can
 * never both succeed where only one may.
 *
 * A server with one writer does not need this. Without it, the OAuth routes
 * use `McpConnectionStore` and `McpOAuthAuthorizationStore` as before.
 */

import type {
  ApproveMcpOAuthAuthorizationOutput,
  CreateMcpOAuthAuthorizationInput,
  CreateMcpOAuthAuthorizationOutput,
  McpOAuthTokenOutput,
  RedeemMcpOAuthAuthorizationCodeInput,
  RefreshMcpOAuthTokenInput,
  RequestMcpScopeAccessOutput,
} from "./connection-api.js";
import type {
  McpConnectionGrant,
  McpConnectionRecord,
  McpOAuthAuthorizationRecord,
  McpOAuthClientStore,
} from "./types.js";

/** Whose data a connection reads. Set once, at approval. */
export interface McpConnectionBinding {
  owner: `0x${string}`;
  chainId: number;
}

export interface BoundMcpConnection {
  connection: McpConnectionRecord;
  /** Null until the sign-in is approved. */
  binding: McpConnectionBinding | null;
}

/**
 * `redeem` and `refresh` refuse with `McpOAuthAuthorizationError`; the others
 * with `McpOAuthConflictError`. Any other error means the state could not be
 * read or written: nothing changed, and the caller may try again.
 */
export interface McpOAuthTransactions {
  /** Never touches another pending sign-in, not even of the same client. */
  createPending(
    input: CreateMcpOAuthAuthorizationInput,
  ): Promise<CreateMcpOAuthAuthorizationOutput>;
  /** Writes owner, connection and sign-in together. */
  approve(input: {
    authorizationId: string;
    binding: McpConnectionBinding;
    grants: McpConnectionGrant[];
  }): Promise<ApproveMcpOAuthAuthorizationOutput>;
  redeem(
    input: RedeemMcpOAuthAuthorizationCodeInput,
  ): Promise<McpOAuthTokenOutput>;
  refresh(input: RefreshMcpOAuthTokenInput): Promise<McpOAuthTokenOutput>;
  /** Final: no other call brings a revoked connection back. */
  revoke(connectionId: string): Promise<McpConnectionRecord>;
  /** Refuses when `grants` lacks access the connection has at that moment. */
  widen(input: {
    connectionId: string;
    grants: McpConnectionGrant[];
  }): Promise<McpConnectionRecord>;
  /** The connection of a valid access token, or null. */
  resolve(
    accessToken: string,
  ): Promise<(BoundMcpConnection & { binding: McpConnectionBinding }) | null>;

  /** Records what the client asks for; grants nothing. */
  requestAccess(input: {
    connectionId: string;
    scopes: string[];
    reason?: string;
  }): Promise<RequestMcpScopeAccessOutput>;
  getAuthorization(id: string): Promise<McpOAuthAuthorizationRecord | null>;
  getConnection(id: string): Promise<BoundMcpConnection | null>;
  ownerConnections(
    owner: McpConnectionBinding["owner"],
  ): Promise<McpConnectionRecord[]>;
  clients: McpOAuthClientStore;
}

/** Someone else changed the sign-in or connection first. Names no ids. */
export class McpOAuthConflictError extends Error {
  override readonly name = "McpOAuthConflictError";
}

/** Widening may append grants or scopes, never silently remove prior access. */
export function includesMcpGrants(
  next: McpConnectionGrant[],
  current: McpConnectionGrant[],
): boolean {
  return current.every((existing) =>
    existing.scopes.every((scope) =>
      next.some(
        (grant) =>
          grant.grantId === existing.grantId && grant.scopes.includes(scope),
      ),
    ),
  );
}
