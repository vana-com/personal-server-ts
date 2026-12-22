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
  McpApprovalContext,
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

/** Trusted verification result for one exact connection revision. */
export interface McpCheckedGrants {
  revision: number;
  live: McpConnectionGrant[];
}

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
 * with `McpOAuthConflictError`. After any other error the outcome is unknown:
 * the change may have happened and only its reply was lost. Each call says what
 * repeating it then does.
 */
export interface McpOAuthTransactions {
  /**
   * Never touches another pending sign-in, not even of the same client.
   * Outcome unknown: repeat it. A lost one expires unused.
   */
  createPending(
    input: CreateMcpOAuthAuthorizationInput,
  ): Promise<CreateMcpOAuthAuthorizationOutput>;
  /**
   * Writes owner, connection and sign-in together.
   * Outcome unknown: if it happened, repeating it is refused and the code is
   * lost. The client starts over, and the owner may revoke the unused
   * connection.
   */
  approve(input: {
    authorizationId: string;
    binding: McpConnectionBinding;
    grants: McpConnectionGrant[];
  }): Promise<ApproveMcpOAuthAuthorizationOutput>;
  /**
   * Outcome unknown: if it happened, repeating it is refused, because a code
   * works once. The client signs in again.
   */
  redeem(
    input: RedeemMcpOAuthAuthorizationCodeInput,
  ): Promise<McpOAuthTokenOutput>;
  /**
   * Outcome unknown: if it happened, repeating it within the refresh grace
   * returns the lost pair, as long as the token has not expired and no other
   * refresh followed. With grace over or off, the repeat of an unexpired token
   * looks stolen: it ends the chain. An expired token is refused and changes
   * nothing. In both cases the client signs in again.
   */
  refresh(input: RefreshMcpOAuthTokenInput): Promise<McpOAuthTokenOutput>;
  /**
   * Final: no other call brings a revoked connection back.
   * Outcome unknown: repeat it until it succeeds; that is always safe.
   */
  revoke(
    connectionId: string,
    expectedRevision?: number,
  ): Promise<McpConnectionRecord>;
  /**
   * Refuses when `grants` lacks access the connection has at that moment.
   * Outcome unknown: repeat it with the same grants; that is safe.
   */
  widen(input: {
    checked?: McpCheckedGrants;
    connectionId: string;
    grants: McpConnectionGrant[];
    /** See `ApproveMcpConnectionInput`. */
    reviewedScopes?: readonly string[];
    /** Refused when the owner answered otherwise since. */
    approval?: McpApprovalContext;
  }): Promise<McpConnectionRecord>;
  /** The connection of a valid access token, or null. */
  resolve(
    accessToken: string,
  ): Promise<(BoundMcpConnection & { binding: McpConnectionBinding }) | null>;

  /** Records what the client asks for; grants nothing. Safe to repeat. */
  requestAccess(input: {
    checked?: McpCheckedGrants;
    connectionId: string;
    scopes: string[];
    reason?: string;
  }): Promise<RequestMcpScopeAccessOutput>;
  /**
   * Records the owner's no to the pending request; access stays as it was.
   * Throws `McpScopeRequestError` when nothing is pending, which is also what
   * repeating it after an unknown outcome does.
   */
  denyAccess(connectionId: string): Promise<McpConnectionRecord>;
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
