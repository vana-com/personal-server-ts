import {
  approveMcpConnection,
  approveMcpOAuthAuthorization,
  denyMcpScopeAccessRequest,
  hashConnectionToken,
  isMcpApprovalOutdated,
  McpOAuthConflictError,
  requestMcpScopeAccess,
  revokeMcpConnection,
  type McpOAuthTransactions,
} from "@opendatalabs/personal-server-ts-core/mcp";
import type { McpDurableState } from "./durable-state.js";

/** The part of the sign-in state the ingress uses itself; its OAuth routes use
 * the rest. */
export type IngressStore = Omit<
  McpOAuthTransactions,
  "createPending" | "redeem" | "refresh" | "clients"
>;

/**
 * One writer's durable state behind the same calls. They take several steps,
 * so the caller runs each change inside `state.exclusive`.
 */
export function durableIngressStore(state: McpDurableState): IngressStore {
  const alwaysOn = { store: state.connections, isAlwaysOn: true };
  return {
    async approve({ authorizationId, binding, grants }) {
      const authorization = await state.authorizations.getById(authorizationId);
      if (authorization)
        await state.bindOwner(authorization.connectionId, binding);
      return approveMcpOAuthAuthorization(
        { authorizationId, grants },
        {
          connectionStore: state.connections,
          authorizationStore: state.authorizations,
        },
      );
    },
    revoke: (id) => revokeMcpConnection(id, { store: state.connections }),
    async widen({ approval, ...input }) {
      const current = await state.connections.getById(input.connectionId);
      if (
        current &&
        isMcpApprovalOutdated(
          current,
          { ...approval, grants: input.grants },
          current.grants,
        )
      )
        throw new McpOAuthConflictError("The connection changed");
      return approveMcpConnection(input, alwaysOn);
    },
    async resolve(accessToken) {
      const connection = await state.connections.getByTokenHash(
        await hashConnectionToken(accessToken),
      );
      const binding = connection && (await state.getOwner(connection.id));
      return binding ? { connection, binding } : null;
    },
    requestAccess: (input) => requestMcpScopeAccess(input, alwaysOn),
    denyAccess: (connectionId) =>
      denyMcpScopeAccessRequest({ connectionId }, alwaysOn),
    getAuthorization: (id) => state.authorizations.getById(id),
    async getConnection(id) {
      const connection = await state.connections.getById(id);
      return connection && { connection, binding: await state.getOwner(id) };
    },
    ownerConnections: (owner) => state.ownerConnections(owner),
  };
}
