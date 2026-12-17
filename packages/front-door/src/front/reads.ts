import { AsyncLocalStorage } from "node:async_hooks";
import {
  includesMcpGrants,
  narrowGrants,
  type McpConnectionGrant,
  type McpConnectionRecord,
  type RequestMcpScopeAccessOutput,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  McpOwnerAccessRevokedError,
  type McpOwnerBinding,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import type { HostedSignIn } from "../state/index.js";
import { createSignInTokens } from "../state/sign-in-tokens.js";
import { untilAborted, type Clock } from "./clock.js";
import type { CheckedRequest } from "./dispatch.js";
import { GatewayUnavailable, type Gateway } from "./gateway.js";
import { checkGrants } from "./grants.js";
import type { Identities } from "./identity.js";
import type { FrontSettings } from "./service.js";

const TIMEOUT_MS = 55_000;
class Revoked extends Error {}

function reconnect(origin: string): Response {
  return Response.json(
    { error: "invalid_token" },
    {
      status: 401,
      headers: {
        "cache-control": "no-store",
        "www-authenticate": `Bearer error="invalid_token", error_description="Access was revoked. Reconnect to continue.", resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", scope="vana:read"`,
        "access-control-expose-headers": "WWW-Authenticate",
      },
    },
  );
}

export interface Read {
  deadline: number;
  schedule(): void;
  mayContinue(stream?: { closed: boolean }): boolean;
  signal: AbortSignal;
  abort: AbortController;
  connectionId?: string;
  checked?: CheckedRequest;
  observed: Map<string, McpConnectionGrant>;
  scopeAccess?: RequestMcpScopeAccessOutput;
  streaming?: boolean;
  done(): void;
}

// The shared ingress separates resolution, verification and dispatch. Keep
// their result on this request even for simultaneous uses of the same token.
export function createReads(options: {
  settings: FrontSettings;
  signIn: HostedSignIn;
  tokenKey: Uint8Array;
  gateway: Gateway;
  identities: Identities;
  clock: Clock;
}) {
  const { settings, signIn, tokenKey, gateway, identities, clock } = options;
  const { origin, gatewayConfig, minimumEra } = settings;
  const context = new AsyncLocalStorage<Read>();
  const active = new Set<Read>();
  const tokens = createSignInTokens(tokenKey);

  async function revoke(id: string, revision?: number) {
    const result = await signIn.revoke(id, revision);
    for (const read of active)
      if (read.connectionId === id) read.abort.abort(new Revoked());
    return result;
  }

  function covered(read: Read, grants: McpConnectionGrant[]) {
    return grants.every((grant) => {
      const latest = read.observed.get(grant.grantId);
      return (
        !latest || includesMcpGrants(narrowGrants([grant], [latest]), [grant])
      );
    });
  }

  function check(
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
    read?: Read,
  ) {
    return checkGrants({
      gateway: read ? { client: gateway.clientFor(read.signal) } : gateway,
      signal: read?.signal,
      gatewayConfig,
      connection,
      binding,
      grants: connection.grants,
      onChecked(grant) {
        for (const other of active) {
          if (other === read || other.connectionId !== connection.id) continue;
          // Overlapping replies may arrive out of order. They can only
          // restrict what an existing read may use.
          const id = grant.grantId;
          const prior = other.observed.get(id);
          other.observed.set(
            id,
            prior
              ? (narrowGrants([prior], [grant])[0] ?? {
                  grantId: id,
                  scopes: [],
                })
              : grant,
          );
          if (other.checked) other.mayContinue();
        }
      },
    });
  }

  async function verify(
    read: Read | undefined,
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
    repeated = false,
  ): Promise<CheckedRequest["grants"]["live"]> {
    read?.signal.throwIfAborted();
    if (read) read.connectionId = connection.id;
    const [identity, grants] = await Promise.all([
      read &&
        identities.current(binding, read.signal).catch((error: unknown) => {
          if (error instanceof McpOwnerAccessRevokedError) return null;
          throw error;
        }),
      check(connection, binding, read),
    ]);
    read?.signal.throwIfAborted();
    const current = await signIn.getConnection(connection.id);
    read?.signal.throwIfAborted();
    if (!current) throw new GatewayUnavailable();
    if (current.connection.status === "revoked") throw new Revoked();
    // An approval may have added a live grant while the old set was checked.
    if (
      grants.refused.length ||
      current.connection.revision !== connection.revision
    )
      throw new GatewayUnavailable();
    if (identity === null || (grants.dead.length > 0 && !grants.live.length)) {
      await revoke(connection.id, connection.revision ?? 0);
      return [];
    }
    if (!grants.live.length) throw new GatewayUnavailable();
    if (!read || !identity) return grants.live;
    // An overlapping check may have finished while this reply was in flight.
    // Never install older permission, even if the second lookup disagrees.
    if (!covered(read, grants.live)) {
      if (repeated) throw new GatewayUnavailable();
      return verify(read, connection, binding, true);
    }
    read.checked = { person: identity, grants };
    read.schedule();
    read?.signal.throwIfAborted();
    return grants.live;
  }

  return {
    current: () => context.getStore(),
    abortAll() {
      for (const read of active) read.abort.abort();
    },
    revoke,
    verify,
    async run(request: Request, serve: () => Promise<Response>) {
      const abort = new AbortController();
      const signal = AbortSignal.any([request.signal, abort.signal]);
      let cancel = () => {};
      const read: Read = {
        observed: new Map(),
        deadline: clock.now() + TIMEOUT_MS,
        mayContinue(stream) {
          const grants = read.checked?.grants;
          if (
            clock.now() >= read.deadline ||
            (grants &&
              (Date.now() >= (grants.expiryMs ?? Infinity) ||
                !covered(read, grants.live)))
          )
            abort.abort();
          // A closed sandbox cannot sign. Its buffered answer can still be read.
          return !signal.aborted && !stream?.closed;
        },
        schedule() {
          cancel();
          const now = clock.now();
          const expiry = read.checked?.grants.expiryMs;
          if (expiry !== undefined)
            read.deadline = Math.min(read.deadline, now + expiry - Date.now());
          if (read.mayContinue())
            cancel = clock.after(read.deadline - now, read.schedule);
        },
        signal,
        abort,
        done() {
          cancel();
          active.delete(read);
        },
      };
      active.add(read);
      read.schedule();
      try {
        const response = await untilAborted(context.run(read, serve), signal);
        if (response.status === 401) {
          // Only an authentic token from this memory table's era may name a
          // revoked connection. Malformed and expired tokens keep the normal 401.
          const header = request.headers.get("authorization");
          const token = header?.startsWith("Bearer ")
            ? tokens.readToken("access", header.slice(7).trim(), minimumEra)
            : null;
          if (
            token &&
            (await signIn.getConnection(token.connectionId))?.connection
              .status === "revoked"
          )
            return reconnect(origin);
        }
        return response;
      } catch (error) {
        if (error instanceof Revoked) return reconnect(origin);
        throw error;
      } finally {
        if (!read.streaming) read.done();
      }
    },
  };
}
