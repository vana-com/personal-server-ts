import { AsyncLocalStorage } from "node:async_hooks";
import {
  includesMcpGrants,
  narrowGrants,
  withoutUnapprovedScopes,
  type McpConnectionGrant,
  type McpConnectionRecord,
  type RequestMcpScopeAccessOutput,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  McpOwnerAccessRevokedError,
  McpGrantRejectedError,
  type McpOwnerBinding,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import type { HostedSignIn } from "../state/index.js";
import { untilAborted, type Clock } from "./clock.js";
import type { CheckedRequest } from "./dispatch.js";
import { GatewayUnavailable, type Gateway } from "./gateway.js";
import { checkGrants, type GrantFact } from "./grants.js";
import type { Identities } from "./identity.js";
import type { FrontSettings } from "./service.js";

const TIMEOUT_MS = 55_000;
const SWEEP_BATCH = 8;
class Revoked extends Error {}
export class ReadDeadline extends Error {}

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
  readonly cancelledByCaller: boolean;
  abort: AbortController;
  connectionId?: string;
  checked?: CheckedRequest;
  scopeAccess?: RequestMcpScopeAccessOutput;
  streaming?: boolean;
  releaseActivity?: () => void;
  refund?: () => Promise<void>;
  done(): void;
}

// The shared ingress separates resolution, verification and dispatch. Keep
// their result on this request even for simultaneous uses of the same token.
export function createReads(options: {
  settings: FrontSettings;
  signIn: HostedSignIn;
  gateway: Gateway;
  identities: Identities;
  clock: Clock;
}) {
  const { settings, signIn, gateway, identities, clock } = options;
  const { origin, gatewayConfig } = settings;
  const context = new AsyncLocalStorage<Read>();
  const active = new Set<Read>();

  async function revoke(id: string, revision?: number) {
    const result = await signIn.revoke(id, revision);
    references.delete(id);
    for (const read of active)
      if (read.connectionId === id) read.abort.abort(new Revoked());
    return result;
  }

  // Only verified Gateway facts are shared. Each lookup still authenticates
  // the owner and builder, and each request keeps its own selected scopes.
  const facts = new Map<string, GrantFact & { until: number }>();
  const key = (g: McpConnectionGrant) => g.grantId.toLowerCase();
  // Pin lookup IDs through the entire owner transaction or streaming read.
  // Committed connections keep only IDs, never another copy of the facts.
  interface OwnerRequest {
    connectionId?: string;
    truncated?: boolean;
  }
  const owner = new AsyncLocalStorage<OwnerRequest>();
  const references = new Map<string | object, string[]>();
  let sweeping = false;
  const latest = (g: McpConnectionGrant) => facts.get(key(g))!;
  async function check(
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
    grants: McpConnectionGrant[],
    { read, isReplacing }: { read?: Read; isReplacing?: boolean } = {},
  ) {
    const holder = read ?? owner.getStore()!;
    holder.connectionId = connection.id;
    references.set(holder, grants.map(key));
    const seen: GrantFact[] = [];
    const result = await checkGrants({
      gateway: read ? { client: gateway.clientFor(read.signal) } : gateway,
      signal: read?.signal,
      gatewayConfig,
      connection,
      binding,
      grants,
      isReplacing,
      onChecked(grant) {
        seen.push(grant);
        const id = key(grant);
        const prev = facts.get(id);
        if (prev && prev.version > grant.version) return;
        if (prev?.version === grant.version && (prev.ended || !grant.ended))
          return;
        const until = clock.now() + (grant.expiryMs - Date.now());
        facts.set(id, { ...grant, until });
        for (const other of active)
          if (other.checked?.grants.live.some((g) => key(g) === id))
            other.schedule();
      },
    });
    const stale = () =>
      seen.some((g) => {
        const current = latest(g);
        return current.version !== g.version || current.ended !== g.ended;
      });
    return { ...result, stale };
  }

  async function verify(
    read: Read | undefined,
    connection: McpConnectionRecord,
    binding: McpOwnerBinding,
    repeated = false,
  ): Promise<McpConnectionGrant[]> {
    read?.signal.throwIfAborted();
    const [identity, grants] = await Promise.all([
      read &&
        identities.current(binding, read.signal).catch((error: unknown) => {
          if (error instanceof McpOwnerAccessRevokedError) return null;
          throw error;
        }),
      check(connection, binding, connection.grants, {
        read,
        isReplacing: true,
      }),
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
    // An overlapping check may have finished while this reply was in flight.
    // Never install older permission, even if the second lookup disagrees.
    if (grants.stale()) {
      if (repeated) throw new GatewayUnavailable();
      return verify(read, connection, binding, true);
    }
    if (identity === null || (grants.dead.length > 0 && !grants.live.length)) {
      await revoke(connection.id, connection.revision ?? 0);
      // An empty answer means "ended" only for a connection that held grants.
      if (!connection.grants.length) throw new Revoked();
      return [];
    }
    const live = withoutUnapprovedScopes(grants.live, connection);
    if (connection.grants.length && !live.length)
      throw new GatewayUnavailable();
    if (!read || !identity) return live;
    read.checked = { person: identity, grants: { ...grants, live } };
    read.schedule();
    read.signal.throwIfAborted();
    return live;
  }

  return {
    current: () => context.getStore(),
    async ownerRequest(serve: () => Promise<Response>) {
      const holder: OwnerRequest = {};
      try {
        const response = await owner.run(holder, serve);
        if (holder.truncated && response.ok) {
          response.headers.set("X-Vana-Connections-Truncated", "true");
          response.headers.append(
            "Access-Control-Expose-Headers",
            "X-Vana-Connections-Truncated",
          );
        }
        return response;
      } finally {
        references.delete(holder);
      }
    },
    ownerConnections(address: McpOwnerBinding["owner"]) {
      return signIn.ownerConnections(address, () => {
        owner.getStore()!.truncated = true;
      });
    },
    async commitApproval(input: Parameters<HostedSignIn["approve"]>[0]) {
      const result = await signIn.approve(input);
      references.set(owner.getStore()!.connectionId!, input.grants.map(key));
      return result;
    },
    async widen(input: Parameters<HostedSignIn["widen"]>[0]) {
      const result = await signIn.widen(input);
      references.set(result.id, result.grants.map(key));
      return result;
    },
    async sweep(signal: AbortSignal) {
      if (sweeping) return;
      sweeping = true;
      try {
        if (settings.dynamo) {
          // Only string keys represent committed connections. A failed read
          // leaves its pin in place for the next sweep.
          const ids = [...references.keys()].filter(
            (id): id is string => typeof id === "string",
          );
          for (let i = 0; i < ids.length; i += SWEEP_BATCH) {
            if (signal.aborted) return;
            await Promise.allSettled(
              ids.slice(i, i + SWEEP_BATCH).map(async (id) => {
                const pin = references.get(id);
                if (!pin) return;
                const current = await signIn.getConnection(id);
                if (
                  (!current || current.connection.status === "revoked") &&
                  references.get(id) === pin
                )
                  references.delete(id);
              }),
            );
          }
        }
        // Recompute from current pins after the last await. A verification
        // or stream may have started while the table reads were in flight.
        const used = new Set([...references.values()].flat());
        for (const id of facts.keys()) if (!used.has(id)) facts.delete(id);
      } finally {
        sweeping = false;
      }
    },
    abortAll() {
      for (const read of active) read.abort.abort();
    },
    revoke,
    verify,
    async approve(
      connection: McpConnectionRecord,
      binding: McpOwnerBinding,
      grants: McpConnectionGrant[],
    ) {
      const checked = await check(connection, binding, grants);
      if (checked.refused.length || checked.stale())
        throw new GatewayUnavailable();
      if (
        checked.dead.length ||
        grants.some((g) => g.scopes.some((s) => !latest(g).scopes.includes(s)))
      )
        throw new McpGrantRejectedError("Grant rejected");
    },
    async run(request: Request, serve: () => Promise<Response>) {
      const abort = new AbortController();
      const signal = AbortSignal.any([request.signal, abort.signal]);
      // A charge can finish after both signals fire. Only the first
      // termination decides whether that charge belongs to the caller.
      let cancelledByCaller = request.signal.aborted;
      signal.addEventListener(
        "abort",
        () => {
          cancelledByCaller = request.signal.aborted;
        },
        { once: true },
      );
      let cancel = () => {};
      let until = Infinity,
        expiry = Infinity;
      const read: Read = {
        deadline: clock.now() + TIMEOUT_MS,
        mayContinue(stream) {
          if (clock.now() >= read.deadline) abort.abort(new ReadDeadline());
          else if (clock.now() >= until || Date.now() >= expiry) abort.abort();
          return !signal.aborted && !stream?.closed;
        },
        schedule() {
          cancel();
          until = read.deadline;
          expiry = Infinity;
          // Recompute coverage only on a record change, never per chunk.
          const live = read.checked?.grants.live ?? [];
          const allowed = live.map((g) => {
            const fact = latest(g);
            until = Math.min(until, fact.until);
            expiry = Math.min(expiry, fact.expiryMs);
            const scopes = fact.ended ? [] : fact.scopes;
            return { grantId: g.grantId, scopes };
          });
          if (!includesMcpGrants(narrowGrants(live, allowed), live))
            return abort.abort();
          if (read.mayContinue())
            cancel = clock.after(until - clock.now(), read.schedule);
        },
        signal,
        get cancelledByCaller() {
          return cancelledByCaller;
        },
        abort,
        done() {
          cancel();
          active.delete(read);
          references.delete(read);
        },
      };
      active.add(read);
      read.schedule();
      try {
        const response = await untilAborted(context.run(read, serve), signal);
        if (response.status >= 500) await read.refund?.();
        if (response.status === 401) {
          const header = request.headers.get("authorization");
          if (
            header?.startsWith("Bearer ") &&
            (await signIn.wasRevoked(header.slice(7).trim()))
          )
            return reconnect(origin);
        }
        return response;
      } catch (error) {
        await read.refund?.();
        if (error instanceof Revoked) return reconnect(origin);
        throw error;
      } finally {
        if (!read.streaming) read.done();
      }
    },
  };
}
