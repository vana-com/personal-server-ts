import { getPath } from "hono/utils/url";
import { SandboxLost, POOL_LIMITS } from "./pool.js";
import type { Positions } from "./positions.js";
import { createReads } from "./reads.js";
import { personPool, dispatch, placementFailure } from "./dispatch.js";

import type { DataPortabilityGatewayConfig } from "@opendatalabs/vana-sdk/node";
import {
  answerScopeAccess,
  appUrlFromOAuthRedirectUri,
  ensureMcpGranteeRegistered,
  READ_ONLY_MCP_PROFILE,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  createTeeMcpIngress,
  verifyTeeMcpGrants,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import type { FrontKeeper, HostControl } from "../contracts/index.js";
import type { KeyDeriver } from "../keys/index.js";
import { deriveSignInKeys, openMemorySignIn } from "../state/index.js";
import { createAgentRoutes, AGENT_PREFIX } from "./agent-routes.js";
import { bounded, systemClock, type Clock } from "./clock.js";
import { createEnvelopes } from "./envelope.js";
import { createGateway, GatewayUnavailable } from "./gateway.js";
import { createIdentities } from "./identity.js";
import {
  createLimiter,
  LIMITS,
  MAX_AUTHORIZE_QUERY,
  MAX_REGISTER_BYTES,
} from "./limits.js";
import { createReport, type Report } from "./report.js";

export interface FrontSettings {
  origin: string;
  approvalUrl: string;
  allowedRedirectUris: string[];
  gatewayConfig: DataPortabilityGatewayConfig;
  gatewayUrl: string;
  storageUrl: string;
  tokenSha256: string;
  minimumEra: number;
  spare: number;
}

export interface FrontPorts {
  keeper: FrontKeeper;
  host: HostControl;
  clock?: Clock;
  requestFetch?: typeof fetch;
  report?: Report;
  positions?: Positions;
  /** Stop accepting HTTPS connections and let pending writes flush. */
  onDrain?(remainingMs: number): void;
}

export interface FrontDoor {
  fetch(request: Request, address?: string): Promise<Response>;
  drain(deadlineMs: number): Promise<void>;
  drained: Promise<void>;
}

/** Match ingress CORS even for responses produced before or after Hono. */
export function approvalCors(response: Response, approvalUrl: string) {
  response.headers.set(
    "access-control-allow-origin",
    new URL(approvalUrl).origin,
  );
  response.headers.set("access-control-expose-headers", "WWW-Authenticate");
  return response;
}

export function unavailable(): Response {
  return Response.json(
    { error: "UNAVAILABLE", retryable: true, message: "Try again shortly." },
    {
      status: 503,
      headers: { "cache-control": "no-store", "retry-after": "5" },
    },
  );
}

export function trustedKeeper(
  status: Awaited<ReturnType<FrontKeeper["status"]>>,
) {
  return (
    status.role === "front" &&
    status.seed !== "refused" &&
    status.refusal === undefined &&
    Math.abs(status.clockDriftMs) <= 5000
  );
}

export async function createFrontDoor(
  settings: FrontSettings,
  ports: FrontPorts,
): Promise<FrontDoor> {
  const { keeper: raw, clock = systemClock, report = createReport() } = ports;
  const closing = new AbortController();
  const { signal } = closing;
  // The pool separately bounds the entire assignment, including unsealing.
  const keeper: FrontKeeper = {
    status: () => bounded(clock, raw.status(), { ms: 5000, signal }),
    deriveKey: (path) =>
      bounded(clock, raw.deriveKey(path), {
        signal,
        late: (value) => value.key.fill(0),
      }),
    info: (data) => bounded(clock, raw.info(data), { signal }),
    assign: (input) => raw.assign(input),
    release: (id) => bounded(clock, raw.release(id), { signal }),
  };
  const {
    origin,
    approvalUrl,
    allowedRedirectUris,
    gatewayUrl,
    gatewayConfig,
    minimumEra,
    tokenSha256,
  } = settings;
  const { chainId } = gatewayConfig;
  if (
    new URL(origin).origin !== origin ||
    !allowedRedirectUris.length ||
    [
      origin,
      approvalUrl,
      ...allowedRedirectUris,
      gatewayUrl,
      settings.storageUrl,
    ].some((u) => new URL(u).protocol !== "https:")
  )
    throw new Error("Expected HTTPS settings");
  const initial = await keeper.status();
  if (!trustedKeeper(initial) || initial.seed !== "ready")
    throw new Error("Keeper unavailable");
  const keys: KeyDeriver = keeper;
  const gateway = createGateway(gatewayUrl, ports.requestFetch);
  const signInKeys = await deriveSignInKeys(keeper);
  const signIn = await openMemorySignIn({ keys: signInKeys, minimumEra });
  await signIn.assertServable();
  const envelopes = createEnvelopes({
    signal,
    keys,
    clock,
    report,
    gateway,
    gatewayUrl,
  });
  const pool = personPool(
    settings,
    { ...ports, keeper },
    envelopes,
    clock,
    report,
  );
  const identities = createIdentities({
    keys,
    chainId,
    gateway,
    onEnded(id) {
      envelopes.drop(id);
      pool.forget(id);
    },
  });
  let draining = false;
  let finish!: () => void;
  const drained = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const agents = createAgentRoutes({
    keys,
    keeper,
    chainId,
    tokenSha256,
    report,
    health: () => ({ draining, activeSandboxes: pool.numbers().used }),
  });
  const reads = createReads({
    settings,
    signIn,
    tokenKey: signInKeys.tokens,
    gateway,
    identities,
    clock,
  });
  const ingress = createTeeMcpIngress({
    origin,
    approvalUrl,
    allowedRedirectUris,
    profile: READ_ONLY_MCP_PROFILE,
    gateway: gateway.client,
    transactions: {
      ...signIn,
      revoke: reads.revoke,
      async requestAccess(input) {
        const outcome = await signIn.requestAccess(input);
        reads.current()!.scopeAccess = outcome;
        return outcome;
      },
      clients: {
        ...signIn.clients,
        async create(record) {
          // A URL may expand when normalized. Bound what gets copied to every pending sign-in.
          if (Buffer.byteLength(JSON.stringify(record)) > MAX_REGISTER_BYTES)
            throw new Error("Client metadata too large");
          await signIn.clients.create(record);
        },
      },
    },
    async registerGrantee(connection, redirectUri) {
      await ensureMcpGranteeRegistered({
        connection,
        gateway: gateway.client,
        gatewayConfig,
        gatewayUrl,
        appUrl: appUrlFromOAuthRedirectUri(redirectUri, "Claude"),
        fetch: gateway.fetch,
      });
    },
    async ownerReady(binding) {
      try {
        await envelopes.get(await identities.current(binding));
        return true;
      } catch {
        return false;
      }
    },
    async verifyGrants(connection, binding, grants) {
      return verifyTeeMcpGrants({
        connection,
        binding,
        grants,
        chainId,
        gatewayConfig,
        gateway: gateway.client,
      });
    },
    async verifyCurrentGrants(connection, binding) {
      const read = reads.current();
      if (read) return reads.verify(read, connection, binding);
      const grants = await reads.check(connection, binding);
      if (grants.refused.length) throw new GatewayUnavailable();
      return grants.live;
    },
    async dispatch(request, connection, binding) {
      const read = reads.current()!;
      const message = await request.json();
      const outcome = read.scopeAccess;
      if (outcome) {
        const result = await answerScopeAccess(message.params.arguments, {
          connection,
          requestScopeAccess: async () => outcome,
        });
        return Response.json({ jsonrpc: "2.0", id: message.id, result });
      }
      for (let attempt = 0; ; attempt++) {
        try {
          if (attempt) await reads.verify(read, connection, binding);
          return await dispatch({
            pool,
            clock,
            report,
            read,
            connection,
            message,
          });
        } catch (error) {
          if (
            attempt === 0 &&
            error instanceof SandboxLost &&
            !read.signal.aborted
          ) {
            report("mcp-retry");
            continue;
          }
          return placementFailure(message, error, report) ?? unavailable();
        }
      }
    },
  });
  const limits = new Map([
    ["/mcp/oauth/register", createLimiter(LIMITS.register, clock)],
    ["/mcp/oauth/authorize", createLimiter(LIMITS.authorize, clock)],
    ["/v1/mcp/readiness", createLimiter(LIMITS.readiness, clock)],
  ]);
  async function handle(request: Request, address?: string) {
    const url = new URL(request.url);
    const path = getPath(request);
    if (draining) return unavailable();
    if (path.startsWith(AGENT_PREFIX)) return agents.fetch(request);
    if (path === "/mcp")
      return reads.run(request, async () => {
        await signIn.assertServable();
        return ingress.fetch(request);
      });
    await signIn.assertServable();
    if (path === "/healthz") return Response.json({ ok: true });
    if (request.method !== "OPTIONS") {
      const wait = limits.get(path)?.take(address);
      if (wait) {
        report("limit-reached", { status: 429 });
        return Response.json(
          { error: "rate_limited" },
          { status: 429, headers: { "retry-after": String(wait) } },
        );
      }
    }
    if (
      path === "/mcp/oauth/authorize" &&
      Buffer.byteLength(url.search) > MAX_AUTHORIZE_QUERY
    )
      return new Response(null, { status: 414 });
    return ingress.fetch(request);
  }
  // The pool knows about leases. Also count work before acquisition, including
  // verification and owner routes, until the handler has produced its response.
  let admitted = 0;
  let handlersDone: (() => void) | undefined;
  async function drain(deadlineMs: number, fromLauncher = false) {
    if (draining) return drained;
    draining = true;
    cancelSample();
    const ms = Math.max(0, Math.min(POOL_LIMITS.drainMs, deadlineMs));
    const until = clock.now() + ms;
    ports.onDrain?.(ms);
    pool.stopStarting();
    if (admitted && ms > 0) {
      await bounded(
        clock,
        new Promise<void>((resolve) => {
          handlersDone = resolve;
        }),
        { ms },
      ).catch(() => undefined);
      handlersDone = undefined;
    }
    const left = Math.max(0, until - clock.now());
    if (!left) reads.abortAll();
    await pool.drain(left);
    reads.abortAll();
    closing.abort();
    // The launcher accepts this only during its own drain window. A lost
    // acknowledgement cannot keep the front door alive past the deadline.
    const remaining = until - clock.now();
    if (fromLauncher && remaining > 0) {
      try {
        await bounded(clock, ports.host.drained(), {
          ms: Math.min(remaining, 1000),
        });
      } catch {
        report("host-unreachable");
      }
    }
    report("drained");
    finish();
  }
  // The keeper checks signed time. The untrusted host only receives numbers
  // and a stalled metrics sink must never stall the next keeper check.
  let reporting = false;
  const scheduleSample = () => clock.after(10_000, () => void sample());
  let cancelSample = scheduleSample();
  async function sample() {
    const status = await keeper.status().catch(() => null);
    if (draining) return;
    if (!status || !trustedKeeper(status) || status.seed !== "ready") {
      report("fatal");
      return drain(0);
    }
    cancelSample = scheduleSample();
    if (reporting) return;
    reporting = true;
    const { used, total, queued } = pool.numbers();
    try {
      await bounded(
        clock,
        ports.host.metrics({
          ...report.takeCounts(),
          places_used_now: used,
          places_total_now: total,
          queued_now: queued,
          clock_drift_ms_now: status.clockDriftMs,
        }),
        { signal },
      );
    } catch {
      report("host-unreachable");
    } finally {
      reporting = false;
    }
  }
  pool.open((ms) => void drain(ms, true));
  return {
    drained,
    drain,
    async fetch(request, address) {
      const start = clock.now();
      admitted++;
      const response = await handle(request, address)
        .catch(unavailable)
        .finally(() => {
          if (--admitted === 0) handlersDone?.();
        });
      report("http-request", {
        status: response.status,
        ms: clock.now() - start,
      });
      if (
        response.status >= 400 &&
        !new URL(request.url).pathname.startsWith(AGENT_PREFIX) &&
        !response.headers.has("access-control-allow-origin")
      )
        return approvalCors(response, approvalUrl);
      return response;
    },
  };
}
