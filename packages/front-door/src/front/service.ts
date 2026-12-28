import { getPath } from "hono/utils/url";
import { SandboxLost, POOL_LIMITS } from "./pool.js";
import { checkHttpsSettings } from "./settings.js";
import { createReads } from "./reads.js";
import {
  createActivitySlots,
  personPool,
  dispatch,
  placementFailure,
} from "./dispatch.js";

import type { DataPortabilityGatewayConfig } from "@opendatalabs/vana-sdk/node";
import {
  type McpConnectionRecord,
  answerScopeAccess,
  appUrlFromOAuthRedirectUri,
  ensureMcpGranteeRegistered,
  READ_ONLY_MCP_PROFILE,
  vanaWebMcpScopeRequestApprovalUrl,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  createTeeMcpIngress,
  ingressCorsOrigin,
  type McpOwnerBinding,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import type {
  ActivityResult,
  FrontKeeper,
  HostControl,
} from "../contracts/index.js";
import type { KeyDeriver } from "../keys/index.js";
import { createStoredPositions, type Positions } from "../state/positions.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { openState, trustedKeeper } from "./startup.js";
import type { openDynamo } from "../state/dynamo.js";
import { createDailyLimit } from "../state/limits.js";
import { createActivity } from "../state/activity.js";
import {
  failure,
  nothingSharedAnswer,
  parseError,
  scopeRefusal,
} from "./mcp-answers.js";
import { PersonRequestTooLarge } from "./person-link.js";
import { createSharedLimiter } from "./shared-limits.js";
import {
  deriveSignInKeys,
  openMemorySignIn,
  createHostedSignIn,
  createRecordCodec,
} from "../state/index.js";
import { createAgentRoutes, AGENT_PREFIX } from "./agent-routes.js";
import { bounded, systemClock, type Clock } from "./clock.js";
import { createEnvelopes } from "./envelope.js";
import { createGateway } from "./gateway.js";
import { checkHostedMcpAccess } from "./hosted-mcp-access.js";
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
  /** Page origins that may list and revoke connections, besides the approval
   * page. */
  connectionOrigins?: string[];
  allowedRedirectUris: string[];
  gatewayConfig: DataPortabilityGatewayConfig;
  gatewayUrl: string;
  storageUrl: string;
  tokenSha256: string;
  minimumEra: number;
  hostedMcpAccess?: true;
  dynamo?: {
    region: string;
    tableName: string;
    current: string;
    next?: string;
  };
  spare: number;
}

export interface FrontPorts {
  keeper: FrontKeeper;
  host: HostControl;
  clock?: Clock;
  requestFetch?: typeof fetch;
  report?: Report;
  positions?: Positions;
  openDynamo?: typeof openDynamo;
  /** Transfer the startup subscription to the pool. */
  beforePoolOpen?(): void;
  /** Stop accepting HTTPS connections and let pending writes flush. */
  onDrain?(remainingMs: number): void;
}

export interface FrontDoor {
  fetch(request: Request, address?: string): Promise<Response>;
  drain(deadlineMs: number): Promise<void>;
  drained: Promise<boolean>;
}

/** Match ingress CORS even for responses produced before or after Hono. */
export function createErrorCors(
  settings: Pick<FrontSettings, "approvalUrl" | "connectionOrigins">,
) {
  const allowOrigin = ingressCorsOrigin(settings);
  return (request: Request, { headers }: Response) => {
    // The ingress has already decided for its own answers.
    if (/\borigin\b/i.test(headers.get("vary") ?? "")) return;
    headers.append("vary", "Origin");
    headers.set("access-control-expose-headers", "WWW-Authenticate");
    const origin = allowOrigin(request);
    if (origin) headers.set("access-control-allow-origin", origin);
  };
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
    openDynamo: (input) => bounded(clock, raw.openDynamo(input), { signal }),
    deriveKey: (path) =>
      bounded(clock, raw.deriveKey(path), {
        signal,
        late: (value) => value.key.fill(0),
      }),
    attestCsr: (data) => bounded(clock, raw.attestCsr(data), { signal }),
    info: (data) => bounded(clock, raw.info(data), { signal }),
    assign: (input) => raw.assign(input),
    release: (id) => bounded(clock, raw.release(id), { signal }),
  };
  const {
    origin,
    approvalUrl,
    connectionOrigins,
    allowedRedirectUris,
    gatewayUrl,
    gatewayConfig,
    minimumEra,
    hostedMcpAccess,
    tokenSha256,
  } = settings;
  const { chainId } = gatewayConfig;
  checkHttpsSettings(settings);
  const devMcp = origin === "https://mcp-dev.vana.org" && chainId === 14800;
  if (hostedMcpAccess !== undefined && (hostedMcpAccess !== true || !devMcp))
    throw new Error("Invalid hostedMcpAccess setting");
  const initial = await keeper.status();
  if (!trustedKeeper(initial) || initial.seed !== "ready")
    throw new Error("Keeper unavailable");
  const keys: KeyDeriver = keeper;
  const gateway = createGateway(gatewayUrl, ports.requestFetch);
  const signInKeys = await deriveSignInKeys(keeper);
  const shared =
    settings.dynamo === undefined
      ? undefined
      : await openState(settings.dynamo, keeper, ports.openDynamo);
  const tableName = settings.dynamo?.tableName ?? "memory";
  const signIn = shared
    ? createHostedSignIn({
        keys: signInKeys,
        minimumEra,
        table: shared.table,
        tableName,
      })
    : await openMemorySignIn({ keys: signInKeys, minimumEra });
  try {
    await signIn.assertServable();
  } catch (error) {
    shared?.close();
    throw error;
  }
  const codec = createRecordCodec({ key: signInKeys.state, table: tableName });
  const stores = shared && ([shared.table, codec, signInKeys.lookup] as const);
  const activity = stores && createActivity(...stores);
  const reserveActivity = createActivitySlots();
  const daily = stores && createDailyLimit(...stores);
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
    {
      ...ports,
      keeper,
      positions:
        ports.positions ??
        createStoredPositions(
          shared?.table ?? createMemoryStateTable(),
          codec,
          signInKeys.lookup,
        ),
    },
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
  let finish!: (clean: boolean) => void;
  const drained = new Promise<boolean>((resolve) => {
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
    gateway,
    identities,
    clock,
  });
  const recorder =
    (owner: string, connection: McpConnectionRecord) =>
    async (result: ActivityResult) => {
      await activity
        ?.record(owner, connection, result)
        .catch(() => report("activity-failed"));
    };
  async function admitHostedAccess(
    binding: McpOwnerBinding,
    message?: unknown,
  ) {
    const read = reads.current();
    const parent = read?.signal ?? signal;
    try {
      const person =
        read?.checked?.person ?? (await identities.current(binding, parent));
      const allowed = await checkHostedMcpAccess(
        keys,
        person,
        parent,
        ports.requestFetch,
      );
      if (!identities.isCurrent(person) || parent.aborted) return unavailable();
      if (allowed) return;
      const reason = "Hosted MCP requires a Hosted plan or an active trial.";
      return read
        ? failure(message, reason)
        : Response.json(
            { error: "HOSTED_MCP_PLAN_REQUIRED", message: reason },
            { status: 403 },
          );
    } catch {
      return unavailable();
    }
  }
  const errorCors = createErrorCors(settings);
  const scopeRequestUrl = vanaWebMcpScopeRequestApprovalUrl({
    webOrigin: approvalUrl,
  });
  const ingress = createTeeMcpIngress({
    origin,
    approvalUrl,
    connectionOrigins,
    allowedRedirectUris,
    allowNativeCallbacks: devMcp,
    profile: READ_ONLY_MCP_PROFILE,
    ownerActivity: activity?.list,
    admitApproval: hostedMcpAccess ? admitHostedAccess : undefined,
    async admitCall(binding, message, connection) {
      const read = reads.current()!;
      if (activity) {
        read.releaseActivity = await reserveActivity(read.signal);
        if (!read.releaseActivity || read.signal.aborted) return unavailable();
      }
      if (Array.isArray(message)) {
        await recorder(
          binding.owner,
          connection,
        )({
          tool: null,
          sources: [],
          outcome: "failed",
          count: null,
        });
        return;
      }
      if (hostedMcpAccess) {
        const denied = await admitHostedAccess(binding, message);
        if (denied) return denied;
      }
      const refusal = await scopeRefusal(
        message,
        connection,
        read.checked!.grants,
        recorder(binding.owner, connection),
      );
      if (refusal || !daily) return refusal;
      const refund = await daily(binding.owner);
      if (!refund) {
        return failure(
          message,
          "Daily limit reached. Try again tomorrow (UTC).",
        );
      }
      read.refund = async () => {
        read.refund = undefined;
        if (read.cancelledByCaller) return;
        await refund().catch(() => report("refund-failed"));
      };
      if (read.signal.aborted) {
        await read.refund();
        return unavailable();
      }
    },
    gateway: gateway.client,
    transactions: {
      ...signIn,
      revoke: reads.revoke,
      ownerConnections: reads.ownerConnections,
      approve: reads.commitApproval,
      widen: reads.widen,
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
    verifyGrants: reads.approve,
    verifyCurrentGrants: (connection, binding) =>
      reads.verify(reads.current(), connection, binding),
    async dispatch(request, connection, binding) {
      const read = reads.current()!;
      const text = await request.text();
      let message;
      try {
        message = JSON.parse(text);
      } catch {
        return parseError();
      }
      const record = recorder(binding.owner, connection);
      const outcome = read.scopeAccess;
      if (outcome) {
        const result = await answerScopeAccess(message.params.arguments, {
          connection,
          requestScopeAccess: async () => outcome,
          serverOrigin: origin,
          // Without the read token: the page loads the request as its owner.
          scopeRequestApprovalUrl: (id, { serverOrigin }) =>
            scopeRequestUrl(id, { serverOrigin }),
        });
        await record({
          tool: "request_scope_access",
          sources: [],
          outcome: "ok",
          count: null,
        });
        return Response.json({ jsonrpc: "2.0", id: message.id, result });
      }
      if (!connection.grants.length) {
        await read.refund?.();
        return nothingSharedAnswer(message);
      }
      for (let attempt = 0; ; attempt++) {
        try {
          if (attempt) {
            await reads.verify(read, connection, binding);
            const refusal = await scopeRefusal(
              message,
              connection,
              read.checked!.grants,
              record,
            );
            if (refusal) {
              await read.refund?.();
              return refusal;
            }
          }
          // Identity verification may have finished before a slow grant lookup.
          if (!identities.isCurrent(read.checked!.person)) return unavailable();
          return await dispatch({
            record,
            beginWork,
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
          if (!(error instanceof PersonRequestTooLarge)) await read.refund?.();
          return placementFailure(message, error, report) ?? unavailable();
        }
      }
    },
  });
  const limiter = (route: keyof typeof LIMITS) =>
    shared
      ? createSharedLimiter(
          route,
          LIMITS[route],
          shared.buckets,
          codec,
          signInKeys.lookup,
        )
      : createLimiter(LIMITS[route], clock);
  const limits = new Map([
    ["/mcp/oauth/register", limiter("register")],
    ["/mcp/oauth/authorize", limiter("authorize")],
    ["/v1/mcp/readiness", limiter("readiness")],
  ]);
  async function handle(request: Request, address?: string) {
    const url = new URL(request.url);
    const path = getPath(request);
    if (draining) return unavailable();
    if (path.startsWith(AGENT_PREFIX)) return agents.fetch(request);
    if (path === "/mcp")
      return reads.run(request, async () => {
        await signIn.assertServable();
        const read = reads.current()!;
        try {
          return await ingress.fetch(request);
        } finally {
          // Inline answers and failed placements never hand off to a stream.
          read.releaseActivity?.();
        }
      });
    await signIn.assertServable();
    if (path === "/healthz")
      return Response.json(
        { ok: true },
        { headers: { "cache-control": "no-store" } },
      );
    if (request.method !== "OPTIONS") {
      const wait = await limits.get(path)?.take(address);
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
    return reads.ownerRequest(async () => ingress.fetch(request));
  }
  // Track both the handler and any stream it hands off. Drain may start
  // before EOF, when the stream's final activity write hasn't started yet.
  let admitted = 0;
  let handlersDone: (() => void) | undefined;
  function beginWork() {
    admitted++;
    return () => {
      if (--admitted === 0) handlersDone?.();
    };
  }
  async function drain(deadlineMs: number, fromLauncher = false) {
    if (draining) return void (await drained);
    draining = true;
    cancelSample();
    const ms = Math.max(0, Math.min(POOL_LIMITS.drainMs, deadlineMs));
    const until = clock.now() + ms;
    ports.onDrain?.(ms);
    pool.stopStarting();
    // Leave the final second for stopping sandboxes and acknowledging.
    const budget = Math.max(0, ms - 1000);
    const cutoff = () => {
      reads.abortAll();
      handlersDone?.();
    };
    const cancel = budget ? clock.after(budget, cutoff) : cutoff();
    if (admitted && budget)
      await new Promise<void>((resolve) => {
        handlersDone = resolve;
      });
    handlersDone = undefined;
    const clean = await pool.drain(
      Math.max(0, until - clock.now()),
      fromLauncher ? () => ports.host.drained() : undefined,
    );
    cancel?.();
    closing.abort();
    shared?.close();
    report(clean ? "drained" : "host-unreachable");
    finish(clean);
  }
  // The keeper checks signed time. The untrusted host only receives numbers
  // and a stalled metrics sink must never stall the next keeper check.
  let reporting = false;
  let samples = 0;
  const scheduleSample = () => clock.after(10_000, () => void sample());
  ports.beforePoolOpen?.();
  let cancelSample = scheduleSample();
  async function sample() {
    const status = await keeper.status().catch(() => null);
    if (draining) return;
    if (!status || !trustedKeeper(status) || status.seed !== "ready") {
      report("fatal");
      return drain(0);
    }
    cancelSample = scheduleSample();
    if (++samples % 3 === 0) void reads.sweep(signal);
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
      const done = beginWork();
      const response = await handle(request, address)
        .catch(unavailable)
        .finally(done);
      report("http-request", {
        status: response.status,
        ms: clock.now() - start,
      });
      if (
        response.status >= 400 &&
        !new URL(request.url).pathname.startsWith(AGENT_PREFIX)
      )
        errorCors(request, response);
      return response;
    },
  };
}
