/** The read-only server of one person, for the front door that holds its key. */
import {
  createPersonMcpExecutor,
  createPersonAccess,
  createServerHostedStreamReads,
  hostedReadLimits,
  hostedStreamSyncRead,
  McpGrantRejectedError,
  lookUpAccess,
  withRequestTimeout,
} from "@opendatalabs/personal-server-ts-server/person";
import {
  accountStorageModeFor,
  type OnDemandRequestReads,
  type OnDemandStreamReads,
} from "@opendatalabs/personal-server-ts-core/api";
import { createHostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type {
  HostedSourceId,
  HostedSourcePosition,
} from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import { READ_ONLY_MCP_PROFILE } from "@opendatalabs/personal-server-ts-core/mcp";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { createVanaReadOnlyStorageAdapter } from "@opendatalabs/personal-server-ts-core/storage/adapters";
import { withLegacyProjection } from "@opendatalabs/personal-server-ts-core/storage/legacy-projection";
import {
  createGatewayStreamSyncReader,
  streamSyncNetwork,
} from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  createGatewayDataPointFeed,
  failedLoad,
  loadedScopesStorage,
  scopeLoadMessage,
  scopeSourceName,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import {
  accountStorageModeOf,
  createCutoverReader,
  createHostedModeAuthority,
  createMemoryModeRecordStore,
  createModeAuthority,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import type {
  ActivityResult,
  OwnerHandoff,
  PersonMcpRequest,
} from "../contracts/index.js";
import { activityOf, toolOf } from "./activity.js";
import { CallbackFailed, type CancellableCallbacks } from "./callbacks.js";
import type { LiveRequest, LiveRequests } from "./live-requests.js";
import type { CountingLogger } from "./log.js";
import { createFilesInMemory, createOldFileLoads } from "./old-files.js";
import { PERSON_READ_CONCURRENCY, type PersonSettings } from "./settings.js";

/** Only inside this process: reads are signed for it and checked against it. */
const ORIGIN = "https://person.invalid";
/** How long an answer waits for its positions to reach the front door. */
const SAVE_WAIT_MS = 2_000;

const NOT_GRANTED =
  "This connection no longer has access to this data. Connect it again in Vana.";

export interface PersonAnswer {
  /** The JSON-RPC answer, or null for a message that has none. */
  readonly body: unknown;
  readonly activity: ActivityResult;
}

export interface PersonServer {
  answer(request: PersonMcpRequest, live: LiveRequest): Promise<PersonAnswer>;
  close(): Promise<void>;
}

/** Each load of a request, noted for its activity. */
function noting(
  reads: OnDemandStreamReads,
  note: (loads: readonly ScopeLoad[]) => void,
): OnDemandStreamReads {
  const load: OnDemandStreamReads["load"] = async (...args) => {
    const loads = await reads.load(...args);
    note(loads);
    return loads;
  };
  const ofRequest = (own: OnDemandRequestReads): OnDemandRequestReads => ({
    ...own,
    ...noting(own, note),
    forAnswer: (options) => ofRequest(own.forAnswer(options)),
  });
  return {
    ...reads,
    load,
    forRequest: () => ofRequest(reads.forRequest()),
    since: (startedAt) => ofRequest(reads.since(startedAt)),
  };
}

/** A tool's error, as `createMcpServerForConnection` writes one. */
function refusal(
  message: unknown,
  error: string,
  text: string,
  status?: number,
): unknown {
  const { id = null } = (message ?? {}) as { id?: unknown };
  const retryable = error !== "scope_not_granted" && status !== 413;
  return toolOf(message) === null
    ? { jsonrpc: "2.0", id, error: { code: -32_000, message: text } }
    : {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify(
                { error, retryable, message: text, status },
                null,
                2,
              ),
            },
          ],
        },
      };
}

export function createPersonServer(options: {
  readonly settings: PersonSettings;
  readonly secret: OwnerHandoff;
  readonly callbacks: CancellableCallbacks;
  readonly requests: LiveRequests;
  /** Reads only, and only for a live request. */
  readonly fetch: typeof fetch;
  readonly logger: CountingLogger;
}): PersonServer {
  const { settings, secret, callbacks, requests } = options;
  const { owner, chainId } = secret;
  const { gateway } = settings;
  // The shared code takes a pino logger, and calls only these levels.
  const logger = options.logger as unknown as Parameters<
    typeof createServerHostedStreamReads
  >[0]["logger"];
  const keyring = createOwnerKeyring({
    legacySignature: secret.secret,
    streamRoot: "legacy-v1",
  });
  const config = ServerConfigSchema.parse({
    gateway,
    storage: { config: { vana: { apiUrl: settings.storageUrl } } },
  });
  const hostedFetch = withRequestTimeout(options.fetch);
  async function lookup<T>(resource: string, id: string): Promise<T | null> {
    try {
      return await lookUpAccess(async () => {
        const response = await hostedFetch(
          `${gateway.url}/v1/${resource}/${encodeURIComponent(id)}`,
          { cache: "no-store" },
        );
        if (response.status === 404) return null;
        if (!response.ok) throw new Error("Gateway lookup failed");
        return ((await response.json()) as { data: T }).data;
      });
    } catch (error) {
      // Later grant checks can fail after all source loads succeeded.
      requests
        .current()
        ?.loads.set("*", failedLoad("*", "gateway_unavailable"));
      throw error;
    }
  }
  const lookups: Pick<GatewayClient, "getGrant" | "getBuilder"> = {
    getGrant: (id) => lookup("grants", id),
    getBuilder: (address) => lookup("builders", address),
  };
  const gatewayClient = lookups as GatewayClient;

  async function authorizeRead(read: {
    method: "GET" | "HEAD";
    url: string;
    signal?: AbortSignal;
  }): Promise<string> {
    const uri = new URL(read.url).pathname;
    const request = requests.current();
    if (!request?.access?.mayReadPath(uri))
      throw new Error("No active request for this path");
    const { authorization } = await callbacks.signStorageRead(
      { requestId: request.id, method: read.method, uri },
      read.signal
        ? AbortSignal.any([request.signal, read.signal])
        : request.signal,
    );
    return authorization;
  }
  /** Files and streams apart, so one kind does not slow the other down. */
  const storageAdapter = () =>
    createVanaReadOnlyStorageAdapter({
      config,
      serverOwner: owner,
      readOnly: { authorizeRead, onSigningFailure: "refuse" },
      fetch: hostedFetch,
      logger,
    });

  /** The newest position of each source that the front door does not have. */
  const unsaved = new Map<string, HostedSourcePosition>();
  // Start callbacks only at release. A read that finishes later merely
  // queues its position for the next request allowed to save it.
  async function savePositions(request: LiveRequest) {
    if (!request.access || !unsaved.size) return;
    const { sources } = request.access;
    const stop = new AbortController();
    const signal = AbortSignal.any([request.signal, stop.signal]);
    const timeout = setTimeout(() => stop.abort(), SAVE_WAIT_MS).unref();
    try {
      const results = await Promise.allSettled(
        [...unsaved].map(async ([key, position]) => {
          if (
            !request.positionKeys.has(key) ||
            (sources !== "all" && !sources.has(position.connector))
          )
            return;
          await callbacks.savePosition(
            { requestId: request.id, position },
            signal,
          );
          if (unsaved.get(key) === position) unsaved.delete(key);
        }),
      );
      request.signal.throwIfAborted();
      for (const result of results) {
        if (result.status !== "rejected") continue;
        if (
          result.reason instanceof CallbackFailed &&
          result.reason.status === 409
        )
          return "full";
        return "unavailable";
      }
    } finally {
      clearTimeout(timeout);
    }
  }

  async function savedSources(request: LiveRequest) {
    const result: HostedSourceId[] = [];
    let cursor: string | null = null;
    const seen = new Set<string>();
    do {
      const page = await callbacks.listPositions(
        { requestId: request.id, cursor },
        request.signal,
      );
      for (const source of page.sources) {
        if (!request.access?.mayReadSource(source.connector))
          throw new Error("Unexpected position");
        result.push(source);
      }
      cursor = page.next;
      if (cursor !== null) {
        if (seen.has(cursor) || seen.size >= 128)
          throw new Error("Invalid position page");
        seen.add(cursor);
      }
    } while (cursor !== null);
    return result;
  }

  const limits = hostedReadLimits({});
  const reads = createServerHostedStreamReads({
    requestSignal: () => requests.current()?.signal ?? AbortSignal.abort(),
    settings: {
      ...limits,
      ...PERSON_READ_CONCURRENCY,
      positions: {
        load: async () => secret.positions,
        async listSources() {
          const request = requests.current();
          if (!request?.access) throw new Error("No active request");
          return (request.savedSources ??= savedSources(request));
        },
        used(position) {
          requests
            .current()
            ?.positionKeys.add(
              controlScope(position.connector, position.namespace),
            );
        },
        onFailure() {
          const request = requests.current();
          if (request) request.positionFailed = true;
        },
        async loadSource(source) {
          const request = requests.current();
          if (!request?.access?.mayReadSource(source.connector))
            throw new Error("No active request for this source");
          return callbacks.loadPosition(
            { requestId: request.id, source },
            request.signal,
          );
        },
        async save(position) {
          unsaved.set(
            controlScope(position.connector, position.namespace),
            position,
          );
        },
      },
    },
    owner,
    network: streamSyncNetwork(gateway),
    keyring,
    registry: createGatewayStreamSyncReader({
      gatewayUrl: gateway.url,
      ownerAddress: owner,
      fetch: hostedFetch,
    }),
    storage: storageAdapter(),
    logger,
  });

  const mode = createHostedModeAuthority({
    authority: createModeAuthority({ store: createMemoryModeRecordStore() }),
    owner,
    readCutover: createCutoverReader({
      gatewayUrl: gateway.url,
      ownerAddress: owner,
      chainId,
      registryAddress: gateway.contracts.dataRegistry as `0x${string}`,
      async authorize({ signal }) {
        const request = requests.current();
        if (!request) throw new Error("No request needs this");
        const { authorization } = await callbacks.signCutoverRead(
          { requestId: request.id },
          AbortSignal.any([request.signal, signal]),
        );
        return authorization;
      },
      fetch: options.fetch,
    }),
    onWarning: () => options.logger.warn(),
  });
  const accountStorageMode = accountStorageModeFor(
    accountStorageModeOf(mode),
    owner,
  );
  const files = createFilesInMemory();
  const oldFiles = createOldFileLoads({
    files: {
      storage: files,
      storageAdapter: storageAdapter(),
      gateway: gatewayClient,
      // Only a load of everything moves it.
      cursor: { read: async () => null, write: async () => undefined },
      keyring,
      serverOwner: owner,
      logger,
      dataPointFeed: createGatewayDataPointFeed({
        gatewayUrl: gateway.url,
        fetch: hostedFetch,
      }),
    },
    limits,
    mode: accountStorageMode,
    refreshMode: mode.refresh,
  });
  const loadedStorage = (loads: readonly ScopeLoad[]) =>
    withLegacyProjection(loadedScopesStorage(files, loads, accountStorageMode));

  const note = (loads: readonly ScopeLoad[]) => {
    const request = requests.current();
    for (const load of loads) request?.loads.set(load.scope, load);
  };
  const open = createPersonAccess({
    owner,
    chainId,
    gateway: gatewayClient,
    gatewayConfig: gateway,
    serverOrigin: ORIGIN,
  });
  const execute = createPersonMcpExecutor({
    profile: READ_ONLY_MCP_PROFILE,
    logger,
    serverOrigin: ORIGIN,
    serverOwner: owner,
    gateway: gatewayClient,
    accessLogWriter: {
      write: async ({ scope }) => void requests.current()?.read.add(scope),
    },
    dataStorage: loadedStorage([failedLoad("*", "gateway_unavailable")]),
    loadedStorage,
    streamSyncRead: {
      ...hostedStreamSyncRead(reads),
      onDemand: noting(reads, note),
    },
    accountStorageMode,
    refreshAccountMode: mode.refresh,
    async loadScopes(scopes, asked) {
      const loads = await oldFiles.load(scopes, asked);
      note(loads);
      return loads;
    },
  });

  const toRequest = (message: unknown, signal: AbortSignal) =>
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify(message),
      signal,
    });

  async function run(
    { message, connection }: PersonMcpRequest,
    live: LiveRequest,
  ): Promise<unknown> {
    // A batch would hold one checked answer while another call still runs.
    if (Array.isArray(message))
      return {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message:
            "JSON-RPC batches are not supported. Send one request at a time.",
        },
      };
    let opened: Awaited<ReturnType<typeof open>>;
    try {
      opened = await open(connection);
    } catch (error) {
      live.signal.throwIfAborted();
      if (error instanceof McpGrantRejectedError) {
        live.refused = true;
        return refusal(message, "scope_not_granted", NOT_GRANTED);
      }
      const unavailable = failedLoad("*", "gateway_unavailable");
      live.loads.set("*", unavailable);
      return refusal(
        message,
        "temporarily_unavailable",
        scopeLoadMessage(unavailable),
      );
    }
    live.access = createHostedReadAccess({
      owner,
      chainId,
      grants: opened.connection.grants,
    });
    let saveFailure: Awaited<ReturnType<typeof savePositions>>;
    const response = await execute(
      toRequest(message, live.signal),
      opened.connection,
      {
        ...opened.access,
        async beforeReleaseChecks() {
          saveFailure = await savePositions(live);
        },
      },
    );
    const text = await response.text();
    // Keep the final grant checks even if a save failed, but never release
    // data without its high-water mark. A later granted request retries it.
    if (saveFailure === "full")
      return refusal(
        message,
        "position_limit",
        "Source position limit reached. Open Vana on your computer to use this source.",
        413,
      );
    if (saveFailure || live.positionFailed) {
      live.loads.set("*", failedLoad("*", "gateway_unavailable"));
      return refusal(
        message,
        "temporarily_unavailable",
        "Source position unavailable. Try again shortly.",
      );
    }
    return text === "" ? null : (JSON.parse(text) as unknown);
  }

  return {
    async answer(request, live) {
      const { message, connection } = request;
      const answer = await run(request, live);
      const activity = activityOf({
        message,
        answer,
        refused: live.refused,
        granted: live.refused
          ? []
          : connection.grants.flatMap(({ scopes }) => scopes),
        loads: live.loads,
        read: live.read,
      });
      if (
        activity.reason === "source_too_large" &&
        activity.outcome === "failed"
      ) {
        for (const load of live.loads.values()) {
          if (load.state === "failed" && load.reason === "too_large") {
            const source = scopeSourceName(load.scope) ?? "This source";
            return {
              activity,
              body: refusal(
                message,
                "SOURCE_TOO_LARGE",
                `${source} exceeds the ${limits.maxSourceBytes / 1_000_000} MB limit. Open Vana on your computer to use it.`,
                413,
              ),
            };
          }
        }
      }
      return { activity, body: answer };
    },
    async close() {
      await Promise.allSettled([mode.close(), reads.close(), oldFiles.close()]);
    },
  };
}
