import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import {
  authenticateRequest,
  mapSdkAuthError,
} from "@opendatalabs/personal-server-ts-core/auth";
import {
  NotOwnerError,
  ProtocolError,
} from "@opendatalabs/personal-server-ts-core/errors";
import { PdppError } from "@opendatalabs/personal-server-ts-core/errors/pdpp";
import type { OwnedAccountStorageMode } from "@opendatalabs/personal-server-ts-core/api";
import type { LocalSync } from "@opendatalabs/personal-server-ts-core/localdb";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import {
  AuthorizationSessionStore,
  declaredSourceId,
  GrantLifecycleService,
  initializePdppAuthStore,
  MAX_DECLARATION_BYTES,
  parseDeclaration,
  PdppTokenService,
  validateGrantLifetimeSeconds,
  type DeclarationSnapshot,
  type RegisteredRedirectPolicy,
} from "@opendatalabs/personal-server-ts-core/pdpp/browser";
import {
  PdppBindingError,
  pdppAsMetadataHandler,
  pdppAuthRoutes,
  pdppBlobsRoutes,
  pdppIssuerIdentifier,
  pdppRecordsRoutes,
  pdppProtectedResourceMetadata,
  pdppAccessLogFor,
  recordReadGrantLimiter,
  resolveRetainedSourceId,
  toStreamDeclarations,
} from "@opendatalabs/personal-server-ts-core/pdpp-http";
import { DEFAULTS } from "@opendatalabs/personal-server-ts-core/schemas";
import type { PdppTokenContext } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import type {
  PdppBlobMeta,
  PdppRecordEnvelopeInput,
  StreamDeclaration,
  StreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createRecordDataValidator } from "@opendatalabs/personal-server-ts-core/storage/pdpp-records/schema";
import { createMemoryRecordStore } from "@opendatalabs/personal-server-ts-core/storage/pdpp-records/memory";
import { REPLICA_SOURCE_MAX_BLOB_BYTES } from "@opendatalabs/personal-server-ts-core/replication/limits";
import { openPdppSql } from "./pdpp-sql.js";
import { resolveLitePdppClient } from "./pdpp-cimd.js";
import type {
  LitePdppBinding,
  LitePdppPersistence,
  LitePdppStoredState,
} from "./pdpp-persistence.js";

const AS_METADATA = "/.well-known/oauth-authorization-server";
const RS_METADATA = "/.well-known/oauth-protected-resource";
const AS_BASE = "/pdpp/v1";
const STORAGE_RETRY = { "Cache-Control": "no-store", "Retry-After": "5" };

export interface LitePdppSource {
  /** Raw source declaration JSON, or a snapshot already parsed by Core. */
  declaration: string | DeclarationSnapshot;
  /** Stable owner-visible connection id. Choose a different id per account. */
  instanceId: string;
  /** Connector name accepted in the owner ingest query. Defaults to "lite". */
  method?: string;
}

export interface LitePdppOptions {
  sources?: readonly LitePdppSource[];
  clients?: readonly RegisteredRedirectPolicy[];
  cimdFetcher?: typeof fetch;
  publicOrigin?: string | (() => string);
  /** createIndexedDbPsLiteRuntime supplies per-owner IndexedDB by default. */
  persistence?: LitePdppPersistence;
  /**
   * How long access an owner approves lasts, in seconds, counted from the
   * moment the app asks to be authorized (the end is fixed then, and renewed
   * only if the owner opens the review after it has passed), for every app.
   * Must be a positive whole number up to 100 years, or null; anything else
   * refuses to start. Unset means 180 days, the same default as the server's
   * `pdpp.defaultGrantLifetimeSeconds`; null means access never ends. Lite
   * registers no per-app lifetime, so this is the only lifetime.
   */
  defaultGrantLifetimeSeconds?: number | null;
  /**
   * How fast each app grant may read records and files. Same meaning and
   * defaults as the server's `pdpp.recordReadRate` (on, a burst of 1000
   * reads, then 100 a second); `enabled: false` turns the limit off. The
   * owner's own reads are never limited.
   */
  recordReadRate?: Partial<{
    enabled: boolean;
    burstRequests: number;
    requestsPerSecond: number;
  }>;
}

/** The server config's own default, not a copy of it. */
export const LITE_DEFAULT_GRANT_LIFETIME_SECONDS =
  DEFAULTS.pdpp.defaultGrantLifetimeSeconds;

export interface LitePdppReplaceInput {
  instanceId: string;
  stream: string;
  emittedAt: string;
  records: readonly Pick<PdppRecordEnvelopeInput, "key" | "data" | "op">[];
}

export interface LitePdppHandle {
  readonly publicUrl: string;
  registerSource(source: LitePdppSource): Promise<DeclarationSnapshot>;
  replaceRecords(
    input: LitePdppReplaceInput,
  ): Promise<
    ReturnType<ReturnType<typeof createMemoryRecordStore>["replaceStream"]>
  >;
  storeBlob(input: {
    instanceId: string;
    bytes: Uint8Array;
    mimeType: string;
  }): Promise<PdppBlobMeta>;
}

type HostOptions = {
  owner?: `0x${string}`;
  now: () => Date;
  publicOrigin: () => string;
  authorizeOwner(request: Request): Promise<void>;
  accountStorageMode: OwnedAccountStorageMode;
  localSync?: () => Promise<LocalSync>;
  localOwnerRecords?(
    request: Request,
    stream: string,
    recordKey?: string,
  ): Promise<Response>;
  /**
   * Where the owner's access feed is kept; app reads are recorded here.
   * Required: a host without one would serve reads that never reach the feed.
   */
  accessLogWriter: AccessLogWriter;
  logger?: {
    info?(fields: object, message: string): void;
    warn?(fields: object, message: string): void;
    error?(fields: object, message: string): void;
  };
};

function isRsPath(path: string): boolean {
  return (
    path === "/v1/streams" ||
    path.startsWith("/v1/streams/") ||
    path.startsWith("/v1/blobs/") ||
    path === "/v1/records/completions"
  );
}

export function isLitePdppPath(path: string): boolean {
  return (
    path === AS_METADATA ||
    path === `${AS_METADATA}${AS_BASE}` ||
    path === RS_METADATA ||
    path.startsWith(`${AS_BASE}/`) ||
    isRsPath(path)
  );
}

function notDurable(isResource: boolean): Response {
  if (isResource) {
    return Response.json(
      new PdppError("api_error", "PDPP state is unavailable").toJSON(
        `req_${crypto.randomUUID()}`,
      ),
      {
        status: 500,
        headers: STORAGE_RETRY,
      },
    );
  }
  return Response.json(
    {
      error: "temporarily_unavailable",
      error_description: "PDPP state is unavailable",
    },
    {
      status: 503,
      headers: STORAGE_RETRY,
    },
  );
}

function bearer(header: string | undefined | null): string | undefined {
  return header?.match(/^Bearer\s+(\S+)$/i)?.[1];
}

export function createLitePdpp(options: LitePdppOptions, host: HostOptions) {
  const owner = host.owner?.toLowerCase();
  // Checked once, at start, with the rule the server config uses: a positive
  // whole number of seconds up to 100 years, or null for no end. Anything
  // else (0, NaN, negative, fractional, huge) throws here rather than
  // silently approving endless or already-ended access.
  const grantLifetimeSeconds = validateGrantLifetimeSeconds(
    options.defaultGrantLifetimeSeconds === undefined
      ? LITE_DEFAULT_GRANT_LIFETIME_SECONDS
      : options.defaultGrantLifetimeSeconds,
  );
  const persistence = options.persistence;
  const origin = host.publicOrigin;
  const logger = {
    info: (fields: object, message: string) =>
      host.logger?.info?.(fields, message),
    warn: (fields: object, message: string) =>
      host.logger?.warn?.(fields, message),
    error: (fields: object, message: string) =>
      host.logger?.error?.(fields, message),
  };

  // One limiter for the host's lifetime: stored state can be reloaded under
  // it, and its counters must outlive a reload. Throws on an invalid policy.
  const readRatePolicy = {
    ...DEFAULTS.pdpp.recordReadRate,
    ...options.recordReadRate,
  };
  const readRateLimit = readRatePolicy.enabled
    ? recordReadGrantLimiter(readRatePolicy, () => host.now().getTime())
    : undefined;

  const app = new Hono();
  app.use(
    "*",
    cors({
      origin: "*",
      allowHeaders: ["Content-Type", "Authorization", "PDPP-Version", "Prefer"],
      exposeHeaders: [
        "PDPP-Version",
        "Request-Id",
        "PDPP-Refusal-Reason",
        "WWW-Authenticate",
        "Retry-After",
        "Cache-Control",
      ],
      allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
      maxAge: 86400,
    }),
  );
  const metadata = pdppAsMetadataHandler(origin, "current", true);
  for (const path of [
    AS_METADATA,
    `${AS_METADATA}${AS_BASE}`,
    `${AS_BASE}${AS_METADATA}`,
  ]) {
    app.get(path, metadata);
  }
  app.get(RS_METADATA, (c) => {
    const resource = origin();
    return c.json(
      pdppProtectedResourceMetadata({
        resource,
        coreQueryBase: "/v1",
        authorizationServers: [pdppIssuerIdentifier(resource)],
      }),
    );
  });
  app.all("*", async (c) => {
    if (!owner) return notDurable(isRsPath(c.req.path));
    try {
      return await run(
        async (state) => {
          const match =
            c.req.method === "GET" &&
            /^\/v1\/streams\/([^/]+)\/records(?:\/([^/]+))?$/.exec(c.req.path);
          const query = new URL(c.req.url).searchParams;
          const source =
            match && match[2] !== undefined
              ? query.get("instance_id")
              : query.get("source");
          if (
            match &&
            host.localOwnerRecords &&
            (match[2] === undefined || source !== null) &&
            !state.hasSource(source) &&
            (await verifyExistingOwner(c.req.raw))
          ) {
            return host.localOwnerRecords(
              c.req.raw,
              decodeURIComponent(match[1]),
              match[2] === undefined ? undefined : decodeURIComponent(match[2]),
            );
          }
          const response = await state.routes.fetch(c.req.raw);
          if (
            response.ok &&
            (c.req.method === "GET" || c.req.method === "HEAD") &&
            c.req.path.startsWith("/v1/blobs/")
          ) {
            response.headers.set("Cache-Control", "no-store");
          }
          return response;
        },
        c.req.method === "POST" || c.req.method === "DELETE",
      );
    } catch (error) {
      logger.error({ err: error }, "PDPP Lite state could not be committed");
      return notDurable(isRsPath(c.req.path));
    }
  });

  const ownerChecks = new WeakMap<Request, Promise<boolean>>();
  function verifyExistingOwner(request: Request): Promise<boolean> {
    const existing = ownerChecks.get(request);
    if (existing) return existing;
    if (
      !request.headers.has("Authorization") ||
      bearer(request.headers.get("Authorization"))?.startsWith("pdpp_")
    ) {
      return Promise.resolve(false);
    }
    const check = host.authorizeOwner(request).then(
      () => true,
      () => false,
    );
    ownerChecks.set(request, check);
    return check;
  }

  async function createState(saved?: LitePdppStoredState) {
    if (saved && saved.version !== 1)
      throw new Error("Unsupported PDPP Lite state");
    const sql = await openPdppSql(saved?.authorization);
    try {
      const pairwiseKey =
        saved?.pairwiseKey ??
        globalThis.crypto.getRandomValues(new Uint8Array(32));
      const store = initializePdppAuthStore(sql, { pairwiseKey });
      return wireState(sql, store, saved, pairwiseKey);
    } catch (error) {
      sql.close();
      throw error;
    }
  }

  function wireState(
    sql: Awaited<ReturnType<typeof openPdppSql>>,
    store: ReturnType<typeof initializePdppAuthStore>,
    saved: LitePdppStoredState | undefined,
    pairwiseKey: Uint8Array,
  ) {
    const sessions = new AuthorizationSessionStore(saved?.sessions);
    const lifecycle = new GrantLifecycleService(store, {
      clock: host.now,
      recoverySessions: saved?.recoverySessions,
    });
    const tokens = new PdppTokenService(store, { clock: host.now });
    const records = createMemoryRecordStore(saved?.records);
    const bindings = new Map(
      saved?.bindings.map((binding) => [binding.instanceId, binding]),
    );
    const current = new Map<string, DeclarationSnapshot>();
    const streams = new Map<string, StreamDeclaration[]>();
    const configuredMethods = new Map<string, string[]>();
    const claims = new Map(
      saved?.blobClaims.map(([instance, ids]) => [instance, new Set(ids)]),
    );
    const cursorKey =
      saved?.cursorKey ?? globalThis.crypto.getRandomValues(new Uint8Array(32));

    function install(binding: LitePdppBinding) {
      bindings.set(binding.instanceId, binding);
      current.set(binding.sourceId, binding.snapshot);
      streams.set(binding.sourceId, toStreamDeclarations(binding.snapshot));
      configuredMethods.set(binding.instanceId, [binding.method]);
    }
    for (const binding of bindings.values()) install(binding);

    function register(source: LitePdppSource): DeclarationSnapshot {
      const {
        instanceId,
        method = "lite",
        declaration,
      } = structuredClone(source);
      if (!instanceId || instanceId.includes("\0") || !method)
        throw new Error("Invalid PDPP connection");
      let snapshot: DeclarationSnapshot;
      let document: string | undefined;
      if (typeof declaration === "string") {
        if (
          new TextEncoder().encode(declaration).byteLength >
          MAX_DECLARATION_BYTES
        )
          throw new Error("PDPP declaration is too large");
        const id = declaredSourceId(declaration);
        if (!id) throw new Error("Invalid PDPP declaration source id");
        const parsed = parseDeclaration(declaration, id);
        if (!parsed.ok) throw new Error(parsed.failure.message);
        snapshot = parsed.snapshot;
        document = declaration;
      } else {
        snapshot = declaration;
      }
      const sourceId = snapshot.source_id;
      const existing = bindings.get(instanceId);
      if (
        existing &&
        (existing.sourceId !== sourceId || existing.method !== method)
      )
        throw new Error("A PDPP instance already has a different binding");
      store.retainDeclaration(snapshot, document);
      const retained = store.getDeclaration(sourceId, snapshot.version);
      if (!retained) throw new Error("PDPP declaration could not be retained");
      for (const binding of bindings.values()) {
        if (binding.sourceId === sourceId)
          install({ ...binding, snapshot: retained });
      }
      install({ sourceId, instanceId, method, snapshot: retained });
      return structuredClone(retained);
    }
    for (const source of options.sources ?? []) {
      if (!bindings.has(source.instanceId)) register(source);
    }

    const declarations: StreamDeclarationRegistry = {
      get(stream, source) {
        if (source !== undefined)
          return streams.get(source)?.find((entry) => entry.name === stream);
        const matching = this.list().filter((entry) => entry.name === stream);
        return matching.length === 1 ? matching[0] : undefined;
      },
      forInstance(instance, stream) {
        const binding = bindings.get(instance);
        return binding && this.get(stream, binding.sourceId);
      },
      declares(stream) {
        return this.list().some((entry) => entry.name === stream);
      },
      list() {
        return [...streams.values()].flat();
      },
    };
    const validateSchema = createRecordDataValidator(declarations);
    function validateBlobReference(
      _stream: string,
      instance: string,
      data: Record<string, unknown>,
    ) {
      const ref = data.blob_ref;
      if (
        ref &&
        typeof ref === "object" &&
        "blob_id" in ref &&
        typeof ref.blob_id === "string" &&
        !claims.get(instance)?.has(ref.blob_id)
      )
        return "blob_unclaimed";
      return null;
    }
    const instancesForSubject = (subject: string) =>
      subject === owner ? [...bindings.keys()] : [];
    const instancesForSource = (subject: string, source: string) =>
      instancesForSubject(subject).filter(
        (id) => bindings.get(id)?.sourceId === source,
      );
    const proof = new WeakMap<Request, string>();
    const routes = new Hono();
    routes.route(
      AS_BASE,
      pdppAuthRoutes({
        coreV01Only: true,
        liteAliases: true,
        issuer: origin,
        logger,
        store,
        sessions,
        lifecycle,
        tokens,
        // Approved access ends after the configured lifetime. The lifetime is
        // deployment policy read from options, never from the request.
        grantExpiryFor: () =>
          grantLifetimeSeconds === null
            ? undefined
            : new Date(
                host.now().getTime() + grantLifetimeSeconds * 1000,
              ).toISOString(),
        ownerProof: [
          async (c, next) => {
            try {
              const verified = await authenticateRequest({
                request: c.req.raw,
                serverOrigin: origin,
                now: () => host.now().getTime() / 1000,
                serverOwner: host.owner,
              });
              if (!owner || verified.auth.signer.toLowerCase() !== owner) {
                throw new NotOwnerError({
                  expected: host.owner,
                  actual: verified.auth.signer,
                });
              }
              proof.set(c.req.raw, owner);
            } catch (error) {
              const problem =
                error instanceof ProtocolError ? error : mapSdkAuthError(error);
              if (problem)
                return Response.json(problem.toJSON(), {
                  status: problem.code,
                });
              throw error;
            }
            await next();
          },
        ],
        verifiedOwnerSigner: (c) => proof.get(c.req.raw),
        currentSubjectId(c: Context) {
          const raw = bearer(c.req.header("authorization"));
          const context = raw ? tokens.resolveToken(raw) : undefined;
          return owner &&
            context?.active &&
            context.tokenKind === "owner" &&
            context.subjectId === owner
            ? owner
            : null;
        },
        resolveDeclaration: (id) => current.get(id) ?? null,
        resolveConnectionSourceId: (id) =>
          resolveRetainedSourceId(id, new Set(current.keys())),
        ownerDataSources: (subject) =>
          subject === owner ? [...current.keys()] : [],
        inventoryFor: (subject, source) => ({
          eligibleFor: (stream) =>
            instancesForSource(subject, source).filter((instance) =>
              declarations.forInstance(instance, stream),
            ),
        }),
        connectionState(instance) {
          const binding = bindings.get(instance);
          return { sourceId: binding?.sourceId ?? null, deleted: !binding };
        },
        registeredClient: (id) =>
          options.clients?.find((client) => client.client_id === id) ?? null,
        resolveClientIdentity: (id) =>
          resolveLitePdppClient(id, options.cimdFetcher),
      }),
    );

    function storeBlob(
      instanceId: string,
      bytes: Uint8Array,
      mimeType: string,
    ) {
      if (!bindings.has(instanceId))
        throw new PdppBindingError("connection_required");
      if (bytes.byteLength > REPLICA_SOURCE_MAX_BLOB_BYTES)
        throw new PdppError("invalid_request", "Blob is too large");
      const meta = records.storeBlobBytes(bytes, mimeType);
      const scope = claims.get(instanceId) ?? new Set<string>();
      scope.add(meta.blobId);
      claims.set(instanceId, scope);
      return meta;
    }
    function checkMethod(instance: string, method: string, generation: number) {
      if (generation !== 1)
        throw new PdppBindingError("binding_generation_mismatch");
      if (bindings.get(instance)?.method !== method)
        throw new PdppBindingError("method_inactive");
    }
    // The shared router resolves grants exactly once and uses the same scope
    // for list, record and blob reads. Legacy owner credentials remain separate.
    const resourceOptions = {
      readRateLimit,
      ownerSubjectId: owner,
      instancesForSubject,
      instancesForSource,
      declarations,
      store: records,
      publicOrigin: origin,
      auth: {
        resolveToken: async (token: string): Promise<PdppTokenContext> => {
          const context = tokens.resolveToken(token);
          if (!context.grant) return { ...context, grant: undefined };
          const { grant } = context;
          return {
            ...context,
            grant: {
              ...grant,
              client: {
                client_id: grant.client.client_id,
                ...(grant.client.client_display && {
                  client_display: { ...grant.client.client_display },
                }),
              },
            },
          };
        },
      },
    };
    routes.route(
      "/v1",
      pdppRecordsRoutes({
        ...resourceOptions,
        logger,
        // An app's reads reach the owner's access feed, as on the server.
        accessLog: pdppAccessLogFor(host.accessLogWriter),
        accountStorageMode: { owner: owner ?? "", read: () => "unswitched" },
        async grantRecordReader({ sourceId, stream, instanceIds }) {
          if (!host.localSync || host.accountStorageMode.read() !== "switched")
            return;
          // Canonical connectors currently use one identity-less account per
          // source. Do not bind its records to multiple registered accounts.
          const [instance] = instanceIds;
          if (
            !instance ||
            instanceIds.length !== 1 ||
            instancesForSource(owner ?? "", sourceId).length !== 1 ||
            records.hasStreamWrites(instance, stream)
          )
            return;
          const binding = bindings.get(instance);
          const declaration = declarations.forInstance(instance, stream);
          if (binding?.sourceId !== sourceId || !declaration) return;
          const local = await host.localSync();
          return local.recordsForSource({
            sourceId,
            instance,
            stream,
            primaryKey: declaration.primaryKey,
            ...(binding.method !== "lite" && { connector: binding.method }),
          });
        },
        authorizeOwnerList: async (request) =>
          owner && (await verifyExistingOwner(request))
            ? {
                active: true,
                tokenKind: "owner",
                subjectId: owner,
                instanceIds: instancesForSubject(owner),
              }
            : undefined,
        sourceIdForConnector: (connector) =>
          bindings.get(connector)?.sourceId ??
          resolveRetainedSourceId(connector, new Set(current.keys())),
        validateStoredReferences: validateBlobReference,
        configuredMethods,
        cursorSealKey: cursorKey,
        bindingStore: {
          getInstanceBinding(instance) {
            return {
              sourceId: bindings.get(instance)?.sourceId ?? null,
              deletedAt: null,
            };
          },
          storeBlobBytesForInstance(input) {
            checkMethod(input.instance, input.method, input.generation);
            return storeBlob(input.instance, input.bytes, input.mimeType);
          },
          replaceStream(input) {
            checkMethod(input.instance, input.method, input.generation);
            return records.replaceStream(input);
          },
        },
      }),
    );
    routes.route("/v1/blobs", pdppBlobsRoutes(resourceOptions));
    return {
      routes,
      sql,
      register,
      storeBlob,
      hasSource: (source: string | null) =>
        source !== null &&
        (bindings.has(source) ||
          resolveRetainedSourceId(source, new Set(current.keys())) !==
            undefined),
      replace(input: LitePdppReplaceInput) {
        const { instanceId, stream, records: entries, emittedAt } = input;
        const binding = bindings.get(instanceId);
        const declaration = declarations.forInstance(instanceId, stream);
        if (!binding || declaration?.semantics !== "mutable_state")
          throw new PdppError(
            "invalid_request",
            "Replace requires a declared mutable_state stream",
          );
        return records.replaceStream({
          instance: instanceId,
          stream,
          method: binding.method,
          generation: 1,
          emittedAt,
          primaryKey: declaration.primaryKey,
          envelopes: entries.map((entry) => ({
            ...structuredClone(entry),
            instance: instanceId,
            stream,
            emitted_at: emittedAt,
          })),
          validateData: (name, instance, data) =>
            validateSchema(name, instance, data) ??
            validateBlobReference(name, instance, data),
        });
      },
      snapshot(): LitePdppStoredState {
        return {
          version: 1,
          authorization: sql.snapshot(),
          sessions: sessions.snapshot(host.now()),
          recoverySessions: lifecycle.recoverySnapshot(host.now()),
          bindings: [...bindings.values()],
          records: records.snapshot(),
          cursorKey,
          pairwiseKey,
          blobClaims: [...claims].map(([instance, ids]) => [
            instance,
            [...ids],
          ]),
        };
      },
    };
  }

  type State = Awaited<ReturnType<typeof createState>>;
  let loadRevision = -1;
  let state: State | undefined;
  let tail = Promise.resolve();
  function run<T>(
    operation: (state: State) => T | Promise<T>,
    write: boolean,
  ): Promise<T> {
    const result = tail.then(async () => {
      if (!owner) throw new Error("PDPP Lite requires an owner");
      try {
        if (persistence) {
          const loaded = await persistence.load(owner, loadRevision);
          if (loaded.kind === "loaded") {
            if (loaded.revision > 0 && !loaded.state)
              throw new Error("PDPP state is missing");
            const next = await createState(loaded.state);
            state?.sql.close();
            state = next;
            loadRevision = loaded.revision;
          }
        }
        state ??= await createState();
        const revision = state.sql.revision;
        const response = await operation(state);
        if (
          persistence &&
          (write || loadRevision === 0 || state.sql.revision !== revision)
        ) {
          if (!(await persistence.save(owner, loadRevision, state.snapshot())))
            throw new Error("PDPP state changed concurrently");
          loadRevision++;
        }
        return response;
      } catch (error) {
        if (persistence) {
          state?.sql.close();
          state = undefined;
          loadRevision = -1;
        }
        throw error;
      }
    });
    tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  return {
    fetch: (request: Request) => app.fetch(request),
    handle: {
      get publicUrl() {
        return origin();
      },
      registerSource: (source) => run((state) => state.register(source), true),
      replaceRecords: (input) => run((state) => state.replace(input), true),
      storeBlob: ({ instanceId, bytes, mimeType }) =>
        run((state) => state.storeBlob(instanceId, bytes, mimeType), true),
    } satisfies LitePdppHandle,
  };
}
