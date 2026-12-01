import type { InventoryWriters } from "@opendatalabs/personal-server-ts-core/sync";
import type { LocalHistory } from "@opendatalabs/personal-server-ts-core/localdb";
import { parseScope } from "@opendatalabs/personal-server-ts-stream-sync";
import type { DurableAdditionsService } from "@opendatalabs/personal-server-ts-core/additions";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import {
  handlePersonalServerDataRequest,
  type PersonalServerApiDispatchOptions,
  type PersonalServerReadFulfillmentReporter,
  type StreamSyncReadPort,
  refuseLegacyWrite,
  LegacyWriteRefusedError,
  type OwnedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/api";
import type { LegacyWriteSeal } from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";
import type { HierarchyManagerOptions } from "@opendatalabs/personal-server-ts-core/storage/hierarchy";
import type { IndexManager } from "@opendatalabs/personal-server-ts-core/storage/index";
import type {
  DataPortabilityGatewayConfig,
  GatewayClient,
} from "@opendatalabs/vana-sdk/node";
import type { AccessLogWriter } from "@opendatalabs/personal-server-ts-core/logging/access-log";
import type {
  PdppImporter,
  ScopeDeletionTracker,
  SyncManager,
} from "@opendatalabs/personal-server-ts-core/sync";
import type {
  DataStoragePort,
  RuntimeAvailabilityPort,
} from "@opendatalabs/personal-server-ts-core/ports";
import type { ServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import type { TokenStore } from "../token-store.js";
import type {
  WriteProofReplayStore,
  WriteSessionStore,
} from "@opendatalabs/personal-server-ts-core/write";
import type { LineageGatewayPort } from "@opendatalabs/personal-server-ts-core/lineage";
import type { Logger } from "pino";
import type { PdppAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import type { LegacyScopeViewPort } from "@opendatalabs/personal-server-ts-core/storage/legacy-scope-view";
import {
  ContentTooLargeError,
  ProtocolError,
} from "@opendatalabs/personal-server-ts-core/errors";
import { cacheRequestBodyBytes } from "@opendatalabs/personal-server-ts-core/auth";
import {
  createBodyLimit,
  DATA_INGEST_MAX_SIZE,
} from "../middleware/body-limit.js";
import { withLegacyProjection } from "@opendatalabs/personal-server-ts-core/storage/legacy-projection";
import { createNodeDataStorage } from "../storage/node-data-storage.js";
import { unwiredLegacyWriteSeal } from "../storage/unwired-legacy-write-seal.js";
import { createServerApiAuth } from "../api-auth.js";
import { parseDataScopeContract } from "@opendatalabs/personal-server-ts-core/contracts";
import {
  abortScopeImport,
  beginScopeImport,
  finalizeScopeImport,
  listOpenScopeImports,
  putScopeImportChunk,
  LegacyWriteRefused,
  ScopeImportError,
  type ScopeImportDeps,
  SCOPE_IMPORT_CHUNK_BYTES,
} from "./chunked-scope-import.js";

export interface DataRouteDeps {
  inventoryWriters?: InventoryWriters;
  additions?: DurableAdditionsService;
  indexManager: IndexManager;
  hierarchyOptions: HierarchyManagerOptions;
  /**
   * The seal legacy writes through these routes become durable behind (the
   * chunked import finalizes through it; so does the storage this builds when
   * no `dataStorage` is given). Defaults to the storage's own seal, then to a
   * seal that refuses every legacy write as unknown.
   */
  legacyWriteSeal?: LegacyWriteSeal;
  logger: Logger;
  serverOrigin: string | (() => string);
  serverOwner?: `0x${string}`;
  gateway: GatewayClient;
  /**
   * Required for the X402 flow on GET /v1/data/:scope. Provides the EIP-712
   * domain (escrowPaymentDomain + dataRegistryDomain) the server uses to
   * recover X-PAYMENT signatures and the embedded accessRecord signatures.
   */
  gatewayConfig?: DataPortabilityGatewayConfig;
  /**
   * Gateway base URL. Used by the X402 forward path — the handler `fetch`es
   * POST /v1/escrow/pay directly so it can inspect the gateway's structured
   * error body (the SDK's gateway.payForOperation discards it).
   */
  gatewayUrl?: string;
  /**
   * When true, GET /v1/data/:scope enforces the X402 challenge / X-PAYMENT
   * cycle on every read. Off-by-default so dev / test setups don't require
   * builder-side payment signing.
   */
  paymentEnabled?: boolean;
  ownAppAccountUrl?: string;
  accessLogWriter: AccessLogWriter;
  readFulfillmentReporter?: PersonalServerReadFulfillmentReporter;
  syncManager?: SyncManager | null;
  /** Read-side tombstone memory; reads of a deleted scope answer 410. */
  scopeDeletions?: ScopeDeletionTracker;
  devToken?: string;
  accessToken?: string;
  tokenStore?: TokenStore;
  dataStorage?: DataStoragePort;
  /**
   * Latest bodies of connector scopes from the canonical record store; see
   * `PersonalServerDataApiDeps.legacyScopeView`. Absent = file reads only.
   */
  legacyScopeView?: LegacyScopeViewPort;
  /** See `PersonalServerDataApiDeps.streamSyncRead`. Absent = reads as before. */
  streamSyncRead?: StreamSyncReadPort;
  history?: LocalHistory;
  /**
   * The account's storage mode: the one answer the legacy write gate and the
   * read selector share. A switched account refuses legacy writes with 426;
   * an unknown one, or none wired, with a retryable 503.
   */
  accountStorageMode?: OwnedAccountStorageMode;
  runtimeAvailability?: RuntimeAvailabilityPort;
  /**
   * Write API sessions (POST /v1/write/session). When present, the ingest
   * endpoint accepts write-session bearer tokens for delegated builder
   * writes; absent = owner-only ingest, unchanged.
   */
  writeSessionStore?: WriteSessionStore;
  /** Replay guard for per-write proofs; defaults to in-memory (api-auth). */
  writeProofReplayStore?: WriteProofReplayStore;
  pdppOwnerBearer?: {
    auth: PdppAuthorizationService;
    configuredMethods: Map<string, string[]>;
    ownerSubjectId?: string;
    instancesForSubject?: (subjectId: string) => string[];
    instancesForSource?: (subjectId: string, sourceId: string) => string[];
  };
  /**
   * Powers the RECORD_DATA_ACCESS attestation embedded in 402 challenges.
   * When supplied alongside serverOwner + paymentEnabled, every challenge
   * carries a server-signed accessRecord. Required for the on-chain
   * recordDataAccess to be scheduled by gateway.settle later.
   */
  serverSigner?: ServerSigner;
  /**
   * Personal server's own EOA address. Needed by the X402 verifier so it
   * can confirm that the accessRecord echoed back in X-PAYMENT was signed
   * by this server (not forged by a malicious builder).
   */
  serverAddress?: `0x${string}`;
  /**
   * Gateway access for derivative data: lineage source lookups on write, the
   * signed lineage read and the cascade delete walk. Absent = lineage writes
   * can only cite local scopes; lineage read / cascade answer 503 / 501.
   */
  lineageGateway?: LineageGatewayPort;
  /** Post-commit write hook (marks derivative questions stale). */
  onDataWritten?: (event: {
    scope: string;
    collectedAt: string;
    lineageSources?: string[];
  }) => void;
  /** Post-auth read hook (runs a stale derivative question on demand). */
  onDataRead?: (event: { scope: string }) => void;
  /**
   * The deployment's PDPP importer, so an owner-authenticated local ingest
   * reaches the record store the resource server reads — the same importer
   * and the same delegate the sync download worker is given at boot.
   */
  pdppImporter?: PdppImporter;
  mountPath?: PersonalServerApiDispatchOptions["basePath"];
}

export function dataRoutes(deps: DataRouteDeps): Hono {
  const app = new Hono();
  // These owner-scoped reads change after import and deletion; 410 is cacheable by default.
  app.use("*", async (c, next) => {
    await next();
    c.header("Cache-Control", "no-store");
  });

  const dataStorage =
    deps.dataStorage ??
    withLegacyProjection(
      createNodeDataStorage({
        indexManager: deps.indexManager,
        hierarchyOptions: deps.hierarchyOptions,
        legacyWriteSeal: deps.legacyWriteSeal ?? unwiredLegacyWriteSeal(),
      }),
    );
  // The seal the chunked import finalizes through is the storage's own, so a
  // write through either path asks the same one.
  const legacyWriteSeal =
    deps.legacyWriteSeal ??
    dataStorage.legacyWriteSeal ??
    unwiredLegacyWriteSeal();
  const auth = createServerApiAuth({
    serverOrigin: deps.serverOrigin,
    serverOwner: deps.serverOwner,
    gateway: deps.gateway,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
    dataStorage,
    runtimeAvailability: deps.runtimeAvailability,
    writeSessionStore: deps.writeSessionStore,
    writeProofReplayStore: deps.writeProofReplayStore,
    pdppOwnerBearer: deps.pdppOwnerBearer,
  });

  // Early 426 for a clean request, before any body is read. Every legacy
  // write route refuses here and again in the core write operations after
  // authorization, so the refusal holds even for a request that skips this
  // layer. No route has an exemption: not a header, not a verified builder.
  const refuseLegacy: MiddlewareHandler = async (c, next) => {
    const refusal = refuseLegacyWrite(deps.accountStorageMode);
    if (refusal) return refusal;
    await next();
  };
  app.post("/:scope", refuseLegacy);
  app.post("/:scope/imports", refuseLegacy);
  // The two chunked-import session routes refuse inside the import module
  // (`refuseIfLegacy`), which knows the session and removes its chunks and
  // metadata with the 426. Refusing here would leave them behind.
  app.put("/:scope/imports/:operation", refuseLegacy);
  app.post("/:scope/uploads", refuseLegacy);
  app.put("/:scope/uploads/:id/batches/:index", refuseLegacy);
  app.post("/:scope/uploads/:id/commit", refuseLegacy);

  const importDeps: ScopeImportDeps = {
    hierarchyOptions: deps.hierarchyOptions,
    indexManager: deps.indexManager,
    legacyWriteSeal,
    serverOwner: deps.serverOwner,
    authorizeOwner: (request, scope) =>
      auth.authorizeOwnerScope({ request, scope }),
    syncManager: deps.syncManager,
    onDataWritten: deps.onDataWritten,
    refuseLegacyWrite: () => refuseLegacyWrite(deps.accountStorageMode),
    afterTombstoneVersion: async (scope) => {
      if (!deps.scopeDeletions) return null;
      const verdict = await deps.scopeDeletions.resolve(scope);
      if (!verdict.deleted || verdict.version === null) return null;
      const version = Number(verdict.version);
      return Number.isSafeInteger(version) ? version : null;
    },
  };

  const imports = new Map<
    string,
    { release: () => void; timer: ReturnType<typeof setTimeout> }
  >();
  const finishImport = (id: string) => {
    const entry = imports.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    entry.release();
    imports.delete(id);
  };
  const trackImport = (id: string, expiresAt: number) => {
    if (!deps.inventoryWriters || imports.has(id)) return;
    const release = deps.inventoryWriters.beginInventoryWrite("chunked-import");
    const timer = setTimeout(
      () => finishImport(id),
      Math.max(0, expiresAt - Date.now()),
    );
    timer.unref();
    imports.set(id, { release, timer });
  };
  let importsReady = Promise.resolve(true);
  if (deps.inventoryWriters) {
    const releaseRecovery =
      deps.inventoryWriters.beginInventoryWrite("import-recovery");
    importsReady = listOpenScopeImports(importDeps)
      .then((open) => {
        for (const entry of open) trackImport(entry.id, entry.expiresAt);
        releaseRecovery();
        return true;
      })
      .catch((error: unknown) => {
        deps.logger.error({ error }, "Could not load pending imports");
        return false;
      });
  }

  const importRoute = async (
    c: Context,
    action: () => Promise<unknown>,
    status = 200,
  ) => {
    try {
      return c.body(JSON.stringify(await action()), status as 200, {
        "content-type": "application/json",
      });
    } catch (error) {
      if (error instanceof LegacyWriteRefused) return error.response;
      // The seal's refusal at the final publish (the switch landed mid-finalize).
      if (error instanceof LegacyWriteRefusedError) return error.response;
      if (error instanceof ScopeImportError) {
        return c.body(
          JSON.stringify({ error: error.code, message: error.message }),
          error.status as 400,
          { "content-type": "application/json" },
        );
      }
      if (error instanceof ProtocolError) {
        return c.body(
          JSON.stringify({ error: error.errorCode, message: error.message }),
          error.code as 400,
          { "content-type": "application/json" },
        );
      }
      const caught = error as {
        status?: number;
        code?: string;
        message?: string;
      };
      if (caught.status && caught.code) {
        return c.body(
          JSON.stringify({ error: caught.code, message: caught.message }),
          caught.status as 500,
          { "content-type": "application/json" },
        );
      }
      return c.body(
        JSON.stringify({
          error: "IMPORT_FAILED",
          message: "Scope import failed",
        }),
        500,
        { "content-type": "application/json" },
      );
    }
  };

  app.post("/:scope/imports", async (c, next) => {
    const release = deps.inventoryWriters?.beginInventoryWrite(
      "chunked-import-request",
    );
    try {
      await next();
    } finally {
      release?.();
    }
  });
  app.post("/:scope/imports", createBodyLimit(4096), (c) =>
    importRoute(
      c,
      async () => {
        const parsedScope = parseDataScopeContract(c.req.param("scope"));
        if (!parsedScope.ok) {
          throw new ScopeImportError(
            400,
            "INVALID_SCOPE",
            parsedScope.body.message,
          );
        }
        let body: unknown;
        try {
          body = await c.req.json();
        } catch {
          throw new ScopeImportError(
            400,
            "INVALID_BODY",
            "Request body must be valid JSON",
          );
        }
        const release =
          deps.inventoryWriters?.beginInventoryWrite("chunked-import");
        try {
          if (!(await importsReady))
            throw new Error("Pending imports are unavailable");
          const result = await beginScopeImport(
            importDeps,
            c.req.raw,
            parsedScope.scope,
            body,
          );
          trackImport(result.importId, Date.parse(result.expiresAt));
          return result;
        } finally {
          release?.();
        }
      },
      201,
    ),
  );
  app.put(
    "/:scope/imports/:id/chunks/:index",
    async (c, next) => {
      try {
        await cacheRequestBodyBytes(c.req.raw, SCOPE_IMPORT_CHUNK_BYTES, true);
      } catch (error) {
        if (error instanceof ContentTooLargeError) {
          return c.json(
            {
              error: "CONTENT_TOO_LARGE",
              message: `Request body exceeds maximum size of ${SCOPE_IMPORT_CHUNK_BYTES} bytes`,
            },
            413,
          );
        }
        throw error;
      }
      await next();
    },
    (c) =>
      importRoute(c, () =>
        putScopeImportChunk(
          importDeps,
          c.req.raw,
          c.req.param("scope"),
          c.req.param("id"),
          Number(c.req.param("index")),
        ),
      ),
  );
  app.post("/:scope/imports/:id/finalize", (c) =>
    importRoute(
      c,
      async () => {
        const release =
          deps.inventoryWriters?.beginInventoryWrite("chunked-import");
        try {
          if (!(await importsReady))
            throw new Error("Pending imports are unavailable");
          const result = await finalizeScopeImport(
            importDeps,
            c.req.raw,
            c.req.param("scope"),
            c.req.param("id"),
          );
          finishImport(c.req.param("id"));
          return result;
        } finally {
          release?.();
        }
      },
      201,
    ),
  );
  app.delete("/:scope/imports/:id", (c) =>
    importRoute(c, async () => {
      if (!(await importsReady))
        throw new Error("Pending imports are unavailable");
      const result = await abortScopeImport(
        importDeps,
        c.req.raw,
        c.req.param("scope"),
        c.req.param("id"),
      );
      finishImport(c.req.param("id"));
      return result;
    }),
  );

  app.get("/:scope/takeover", (c) =>
    importRoute(c, async () => {
      const parsed = parseDataScopeContract(c.req.param("scope"));
      if (!parsed.ok)
        throw new ScopeImportError(400, "INVALID_SCOPE", parsed.body.message);
      await auth.authorizeOwnerScope({
        request: c.req.raw,
        scope: parsed.scope,
      });
      return {
        scope: parsed.scope,
        reset: deps.legacyScopeView?.isReset(parsed.scope) ?? false,
        verdicts: deps.legacyScopeView?.verdictFor(parsed.scope) ?? [],
      };
    }),
  );
  app.delete("/:scope/takeover", (c) =>
    importRoute(c, async () => {
      const parsed = parseDataScopeContract(c.req.param("scope"));
      if (!parsed.ok)
        throw new ScopeImportError(400, "INVALID_SCOPE", parsed.body.message);
      await auth.authorizeOwnerScope({
        request: c.req.raw,
        scope: parsed.scope,
      });
      deps.legacyScopeView?.resetTakeover(parsed.scope);
      return { scope: parsed.scope, reset: true };
    }),
  );

  const legacyWriteBodyLimit = createBodyLimit(DATA_INGEST_MAX_SIZE);
  app.use("/:scope", (c, next) => {
    if (c.req.path.split("/").includes("imports")) return next();
    return legacyWriteBodyLimit(c, next);
  });
  // Durable owner imports are root JSON writes: same bound as a plain ingest.
  app.use("/:scope/imports/:operation", (c, next) =>
    c.req.method === "PUT" ? legacyWriteBodyLimit(c, next) : next(),
  );
  // A stream-sync control scope (pdpp.<c>~<ns>) is owned by the connection
  // delete, not by a legacy data delete: refuse it before the scope grammar.
  app.delete("/:scope", (c, next) =>
    parseScope(c.req.param("scope"))?.kind === "control"
      ? c.json(
          {
            error: "STREAM_SYNC_CONTROL_SCOPE",
            message:
              "a stream-sync connection is deleted through the stream-sync connection delete",
          },
          409,
        )
      : next(),
  );
  app.all("*", (c) =>
    handlePersonalServerDataRequest(
      c.req.raw,
      {
        inventoryWriters: deps.inventoryWriters,
        additions: deps.additions,
        storage: dataStorage,
        legacyScopeView: deps.legacyScopeView,
        streamSyncRead: deps.streamSyncRead,
        history: deps.history,
        accountStorageMode: deps.accountStorageMode,
        auth,
        accessLogWriter: deps.accessLogWriter,
        readFulfillmentReporter: deps.readFulfillmentReporter,
        syncManager: deps.syncManager ?? null,
        scopeDeletions: deps.scopeDeletions,
        runtimeAvailability: deps.runtimeAvailability,
        serverSigner: deps.serverSigner,
        serverOwner: deps.serverOwner,
        serverAddress: deps.serverAddress,
        gateway: deps.gateway,
        gatewayConfig: deps.gatewayConfig,
        gatewayUrl: deps.gatewayUrl,
        paymentEnabled: deps.paymentEnabled,
        ownAppAccountUrl: deps.ownAppAccountUrl,
        lineageGateway: deps.lineageGateway,
        onDataWritten: deps.onDataWritten,
        onDataRead: deps.onDataRead,
        pdppImporter: deps.pdppImporter,
        // Network identifier for the 402 challenge body. We use the chain
        // id as the convention since the gateway is chain-scoped; clients
        // dispatch on the (scheme, chainId) pair, not the human name.
        network: deps.gatewayConfig
          ? `vana:${deps.gatewayConfig.chainId}`
          : undefined,
        logger: deps.logger,
      },
      { basePath: deps.mountPath },
    ),
  );

  return app;
}
