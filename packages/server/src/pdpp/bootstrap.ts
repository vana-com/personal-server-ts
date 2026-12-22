/**
 * Boot the PDPP Authorization Server for a real Personal Server.
 *
 * This is the seam between "the AS exists as a library" and "this running
 * server is a PDPP authorization server". It opens the persistent store,
 * derives the declaration trust policy from what the deployment actually
 * serves, and hands the route module the owner-proof wiring so consent
 * decisions authenticate against the same wallet signature every other owner
 * route uses.
 *
 * Returns undefined when PDPP is disabled and no connection registry is
 * configured. It also returns undefined when no declarations or connection
 * methods remain, so `/pdpp/v1` is mounted only when it can issue tokens.
 *
 * Operator policy (PDPP Core §9 AS item 38): the operator does not use owner
 * data held in this Authorization Server role for AI training, except under a
 * training grant issued to it as a client. See docs/pdpp-operator-policy.md.
 * Lifecycle durability (AS item 44): see docs/pdpp-durability-statement.md.
 */

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { Logger } from "pino";
import type { ServerConfig } from "@opendatalabs/personal-server-ts-core/schemas";
import type { IndexManager } from "@opendatalabs/personal-server-ts-core/storage/index";
import type { DeclarationSnapshot } from "@opendatalabs/personal-server-ts-core/pdpp";
import { manifestArtifact } from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  AuthorizationSessionStore,
  declaredSourceId,
  openPdppAuthStore,
  PdppTokenService,
  resolveUrlHostedClientIdentity,
  UnsupportedAuthStateError,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import type { PdppAuthRouteDeps } from "../routes/pdpp-auth.js";
import type { TokenStore } from "../token-store.js";
import { boundedClientDocumentFetcher } from "./client-document-fetch.js";
import { registeredClientIdentities } from "./registered-client-identity.js";
import { resolveRetainedSourceId } from "./source-id-compat.js";
import {
  deriveSupportedConnectors,
  type ConfiguredDeclaration,
} from "./deployment.js";
import {
  openDeclarationRegistry,
  type MutableDeclarationRegistry,
} from "./declaration-registry.js";

export interface CreatePdppAuthDepsOptions {
  config: ServerConfig;
  storageRoot: string;
  logger: Logger;
  indexManager: IndexManager;
  serverOrigin: string | (() => string);
  serverOwner?: `0x${string}`;
  devToken?: string;
  accessToken?: string;
  tokenStore?: TokenStore;
}

/**
 * The mounted AS plus the snapshots it retained.
 *
 * The Resource Server derives its per-stream shapes from these exact
 * snapshots rather than re-reading config, so both halves enforce against the
 * same retained document a grant was frozen against.
 */
export type PdppAuthBootResult = PdppAuthRouteDeps & {
  retainedDeclarations: DeclarationSnapshot[];
  /**
   * The exact documents behind `retainedDeclarations`, keyed by source id.
   *
   * The sync importer verifies a producer's claimed declaration digest, and
   * the only honest thing to digest is the bytes that were actually
   * retrieved. The auth store persists a parsed snapshot rather than the
   * document, so re-digesting from storage would compare a re-serialization
   * against a digest taken over the original — a check that can fail for
   * formatting alone and proves nothing about what the producer read. These
   * are those original bytes, carried forward from boot.
   */
  retainedDocuments: Map<string, string>;
  /**
   * The connector manifest documents behind the active configured methods:
   * each was read from its pinned path, matched its pinned sha256, and
   * carries a `connector_key` equal to its method id. The run intake resolves
   * artifact digests to these bytes and to nothing else.
   */
  retainedManifests: string[];
  /** Configured artifact methods resolved through their retained declaration paths. */
  configuredMethods: { sourceId: string; methodId: string }[];
  /** Connection methods remain available when canonical record declarations are off. */
  connectionMethods: Map<string, string[]>;
  /**
   * The live registry behind `resolveDeclaration`. Handed out so the
   * submission route can write to the same object the AS reads from — a
   * submission that updated a copy would accept a declaration the grant path
   * still cannot see, which is the restart problem wearing a new hat.
   */
  declarationRegistry: MutableDeclarationRegistry;
  /** The connector gate this boot derived, so callers do not recompute it. */
  supportedConnectors: string[];
};

export async function createPdppAuthDeps(
  options: CreatePdppAuthDepsOptions,
): Promise<PdppAuthBootResult | undefined> {
  const { config, logger } = options;
  const hasConnectionRegistry =
    (config.pdpp.connectionMethods?.length ?? 0) > 0;
  if (!config.pdpp.enabled && !hasConnectionRegistry) return undefined;

  // The AS binds grants to a subject and authenticates decisions against the
  // server owner. Without a known owner there is no subject to bind to and no
  // signature to check, so refuse to mount rather than invent either.
  if (!options.serverOwner) {
    logger.warn(
      "PDPP enabled but no server owner is configured — authorization server not mounted",
    );
    return undefined;
  }
  const registeredIdentities = registeredClientIdentities(config.pdpp.clients);

  // The connector inventory is what this PS holds. It gates runtime
  // submissions only. A configured declaration is admitted without it: the
  // operator (Desktop, after verifying the signed artifact) chose it, and a
  // fresh server that holds no legacy data yet must still mount it.
  const { scopes } = options.indexManager.listDistinctScopes();
  const supportedConnectors = deriveSupportedConnectors(
    scopes.map((s) => s.scope),
  );

  const declarations = await readDeclarations(
    config.pdpp.enabled ? config.pdpp.declarationPaths : [],
    logger,
  );
  const declarationSourceByPath = new Map(
    declarations
      .filter((declaration) => declaration.path)
      .map((declaration) => [resolve(declaration.path!), declaration.sourceId]),
  );
  const configuredMethods = (
    config.pdpp.enabled ? config.pdpp.methods : []
  ).flatMap((method) => {
    const sourceId = declarationSourceByPath.get(
      resolve(method.declaration_path),
    );
    if (!sourceId) {
      logger.warn(
        {
          declarationPath: method.declaration_path,
          methodId: method.method_id,
        },
        "PDPP method does not reference a retained declaration — method is inactive",
      );
      return [];
    }
    return [{ sourceId, methodId: method.method_id }];
  });
  const retainedManifests = await readMethodManifests(
    config.pdpp.enabled ? config.pdpp.methods : [],
    new Set(declarationSourceByPath.keys()),
    logger,
  );
  const connectionMethods = new Map<string, string[]>();
  for (const method of config.pdpp.connectionMethods ?? []) {
    const methods = connectionMethods.get(method.source_id) ?? [];
    methods.push(method.method_id);
    connectionMethods.set(method.source_id, methods);
  }
  const connectionSourceIds = new Set(connectionMethods.keys());

  // The durable registry the submission route writes to, seeded from the
  // configured paths. Seeds and submissions share one validator; only
  // submissions are held to the connector gate. A submitted declaration
  // becomes resolvable in this lifetime and survives the next restart.
  const declarationRegistry = openDeclarationRegistry({
    path: join(options.storageRoot, "pdpp-declarations.db"),
    supportedConnectors,
    logger,
    seed: declarations.map((d) => ({
      sourceId: d.sourceId,
      document: d.document,
    })),
  });

  const registry = {
    resolve: declarationRegistry.resolve,
    retained: config.pdpp.enabled ? declarationRegistry.list() : [],
    retainedDocuments: new Map(
      declarationRegistry
        .list()
        .map((snapshot) => [
          snapshot.source_id,
          declarationRegistry.documentFor(snapshot.source_id) ?? "",
        ]),
    ),
  };

  const retainedSourceIds = new Set(
    registry.retained.map((declaration) => declaration.source_id),
  );
  const activeConfiguredMethods = configuredMethods.filter((method) =>
    retainedSourceIds.has(method.sourceId),
  );
  for (const method of activeConfiguredMethods) {
    const methods = connectionMethods.get(method.sourceId) ?? [];
    if (!methods.includes(method.methodId)) methods.push(method.methodId);
    connectionMethods.set(method.sourceId, methods);
  }
  for (const sourceId of connectionMethods.keys()) {
    connectionSourceIds.add(sourceId);
  }

  if (registry.retained.length === 0 && connectionSourceIds.size === 0) {
    logger.warn(
      { supportedConnectors, configured: config.pdpp.declarationPaths.length },
      "PDPP enabled but no declarations were retained — authorization server not mounted",
    );
    return undefined;
  }

  let store;
  try {
    store = openPdppAuthStore(join(options.storageRoot, "pdpp-auth.db"), {
      onUnverifiableActiveGrants: (count) =>
        logger.warn(
          { count },
          "Some approved apps have unavailable access because their saved approvals cannot be verified. No approvals were repaired.",
        ),
    });
  } catch (err) {
    if (err instanceof UnsupportedAuthStateError) {
      // §9 AS item 21: persisted authorization state whose contract this build
      // cannot validate must not be reinterpreted. Refusing to mount is the
      // conservative half of "migrate or require fresh consent" — the server
      // keeps running, but it issues nothing against state it cannot read.
      logger.error(
        { err: err.message },
        "PDPP authorization state is unsupported — authorization server not mounted",
      );
      return undefined;
    }
    throw err;
  }

  // AS item 44: a history the anchor cannot establish as current fails
  // closed on every enforcement path until the owner re-establishes it
  // (docs/pdpp-durability-statement.md). Say so loudly at boot.
  const history = store.history.current();
  if (!history.current) {
    logger.error(
      { reason: history.reason },
      "PDPP authorization history is not current — no tokens are issued until the owner re-establishes it (POST /pdpp/v1/owner/lifecycle/reestablish)",
    );
  }

  const tokens = new PdppTokenService(store, {
    accessTokenTtlSeconds: config.pdpp.accessTokenTtlSeconds,
  });
  const sessions = new AuthorizationSessionStore();
  const subjectId = options.serverOwner.toLowerCase();

  logger.info(
    {
      declarations: registry.retained.map((d) => d.source_id),
      supportedConnectors,
      requirePkce: config.pdpp.requirePkce,
    },
    "PDPP Authorization Server mounted at /pdpp/v1",
  );

  return {
    logger,
    store,
    tokens,
    sessions,
    retainedDeclarations: registry.retained,
    retainedDocuments: registry.retainedDocuments,
    retainedManifests,
    configuredMethods: activeConfiguredMethods,
    connectionMethods,
    resolveConnectionSourceId: (requested) =>
      resolveRetainedSourceId(requested, connectionSourceIds),
    resolveDeclaration: config.pdpp.enabled ? registry.resolve : () => null,
    declarationRegistry,
    supportedConnectors,
    // The AS's own issuer identity, for its metadata document. Carried as the
    // same thunk-or-string `serverOrigin` already is, so a deployment that
    // resolves its origin late still advertises the live one.
    issuer: options.serverOrigin,
    protocolProfile: config.pdpp.protocolProfile,
    accountUrl: config.accountUrl,
    // The records bootstrap replaces this with a live registry lookup once
    // the shared SQLite store is available. Until then, no connection is
    // eligible for consent.
    inventoryFor: () => ({ eligibleFor: () => [] }),
    /**
     * Bind the session's subject to an *authenticated* owner.
     *
     * This PS is single-owner, so there is only ever one subject — but "there
     * is one subject" and "any caller may open a session bound to it" are
     * different claims, and the second is the one that was wrong. Previously
     * this ignored the request entirely and returned the configured owner, so
     * an unauthenticated caller could create sessions against the owner's
     * subject: consent-screen spam and unbounded session allocation, even
     * though approval still required a real owner token.
     *
     * Now the caller must present an active PDPP owner token, and the subject
     * it resolves to must be the configured owner. Single-owner stays a
     * deployment property; it stops being an authentication bypass.
     */
    currentSubjectId: (c) => {
      const header = c.req.header("authorization");
      if (!header?.toLowerCase().startsWith("bearer ")) return null;
      const presented = header.slice(7).trim();
      if (presented.length === 0) return null;

      const context = tokens.resolveToken(presented);
      if (!context.active || context.tokenKind !== "owner") return null;
      // A token for some other subject is not authority here, even though a
      // single-owner deployment should never mint one.
      if (context.subjectId !== subjectId) return null;
      return subjectId;
    },
    // Redirect targets are validated by exact match against this. A client
    // absent from the config gets null, which fails the request closed — an
    // unregistered client cannot receive an authorization code.
    registeredClient: (clientId) => {
      const registered = config.pdpp.clients.find(
        (candidate) => candidate.clientId === clientId,
      );
      const identity = registeredIdentities.get(clientId);
      if (registered?.clientSecret === "") {
        return {
          client_id: registered.clientId,
          redirect_uris: registered.redirectUris,
          ...(identity && { identity }),
        };
      }
      return registered
        ? {
            client_id: registered.clientId,
            redirect_uris: registered.redirectUris,
            ...(identity && { identity }),
            ...(registered.clientSecret !== undefined && {
              client_secret: registered.clientSecret,
            }),
          }
        : null;
    },
    // Operator grant-lifetime policy. A registered client's own
    // `grantLifetimeSeconds` wins; every other client (registered without
    // one, or resolved via `resolveClientIdentity`) gets the deployment's
    // `defaultGrantLifetimeSeconds`, and null there means no expiry. The default
    // is a fallback, not a maximum: an own lifetime is kept even when longer. This is
    // deployment policy read from static config, never from the request —
    // there is no client-supplied expiry field to honor.
    grantExpiryFor: (_request, clientId) => {
      const registered = config.pdpp.clients.find(
        (candidate) => candidate.clientId === clientId,
      );
      const lifetimeSeconds =
        registered?.grantLifetimeSeconds ??
        config.pdpp.defaultGrantLifetimeSeconds;
      if (!lifetimeSeconds) return undefined;
      return new Date(Date.now() + lifetimeSeconds * 1000).toISOString();
    },
    // §6 URL-hosted identity for a client NOT in `clients` above (AS item
    // 50, spec-core L1025-L1029): a valid client ID metadata document is
    // accepted as an identity without preregistration, by default. The fetch
    // is the bounded, DNS-pinned one (`client-document-fetch.ts`: HTTPS only,
    // every dialed address checked against non-public ranges, no redirects,
    // 64 KiB cap, 5 s timeout), and `/authorize` that triggers it is itself
    // owner-authenticated. A non-empty `urlHostedClientHosts` is now local
    // ADMISSION policy: other hosts are denied as `unauthorized_client`
    // before any fetch, which is distinct from rejecting the identity form.
    resolveClientIdentity: (clientId) =>
      resolveUrlHostedClientIdentity({
        clientId,
        fetcher: boundedClientDocumentFetcher,
        policy: { allowAnyHttpsHost: true },
        ...(config.pdpp.urlHostedClientHosts.length > 0 && {
          admittedHosts: config.pdpp.urlHostedClientHosts,
        }),
      }),
    requirePkce: config.pdpp.requirePkce,
    ownerAuth: {
      serverOrigin: options.serverOrigin,
      serverOwner: options.serverOwner,
      devToken: options.devToken,
      accessToken: options.accessToken,
      tokenStore: options.tokenStore,
    },
    // The verified signer is the owner; normalize to the same subject the
    // grants use so a token minted here resolves sessions created above.
    ownerSubjectId: () => subjectId,
  };
}

/** Explain a rejection without treating an absent parse result as a key. */
export function methodManifestRejectionDiagnostic(
  parsedConnector: string | undefined,
) {
  if (parsedConnector === undefined) {
    return {
      reason: "manifest_invalid",
      message:
        "PDPP method manifest could not be parsed — its runs stay legacy-only",
    };
  }
  return {
    reason: "manifest_key_mismatch",
    message:
      "PDPP method manifest names a different connector key — its runs stay legacy-only",
  };
}

/**
 * Read the connector manifest each configured method pins.
 *
 * A manifest is kept only when its method references a retained declaration,
 * its bytes match the pinned sha256, and its own `connector_key` equals the
 * method id. A method that fails any check is logged with a reason class and
 * left out, so its runs resolve to nothing and stay legacy-only. The key is
 * never guessed from anything else.
 */
export async function readMethodManifests(
  methods: ServerConfig["pdpp"]["methods"],
  retainedDeclarationPaths: ReadonlySet<string>,
  logger: Logger,
): Promise<string[]> {
  const out: string[] = [];
  for (const method of methods) {
    const methodId = method.method_id;
    if (!retainedDeclarationPaths.has(resolve(method.declaration_path))) {
      continue;
    }
    if (
      method.manifest_path === undefined ||
      method.manifest_sha256 === undefined
    ) {
      logger.warn(
        { methodId, reason: "manifest_missing" },
        "PDPP method has no pinned manifest — its runs stay legacy-only",
      );
      continue;
    }
    let document: string;
    try {
      document = await readFile(method.manifest_path, "utf-8");
    } catch {
      logger.warn(
        { methodId, reason: "manifest_unreadable" },
        "PDPP method manifest could not be read — its runs stay legacy-only",
      );
      continue;
    }
    const actual = createHash("sha256").update(document, "utf8").digest("hex");
    if (actual !== method.manifest_sha256) {
      logger.warn(
        { methodId, reason: "manifest_digest_mismatch" },
        "PDPP method manifest does not match its pinned digest — its runs stay legacy-only",
      );
      continue;
    }
    const parsedConnector = manifestArtifact(document)?.declarations.connector;
    if (parsedConnector !== methodId) {
      const { reason, message } =
        methodManifestRejectionDiagnostic(parsedConnector);
      logger.warn({ methodId, reason }, message);
      continue;
    }
    out.push(document);
  }
  return out;
}

/**
 * Read each configured declaration document.
 *
 * A path that cannot be read is logged and skipped rather than fatal: one
 * bad declaration should not stop a server booting, and the registry will
 * refuse to mount if nothing survives.
 */
async function readDeclarations(
  entries: ServerConfig["pdpp"]["declarationPaths"],
  logger: Logger,
): Promise<ConfiguredDeclaration[]> {
  const out: ConfiguredDeclaration[] = [];
  for (const entry of entries) {
    const path = typeof entry === "string" ? entry : entry.path;
    try {
      const document = await readFile(path, "utf-8");
      if (typeof entry !== "string") {
        const actual = createHash("sha256")
          .update(document, "utf8")
          .digest("hex");
        if (actual !== entry.sha256) {
          logger.warn(
            { path, expected: entry.sha256, actual },
            "PDPP declaration does not match its pinned digest — skipped",
          );
          continue;
        }
      }
      // The source id is the declaration's own claim; `parseDeclaration`
      // cross-checks it, so read it here only to key the retention.
      //
      // Asking Core for the id rather than picking a field keeps the boot path
      // shape-agnostic. Reading `source_id` directly meant a normative §5
      // document -- which nests it under `source.id` -- was skipped here before
      // the parser (which handles both) ever saw it, so the AS never mounted
      // and the only evidence was a warning about a missing field the document
      // was never supposed to have.
      const sourceId = declaredSourceId(document);
      if (sourceId === null) {
        logger.warn(
          { path },
          "PDPP declaration declares no source id — skipped",
        );
        continue;
      }
      out.push({ sourceId, document, path });
    } catch (err) {
      logger.warn(
        { path, err: (err as Error).message },
        "PDPP declaration could not be read — skipped",
      );
    }
  }
  return out;
}
