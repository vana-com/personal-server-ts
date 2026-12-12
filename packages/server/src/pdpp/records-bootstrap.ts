import { toStreamDeclarations } from "@opendatalabs/personal-server-ts-core/pdpp-http";
import type { ConnectionLink } from "@opendatalabs/personal-server-ts-core/localdb";
/**
 * Boot the PDPP Resource Server for a real Personal Server.
 *
 * `createPdppAuthDeps` makes a running server a PDPP *authorization* server.
 * This is its counterpart: without it a real deployment can issue a perfectly
 * valid grant-bound token that has nothing to read, and cannot even publish
 * the RFC 9728 metadata a client needs to discover where to authorize.
 *
 * Two deliberate choices about where things come from:
 *
 *   1. Stream declarations are derived from the SAME retained declaration
 *      snapshots the AS resolved grants against — not a second config list.
 *      A grant freezes a declaration version at consent time; if the RS read
 *      its stream shapes from somewhere else, the two could disagree about
 *      what a stream's primary key or required fields are, and enforcement
 *      would be measured against a different document than the one the owner
 *      consented to. One retained snapshot, one authority.
 *
 *   2. Token resolution is the co-located path: the RS resolves through the
 *      AS's own `PdppTokenService` in-process. Core §8 permits this for a
 *      co-located AS+RS, and it is the only correct option here because there
 *      is exactly one authority — introspecting over HTTP against ourselves
 *      would add a network hop and a second code path without adding a second
 *      opinion. A separated deployment is a different wiring, not this one.
 *
 * Returns undefined when the AS did not mount, which leaves the resource
 * surface unmounted too. An RS with no authorization server cannot enforce a
 * grant, and a resource server that cannot enforce is worse than absent.
 *
 * Operator policy (PDPP Core §9 RS item 29): the operator does not use owner
 * data held in this Resource Server role for AI training, except under a
 * training grant issued to it as a client. See docs/pdpp-operator-policy.md.
 */

import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import type { Database } from "better-sqlite3";
import type { Logger } from "pino";
import type { DeclarationSnapshot } from "@opendatalabs/personal-server-ts-core/pdpp";
import type { LegacyWriteSeal } from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";
import {
  createSourceStreamDeclarationRegistry,
  type PdppRecordStore,
  type ListRecordsPage,
  type PdppReplicaReads,
  type SourceStreamDeclarations,
  type StreamDeclaration,
  type StreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import type {
  PdppAuthorizationService,
  Grant as PdppPortGrant,
} from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import {
  createPdppImporter,
  type PdppImporter,
  type RetainedDeclaration,
} from "@opendatalabs/personal-server-ts-core/sync";
import type { CanonicalLegacyReadStore } from "@opendatalabs/personal-server-ts-core/storage/canonical-legacy-projection";
import {
  pdppIssuerIdentifier,
  type PdppAuthRouteDeps,
} from "../routes/pdpp-auth.js";
import type { PdppChainEnforcementPort } from "../routes/pdpp-records.js";
import { canonicalSourceIdCandidate } from "./source-id-compat.js";
import type { StreamSyncHeldSources } from "./stream-sync-held-sources.js";
import {
  createSqliteRecordStore,
  PdppBindingError,
} from "../storage/pdpp-records-sqlite-store.js";
import {
  createReplicaRecordStore,
  type ReplicaRecordStore,
} from "../storage/pdpp-replica-canonical-port.js";
import { retireReplication } from "../storage/pdpp-replication-door.js";
import {
  ReplicationRefusedError,
  type ReplicationDoorStatus,
} from "@opendatalabs/personal-server-ts-core/replication/door";

/**
 * The record store for this boot. With `replication` off (the default
 * config), this is the plain store: no replica code runs and no replica
 * schema is created. With it on, every store on this database carries the
 * replica port, so no canonical write skips capture.
 */
export function openRecordStore(
  db: Database,
  replication: boolean,
): ReturnType<typeof createSqliteRecordStore> {
  return replication
    ? createReplicaRecordStore(db)
    : createSqliteRecordStore(db);
}

/**
 * Pass the replication door once per boot, before any store opens. With the
 * flag off this closes the door if replication was ever on. With it on, it
 * opens the replica store, which creates the door on the first enable and
 * refuses a closed one. A refusal does not stop the boot: the server runs as
 * a flag-off boot, which also closes the door, and reports `refused`. Pass `enabled` to every
 * `openRecordStore` of this boot.
 */
export function resolveReplication(
  db: Database,
  requested: boolean,
  logger: Pick<Logger, "warn">,
): { enabled: boolean; status: ReplicationDoorStatus } {
  if (!requested) return { enabled: false, status: retireReplication(db) };
  try {
    createReplicaRecordStore(db);
    return { enabled: true, status: { state: "on" } };
  } catch (error) {
    if (!(error instanceof ReplicationRefusedError)) throw error;
    retireReplication(db);
    logger.warn(
      { refusal: error.reason },
      "Replication was turned off on this database before; it stays off",
    );
    return {
      enabled: false,
      status: { state: "refused", refusal: error.reason },
    };
  }
}

export interface PdppRecordsDeps {
  connectionLink?: ConnectionLink;
  /** Design 2 read gate, set by the host when `pdpp.chainGrants` is on. */
  chainEnforcement?: PdppChainEnforcementPort;
  store: PdppRecordStore;
  /** See `AppDeps.pdpp.reads`. */
  reads: PdppReplicaReads;
  bindingStore: ReturnType<typeof createSqliteRecordStore>;
  configuredMethods: Map<string, string[]>;
  auth: PdppAuthorizationService;
  declarations: StreamDeclarationRegistry;
  instancesForSubject?: (subjectId: string) => string[];
  instancesForSource?: (subjectId: string, sourceId: string) => string[];
  /**
   * The connections an owner may read for a source: its registered ones, else
   * the ones the stream-sync database holds. Readers use this; the registry
   * routes keep `instancesForSource`, which names registered connections only.
   */
  readableInstancesForSource?: (
    subjectId: string,
    sourceId: string,
  ) => string[];
  /** Re-read what the stream-sync database holds, before a mint or a read. */
  refreshHeldSources?: () => Promise<void>;
  /** The streams the stream-sync database holds for a connection's connector. */
  heldStreamsOf?: (instance: string) => readonly string[];
  /** The source a connector id names: a registered one, else one held. */
  sourceIdForConnector?: (connector: string) => string | undefined;
  readBlobBytes?: (
    blobId: string,
  ) => Promise<Uint8Array<ArrayBuffer> | undefined>;
  /** RFC 9728 `resource`: resolved per request, as the origin can change. */
  resource: () => string;
  authorizationServers?: () => string[];
  /** Seals RS cursors and sync tokens; see `cursorSealKeyFor`. */
  cursorSealKey?: Uint8Array;
}

/**
 * Canonical rows the legacy compatibility view (`/v1/data`) projects, read
 * through the confirmed (grant) reader for every caller. The view cannot tell
 * owner from grantee, and its coverage verdicts and takeover receipts are
 * durable, so they must never be derived from pending preview rows. Registry
 * facts (binding, connections, arrival order) stay on the store: they decide
 * which connection a scope reads, not what it shows.
 */
export function legacyScopeRecords(
  pdpp: Pick<PdppRecordsDeps, "bindingStore" | "reads">,
): CanonicalLegacyReadStore {
  const store = pdpp.bindingStore;
  const confirmed = pdpp.reads("grant");
  return {
    readSnapshot: (read) => store.readSnapshot(read),
    getInstanceBinding: (instance) => store.getInstanceBinding(instance),
    listConnections: (sourceId) => store.listConnections(sourceId),
    listArrivalOrder: (instance, stream) =>
      store.listArrivalOrder(instance, stream),
    listRecords: (stream, options) => {
      const page = confirmed.listRecords(stream, options);
      // Only a preview reader shows pending removals; this one never does.
      if (page.data.some((row) => row.deleted))
        throw new Error("confirmed reader returned a removal row");
      return page as ListRecordsPage;
    },
    listStreams: (instanceIds) => confirmed.listStreams(instanceIds),
    listStreamCompletions: (instance) =>
      confirmed.listStreamCompletions(instance),
    getBlobMeta: (blobId) => confirmed.getBlobMeta(blobId),
    getBlobBytes: (blobId) => {
      const bytes = confirmed.getBlobBytes(blobId);
      return bytes === undefined || bytes.buffer instanceof ArrayBuffer
        ? (bytes as Uint8Array<ArrayBuffer> | undefined)
        : new Uint8Array(bytes);
    },
  };
}

/** The canonical source id a Desktop connector key stands for. */
const HELD_SOURCE_PREFIX = "https://registry.pdpp.dev/sources/";

function bareStreamDeclaration(stream: string): StreamDeclaration {
  return {
    name: stream,
    semantics: "mutable_state",
    primaryKey: [],
    cursorField: "",
    requiredFields: [],
  };
}

export interface CreatePdppRecordsDepsOptions {
  /** The mounted AS, or undefined when it did not mount. */
  pdppAuth: PdppAuthRouteDeps | undefined;
  /** The retained snapshots the AS resolves grants against. */
  declarations: DeclarationSnapshot[];
  /** The server's own database; records live alongside the rest of its state. */
  db: Database;
  serverOwner: `0x${string}` | undefined;
  resource: string | (() => string);
  logger: Logger;
  configuredMethods?: { sourceId: string; methodId: string }[];
  /** `config.replication.enabled`; see `openRecordStore`. */
  replication: boolean;
  /** What the owner's stream-sync database holds; absent where none is open. */
  heldSources?: StreamSyncHeldSources;
  /**
   * The running replication host's store and reader port. The resource
   * server then writes through the receiver's store instance and reads
   * through `receiver.readStore`. Absent: its own store, read directly.
   */
  replica?: { store: ReplicaRecordStore; reads: PdppReplicaReads };
}

/** Restore account-one registry rows for legacy scopes before Desktop reads the registry. */
export function registerLegacyDataConnections(options: {
  db: Database;
  serverOwner: string | undefined;
  connectionMethods: Map<string, string[]>;
  legacyScopes: string[];
  logger: Logger;
  /** `config.replication.enabled`; see `openRecordStore`. */
  replication: boolean;
}): void {
  if (!options.serverOwner) return;

  const store = openRecordStore(options.db, options.replication);
  const scopesWithData = new Set(
    options.legacyScopes.map((scope) => scope.split(".", 1)[0]?.toLowerCase()),
  );
  const subjectId = options.serverOwner.toLowerCase();

  for (const [sourceId, methods] of options.connectionMethods) {
    const connector = sourceId.split("/").filter(Boolean).at(-1) ?? sourceId;
    if (!scopesWithData.has(connector.toLowerCase()) || methods.length !== 1) {
      continue;
    }
    const [method] = methods;
    if (!method || store.listConnections(sourceId).length > 0) continue;
    // As in the account-one registration: never re-create what the owner
    // deleted a connection over.
    if (store.hasDeletedConnection(method)) continue;

    const instance = `${connector}:${subjectId}`;
    const binding = store.getInstanceBinding(instance);
    if (
      binding.deletedAt !== null ||
      (binding.sourceId === null &&
        store.listHeldStreams(instance).length > 0) ||
      (binding.method !== method &&
        !(
          binding.method === null &&
          binding.empty &&
          binding.sourceId === null
        )) ||
      (binding.sourceId !== null && binding.sourceId !== sourceId)
    ) {
      options.logger.warn(
        { sourceId },
        "PDPP legacy-data binding does not match this boot and was left unchanged",
      );
      continue;
    }

    try {
      store.registerConnection({ instance, sourceId, method, label: "" });
    } catch (error) {
      if (!(error instanceof PdppBindingError)) throw error;
      if (
        error.reason !== "connection_deleted" &&
        error.reason !== "connection_conflict" &&
        error.reason !== "source_delete_in_progress"
      ) {
        throw error;
      }
      options.logger.warn(
        { sourceId },
        "PDPP legacy-data binding changed during startup and was left unchanged",
      );
    }
  }
}

export function createPdppRecordsDeps(
  options: CreatePdppRecordsDepsOptions,
): PdppRecordsDeps | undefined {
  const { pdppAuth, logger } = options;
  const resource = options.resource;
  const resourceOf = () =>
    typeof resource === "function" ? resource() : resource;

  // No authorization server means no authority to enforce against.
  if (!pdppAuth || !options.serverOwner) return undefined;

  const subjectId = options.serverOwner.toLowerCase();

  // Declarations define stream shapes. The active connection registry defines
  // which instances exist for each source.
  const sources: SourceStreamDeclarations[] = [];
  for (const snapshot of options.declarations) {
    const connector =
      snapshot.source_id.split("/").filter(Boolean).pop() ?? snapshot.source_id;
    const instance = `${connector}:${subjectId}`;
    sources.push({
      sourceId: snapshot.source_id,
      instance,
      streams: toStreamDeclarations(snapshot),
    });
  }

  const streams = sources.flatMap((source) => source.streams);
  if (streams.length === 0) {
    logger.warn(
      "PDPP retained declarations define no streams — resource server not mounted",
    );
    return undefined;
  }
  const configuredMethods = new Map<string, string[]>();
  for (const configured of options.configuredMethods ?? []) {
    const source = sources.find(
      (candidate) => candidate.sourceId === configured.sourceId,
    );
    if (!source) continue;
    const methodIds = configuredMethods.get(source.sourceId) ?? [];
    methodIds.push(configured.methodId);
    configuredMethods.set(source.sourceId, methodIds);
  }
  const store =
    options.replica?.store ?? openRecordStore(options.db, options.replication);

  function declaredBinding(
    sourceId: string,
    method: string,
    instance: string,
  ): boolean {
    return store.listHeldStreams(instance).every((stream) => {
      const claims = new Set(
        sources.flatMap((source) =>
          configuredMethods.get(source.sourceId)?.includes(method) &&
          source.streams.some((declared) => declared.name === stream)
            ? [source.sourceId]
            : [],
        ),
      );
      return claims.size === 1 && claims.has(sourceId);
    });
  }

  // Register account 1 only for an empty source registry. Never add a legacy
  // fallback beside a connection that the owner already registered.
  for (const source of sources) {
    const instance = source.instance;
    if (!instance) continue;
    const methods = configuredMethods.get(source.sourceId) ?? [];
    if (methods.length !== 1) continue;
    const method = methods[0];
    if (!method) continue;
    if (store.listConnections(source.sourceId).length > 0) continue;
    // A connection the owner deleted that read this method is not brought
    // back by registering the legacy handle over the same data.
    if (store.hasDeletedConnection(method)) continue;
    const binding = store.getInstanceBinding(instance);
    if (
      binding.deletedAt !== null ||
      (binding.sourceId === null &&
        !declaredBinding(source.sourceId, method, instance)) ||
      (binding.method !== method &&
        !(
          binding.method === null &&
          binding.empty &&
          binding.sourceId === null
        )) ||
      (binding.sourceId !== null && binding.sourceId !== source.sourceId)
    ) {
      logger.warn(
        { sourceId: source.sourceId },
        "PDPP account-one binding does not match this boot and was left unchanged",
      );
      continue;
    }
    try {
      store.registerConnection({
        instance,
        sourceId: source.sourceId,
        method,
        label: "",
      });
    } catch (error) {
      if (!(error instanceof PdppBindingError)) throw error;
      if (
        error.reason !== "connection_deleted" &&
        error.reason !== "connection_conflict" &&
        error.reason !== "source_delete_in_progress"
      ) {
        throw error;
      }
      logger.warn(
        { sourceId: source.sourceId },
        "PDPP account-one binding changed during startup and was left unchanged",
      );
    }
  }
  // Rebuild each registered connection's active-method view from the
  // durable binding and this boot's source configuration. New connection
  // ids survive a PS restart; keeping this map legacy-only would leave them
  // registered but unable to write.
  for (const source of sources) {
    const methods = configuredMethods.get(source.sourceId) ?? [];
    for (const connection of store.listConnections(source.sourceId)) {
      if (connection.method && methods.includes(connection.method)) {
        configuredMethods.set(connection.instance, [connection.method]);
      }
    }
  }

  // A switched account's stream-sync database is its only store, so what it
  // holds is readable whichever device collected it and whether or not this
  // device has a method for the connector. A held connection has no registry
  // row; its handle is the legacy one, `<connector>:<owner>`, and it is used
  // only while that handle is unregistered, so a registered or deleted
  // connection is never read around. A registered connection reads the held
  // data of the connector its method names (see `connectionLink`), so once
  // the owner deletes such a connection, of whichever source and under
  // whichever method configuration, that data is not served again as held.
  const heldSources = options.heldSources;
  const heldHandle = (connector: string) => `${connector}:${subjectId}`;
  const heldConnectorOf = (instance: string) =>
    heldSources?.connectors().find((c) => heldHandle(c) === instance);
  const heldServes = (connector: string) => {
    const binding = store.getInstanceBinding(heldHandle(connector));
    return (
      binding.sourceId === null &&
      binding.deletedAt === null &&
      !store.hasDeletedConnection(connector)
    );
  };

  // The boot snapshots name the sources this RS serves, but they are not
  // the current declaration for a source: an operator can republish through
  // POST /pdpp/declarations, which writes the live registry behind
  // `pdppAuth.resolveDeclaration`. Owner stream metadata and records reads
  // both resolve through `declarations` below, so it must follow that live
  // registry on every read or both keep serving the boot-time fields.
  // Projections are cached by snapshot digest; the boot streams remain the
  // fallback for a source the live registry does not resolve.
  const projected = new Map<
    string,
    { digest: string; streams: StreamDeclaration[] }
  >();
  const currentRegistry = () =>
    createSourceStreamDeclarationRegistry(
      sources.map((source) => {
        const snapshot = pdppAuth.resolveDeclaration?.(source.sourceId);
        if (!snapshot) return source;
        const cached = projected.get(source.sourceId);
        if (cached?.digest === snapshot.digest) {
          return { ...source, streams: cached.streams };
        }
        const streams = toStreamDeclarations(snapshot);
        projected.set(source.sourceId, { digest: snapshot.digest, streams });
        return { ...source, streams };
      }),
    );
  const declarations: StreamDeclarationRegistry = {
    get: (stream, sourceId) => currentRegistry().get(stream, sourceId),
    forInstance(instance, stream) {
      // Resolve authority from the live connection registry on every read.
      // A deleted or unregistered handle has no source declaration.
      const sourceId = store.getInstanceBinding(instance).sourceId;
      if (sourceId) return currentRegistry().get(stream, sourceId);
      const connector = heldConnectorOf(instance);
      if (
        !connector ||
        !heldServes(connector) ||
        !heldSources!.streamsOf(connector).includes(stream)
      ) {
        return undefined;
      }
      // A declaration only answers whether the stream exists; a held stream
      // that no retained declaration describes is bare.
      const heldSourceId = heldSourceIdOf(connector);
      return (
        (heldSourceId && currentRegistry().get(stream, heldSourceId)) ||
        bareStreamDeclaration(stream)
      );
    },
    declares: (stream) => currentRegistry().declares(stream),
    list: () => currentRegistry().list(),
  };

  const sourcesForMethod = (connector: string) =>
    sources.filter((source) =>
      configuredMethods.get(source.sourceId)?.includes(connector),
    );
  const sourceIdForConnector = (connector: string) => {
    const matching = sourcesForMethod(connector);
    return matching.length === 1 ? matching[0]!.sourceId : undefined;
  };
  // The source a held connector belongs to: its registered one, else the
  // canonical id Desktop's own source key stands for.
  const heldSourceIdOf = (connector: string) =>
    sourceIdForConnector(connector) ?? canonicalSourceIdCandidate(connector);
  const heldInstancesOf = (sourceId: string) =>
    (heldSources?.connectors() ?? [])
      .filter(
        (connector) =>
          heldSourceIdOf(connector) === sourceId && heldServes(connector),
      )
      .map(heldHandle);
  // The one precedence rule, used by the mint and by every read: a source's
  // registered connections serve it; held connections serve it only while it
  // has none. A registered connection links to the connector its method names
  // (see `connectionLink`), so its data is read whether or not this device
  // configures that method.
  const registeredInstancesOf = (sourceId: string) =>
    store.listConnections(sourceId).map((connection) => connection.instance);
  const readableInstancesOf = (sourceId: string) => {
    const registered = registeredInstancesOf(sourceId);
    return registered.length > 0 ? registered : heldInstancesOf(sourceId);
  };
  /**
   * The source a request names (a connector id or its canonical id) that only
   * held connections serve: the mint resolves it exactly when the read will.
   */
  const heldSourceFor = (requested: string) => {
    const connector = requested.startsWith(HELD_SOURCE_PREFIX)
      ? requested.slice(HELD_SOURCE_PREFIX.length)
      : requested;
    const sourceId = heldSourceIdOf(connector);
    return sourceId &&
      registeredInstancesOf(sourceId).length === 0 &&
      heldInstancesOf(sourceId).length > 0
      ? sourceId
      : undefined;
  };
  // Desktop exchanges the logical stream's connector key for its owner token.
  // AS and RS must resolve that same verified method to the same source.
  const previousSourceResolver = pdppAuth.resolveConnectionSourceId;
  pdppAuth.refreshConnectionSources =
    heldSources && (() => heldSources.refresh());
  pdppAuth.resolveConnectionSourceId = (requested) => {
    const matching = sourcesForMethod(requested);
    return matching.length > 0
      ? matching.length === 1
        ? matching[0]!.sourceId
        : undefined
      : (previousSourceResolver?.(requested) ?? heldSourceFor(requested));
  };

  const connectionInventory = (sourceId: string) => ({
    eligibleFor: () =>
      store.listConnections(sourceId).map((connection) => connection.instance),
  });
  pdppAuth.inventoryFor = (subject, sourceId) =>
    subject.toLowerCase() === subjectId &&
    sources.some((source) => source.sourceId === sourceId)
      ? connectionInventory(sourceId)
      : { eligibleFor: () => [] };
  // An owner token's introspection lists each connection in its scope.
  // Mirrors the RS owner read scope: only this server's owner, and a token
  // with neither source nor instance scope reads nothing. A source-scoped
  // token reads that source's readable instances, held ones included
  // (`readableInstancesForSource` below), so each of those gets a binding;
  // an instance the read serves without one would be outside the owner
  // scope (spec-core §8, L2014). A token scoped only by instance ids reads
  // registered connections (`instancesForSubject`), and lists the same.
  pdppAuth.tokens.ownerInstanceScope = (scope) => {
    const { sourceId, instanceIds } = scope;
    if (scope.subjectId.toLowerCase() !== subjectId) return [];
    if (!sourceId && !instanceIds) return [];
    const inScope = sourceId
      ? readableInstancesOf(sourceId).map((instance) => ({
          source: sourceId,
          instance,
        }))
      : sources.flatMap((source) =>
          registeredInstancesOf(source.sourceId).map((instance) => ({
            source: source.sourceId,
            instance,
          })),
        );
    return inScope
      .filter(({ instance }) => !instanceIds || instanceIds.includes(instance))
      .map(({ source, instance }) => ({ source_id: source, instance }));
  };
  pdppAuth.connectionState = (instance) => {
    const binding = store.getInstanceBinding(instance);
    return {
      sourceId: binding.sourceId,
      deleted: binding.deletedAt !== null,
    };
  };

  logger.info(
    { streams: streams.map((s) => s.name), resource: resourceOf() },
    "PDPP Resource Server mounted at /v1",
  );

  return {
    // Existing installations have one account per verified source. All registered
    // handles of that source share its identity-less namespace on every device.
    // Future multi-account registration must supply an explicit namespace here.
    connectionLink: (instance, stream) => {
      const binding = store.getInstanceBinding(instance);
      if (binding.deletedAt !== null) return null;
      if (binding.sourceId === null) {
        const connector = heldConnectorOf(instance);
        return connector && heldSources!.streamsOf(connector).includes(stream)
          ? { connector, namespace: "" }
          : null;
      }
      const source = sources.find(
        (candidate) => candidate.sourceId === binding.sourceId,
      );
      if (!source || !declarations.get(stream, source.sourceId)) return null;
      // Source identity and collector identity differ (github vs github-browser).
      // The bound method is the connector_key of a verified retained manifest;
      // a source URL's basename is not authority to select its local database.
      const connector = binding.method;
      if (!connector) return null;
      if (sourceIdForConnector(connector) === source.sourceId) {
        return { connector, namespace: "" };
      }
      // The registered method is not one this device configures (retired,
      // stale or changed). The connection still names its connector, and the
      // stream-sync database still holds that connector's data for this source.
      return heldSourceIdOf(connector) === source.sourceId &&
        heldSources?.streamsOf(connector).includes(stream)
        ? { connector, namespace: "" }
        : null;
    },
    // `source=` naming a connector: a name only, so it holds whatever the
    // source's connections are (registered or held).
    sourceIdForConnector: (connector) =>
      sourceIdForConnector(connector) ??
      (heldSources?.connectors().includes(connector)
        ? heldSourceIdOf(connector)
        : undefined),
    refreshHeldSources: heldSources && (() => heldSources.refresh()),
    store,
    // Without a replica receiver every reader reads the canonical store.
    reads: options.replica?.reads ?? (() => store),
    bindingStore: store,
    configuredMethods,
    auth: coLocatedAuthorizationService(pdppAuth),
    declarations,
    // This deployment has exactly one owner. A subject other than that
    // owner (however it got an "owner"-kind token) owns none of these
    // instances — comparison normalized the same way subjectId is derived
    // above (lowercased address), so casing never causes a false mismatch.
    instancesForSubject: (subject) =>
      subject.toLowerCase() === subjectId
        ? Array.from(
            new Set(
              sources.flatMap((source) =>
                store
                  .listConnections(source.sourceId)
                  .map((connection) => connection.instance),
              ),
            ),
          )
        : [],
    instancesForSource: (subject, sourceId) =>
      subject.toLowerCase() === subjectId
        ? store
            .listConnections(sourceId)
            .map((connection) => connection.instance)
        : [],
    readableInstancesForSource: (subject, sourceId) =>
      subject.toLowerCase() === subjectId ? readableInstancesOf(sourceId) : [],
    heldStreamsOf: (instance) => {
      const connector = heldConnectorOf(instance);
      return connector ? (heldSources?.streamsOf(connector) ?? []) : [];
    },
    // Real boot wiring for GET /v1/blobs/:blobId: reads the same store the
    // blob was ingested into, so this deployment can only ever serve bytes
    // it verifiably stored -- store.getBlobBytes re-verifies size/sha256
    // against the recorded metadata on every read (fails closed on
    // corruption or metadata-only rows) rather than trusting the disk blindly.
    readBlobBytes: async (blobId) => store.getBlobBytes(blobId),
    resource: resourceOf,
    // Co-located: this server is its own authorization server. RFC 9728
    // `authorization_servers` lists issuer identifiers, and the PDPP AS
    // issuer is `<origin>/pdpp/v1` (RFC 8414 path insertion then finds the
    // PDPP document, not the MCP one at the bare well-known). Resolved per
    // request from the same origin as the AS issuer, so the two documents
    // agree once a tunnel replaces the local origin.
    authorizationServers: () => [pdppIssuerIdentifier(resourceOf())],
    cursorSealKey: cursorSealKeyFor(options.db, logger),
  };
}

/**
 * The key that seals page cursors and `changes_since` tokens (spec-core §4;
 * §9 RS item 21), kept in a file beside the records database so a client's
 * stored `next_changes_since` survives a restart. Not a database table: a
 * new table would change the schema older builds open.
 *
 * - Absent: created with a fresh key, owner-only (0600), exclusively, so a
 *   concurrent opener reads the winner's key.
 * - Group- or world-accessible: repaired to 0600 and logged; when the repair
 *   fails the file is not used (the key may have been read by others) and
 *   this process seals with a key of its own.
 * - Wrong length or unreadable as a key: replaced once, atomically (write a
 *   temporary file, then rename), so the next boot reads the same new key
 *   instead of drawing another one.
 *
 * An in-memory database gets a fresh key. Whoever can read the file can
 * already read the database it sits beside.
 */
export function cursorSealKeyFor(
  db: Pick<Database, "name">,
  logger: Pick<Logger, "warn">,
): Uint8Array {
  const file =
    db.name && db.name !== ":memory:"
      ? `${db.name}.pdpp-cursor-key`
      : undefined;
  if (!file) return randomBytes(32);
  const readValid = (): Buffer | undefined => {
    const existing = readFileSync(file);
    return existing.byteLength === 32 ? existing : undefined;
  };
  let mode: number | undefined;
  try {
    mode = statSync(file).mode;
  } catch {
    // Absent: created below.
  }
  if (mode === undefined) {
    const key = randomBytes(32);
    try {
      writeFileSync(file, key, { mode: 0o600, flag: "wx" });
      return key;
    } catch {
      // Another opener won the race: use its key (checked below).
      try {
        mode = statSync(file).mode;
      } catch {
        logger.warn(
          "PDPP cursor key file cannot be created; sync tokens will not survive a restart",
        );
        return key;
      }
    }
  }
  if ((mode & 0o077) !== 0) {
    try {
      chmodSync(file, 0o600);
      logger.warn(
        { file },
        "PDPP cursor key file was readable by others; its mode is now 0600",
      );
    } catch {
      logger.warn(
        { file },
        "PDPP cursor key file is readable by others and cannot be repaired; it is not used",
      );
      return randomBytes(32);
    }
  }
  try {
    const existing = readValid();
    if (existing) return existing;
  } catch {
    // Unreadable: replaced below.
  }
  const key = randomBytes(32);
  const temporary = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(temporary, key, { mode: 0o600, flag: "wx" });
    renameSync(temporary, file);
    logger.warn(
      { file },
      "PDPP cursor key file was corrupt and has been replaced; outstanding tokens are invalid",
    );
  } catch {
    logger.warn(
      { file },
      "PDPP cursor key file is corrupt and cannot be replaced; sync tokens will not survive a restart",
    );
  }
  return key;
}

/**
 * Resolve tokens through the AS in-process.
 *
 * The AS's `resolveToken` is synchronous and marks `tokenKind`/`subjectId`
 * optional, because an inactive token carries neither (RFC 7662 §2.2). The
 * RS port is async and requires them, so this narrows explicitly rather than
 * casting: an inactive result must never yield an undefined subject that
 * flows onward into an authorization decision.
 */
export function coLocatedAuthorizationService(
  pdppAuth: PdppAuthRouteDeps,
): PdppAuthorizationService {
  return {
    async resolveToken(accessToken: string) {
      const context = pdppAuth.tokens.resolveToken(accessToken);
      if (!context.active) {
        return {
          active: false as const,
          tokenKind: "client" as const,
          subjectId: "",
          inactiveReason: context.inactiveReason,
        };
      }
      return {
        active: true as const,
        tokenKind: context.tokenKind ?? "client",
        subjectId: context.subjectId ?? "",
        sourceId: context.sourceId,
        instanceIds: context.instanceIds,
        grant: context.grant as PdppPortGrant | undefined,
        clientId: context.clientId,
        expiresAt: context.expiresAt,
        ...(context.clientInstanceHandles && {
          clientInstanceHandles: context.clientInstanceHandles,
        }),
      };
    },
  };
}

/**
 * Build the sync importer that maps qualifying DataPipe envelopes into the
 * record store the RS reads from.
 *
 * Built from the SAME retained snapshots and the SAME instance derivation as
 * the RS above, for the same reason given at the top of this file: a record
 * imported under a different stream shape or a different instance handle than
 * the RS enforces against is a record no grant can correctly reach. One
 * retained declaration, one authority — on the write path too.
 *
 * The SQLite store refuses every write from this importer with
 * `method_required`: `$pdpp` metadata names no acquisition method or binding
 * generation, so P8a and P8c cannot be applied to it. The importer reports
 * that as a terminal `method_authority` rejection and does not retry it.
 *
 * Returns undefined when the RS did not mount. Importing into a store nothing
 * can read would be write-only work, and it would do it against declarations
 * this deployment has not accepted.
 */
export function createPdppSyncImporter(options: {
  records: PdppRecordsDeps | undefined;
  declarations: DeclarationSnapshot[];
  /** Exact retained bytes per source id, from the AS boot. */
  documents: Map<string, string>;
  serverOwner: `0x${string}` | undefined;
  /** The one seal every canonical publish runs inside; only an Off record lets it through. */
  legacyWriteSeal?: LegacyWriteSeal;
  logger: Logger;
}): PdppImporter | undefined {
  const { records, serverOwner, logger } = options;
  if (!records || !serverOwner) return undefined;

  const retained: RetainedDeclaration[] = [];
  for (const snapshot of options.declarations) {
    const document = options.documents.get(snapshot.source_id);
    if (document === undefined) {
      // A snapshot with no retained document cannot have its digest
      // verified, and an unverifiable declaration must not be used as the
      // authority for accepting writes. Skipping it is fail-closed: its
      // envelopes are rejected as `unknown_source` rather than imported on
      // the strength of a check that never ran.
      logger.warn(
        { sourceId: snapshot.source_id },
        "PDPP declaration has no retained document — sync import disabled for this source",
      );
      continue;
    }
    retained.push({
      sourceId: snapshot.source_id,
      version: snapshot.version,
      // Digest the exact retained bytes once, here, because this is the only
      // place they exist and because the importer is bundled for the browser
      // lite runtime where `node:crypto` is unavailable.
      documentDigest: createHash("sha256")
        .update(document, "utf8")
        .digest("hex"),
      streams: toStreamDeclarations(snapshot).map((stream) => ({
        name: stream.name,
        primaryKey: stream.primaryKey,
        semantics: stream.semantics,
      })),
    });
  }

  if (retained.length === 0) return undefined;

  logger.info(
    { sources: retained.map((d) => d.sourceId) },
    "PDPP sync importer enabled for synced DataPipe envelopes",
  );

  return createPdppImporter({
    store: records.store,
    declarations: retained,
    instanceFor: (sourceId) => {
      const connections = records.bindingStore.listConnections(sourceId);
      if (connections.length === 1) return connections[0].instance;
      if (connections.length > 1) return undefined;
      return undefined;
    },
    legacyWriteSeal: options.legacyWriteSeal,
    logger,
  });
}
