import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import Database from "better-sqlite3";
import {
  witnessLocalStream,
  type SqlReader,
} from "@opendatalabs/personal-server-ts-core/localdb";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { streamSyncNetwork } from "@opendatalabs/personal-server-ts-core/stream-sync";
import {
  createModeAuthority,
  normalizeOwner,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import {
  compileDeclarationWitness,
  DeclarationWitnessSchemaError,
  fromSyncRecordStore,
  witnessDeclarationUpgrade,
  type DeclarationWitnessResult,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFileModeRecordStore } from "../account-mode/file-record-store.js";
import { parseConfigJson } from "../config/loader.js";
import { localDatabaseFile } from "../localdb/database-file.js";
import { createSqliteRecordStore } from "./pdpp-records-sqlite-store.js";

export interface OfflineDeclarationWitnessOptions {
  /**
   * Exact existing PDPP records database path used by the caller's server.
   * Its folder is the server root, which holds the owner's account-mode
   * record and stream-sync database.
   */
  dbPath: string;
  /**
   * The owner this server root acts for. Its account-mode record picks the
   * store the server reads records from, and so the store this walk checks.
   */
  owner: string;
  /** The server's config file; defaults to config.json beside dbPath. Read only for stream sync. */
  serverConfigPath?: string;
  /**
   * Every connector (method id) that collects the source on this device.
   * Required for a switched owner: stream sync stores records by connector.
   */
  connectors?: readonly string[];
  /** Existing registry file; defaults to pdpp-declarations.db beside dbPath. */
  declarationsDbPath?: string;
  /** A live connection instance ID; its binding selects the entire source. */
  sourceKey?: string;
  /** Exact declaration source ID, as an alternative to sourceKey. Supply exactly one. */
  sourceId?: string;
  stream: string;
  nextSchema: Record<string, unknown>;
  /** Positive safe integer. Each internal page is capped at 1,000 rows. */
  pageSize?: number;
  /** @deprecated Use pageSize. Used only when pageSize is omitted. */
  limit?: number;
  /** Finite nonnegative, cooperative wall-clock budget in milliseconds. */
  budgetMs: number;
}

/** The record store a server reads for an owner, by its account mode. */
export type WitnessStore = "legacy" | "stream_sync";

export type OfflineDeclarationWitnessResult = Omit<
  DeclarationWitnessResult,
  "nextCursor"
> & {
  /** SHA-256 of the failing connection instance ID, only on fail. */
  connectionHash?: string;
  /** The store this walk read. A caller must check it matches the owner's mode. */
  store: WitnessStore;
  /**
   * Records the store holds for the source's stream, counted without reading
   * them. A pass never has `checked: 0` while this is above zero.
   */
  storeRows: number;
};

export type OfflineDeclarationWitnessErrorCode =
  | "invalid_argument"
  | "missing_database"
  | "open_failed"
  | "unsupported_store"
  | "store_unreadable"
  | "missing_source"
  | "missing_stream"
  | "unverifiable_source"
  | "invalid_schema"
  | "read_failed"
  | "close_failed"
  /** The owner has no readable account-mode answer, so no store is known. */
  | "mode_unknown"
  /** The store is not the owner's, or the walk checked none of its records. */
  | "unverifiable_store";

/** Fixed, value-free errors. Native errors and their causes are never exposed. */
export class OfflineDeclarationWitnessError extends Error {
  declare cleanupErrorCode?: "close_failed";

  constructor(public readonly code: OfflineDeclarationWitnessErrorCode) {
    super(`Offline declaration witness: ${code}`);
    this.name = "OfflineDeclarationWitnessError";
  }
}

function isUnreadable(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return (
    typeof code === "string" &&
    ([
      "EACCES",
      "EPERM",
      "EISDIR",
      "EROFS",
      "SQLITE_CANTOPEN",
      "SQLITE_PERM",
      "SQLITE_AUTH",
    ].includes(code) ||
      code.startsWith("SQLITE_READONLY"))
  );
}

/** Binding source_id is the exact key used by declaration-registry.resolve. */
function assertRegisteredSource(
  db: InstanceType<typeof Database>,
  sourceKey: string,
): string {
  let binding:
    { source_id: string | null; deleted_at: string | null } | undefined;
  try {
    binding = db
      .prepare(
        "SELECT source_id, deleted_at FROM pdpp_instance_binding WHERE instance = ?",
      )
      .get(sourceKey) as typeof binding;
  } catch (error) {
    if (isUnreadable(error))
      throw new OfflineDeclarationWitnessError("store_unreadable");
    throw new OfflineDeclarationWitnessError("unverifiable_source");
  }
  if (!binding || !binding.source_id || binding.deleted_at !== null) {
    throw new OfflineDeclarationWitnessError("missing_source");
  }
  return binding.source_id;
}

function assertRetainedStreamDeclaration(
  db: InstanceType<typeof Database>,
  sourceId: string,
  stream: string,
): void {
  try {
    // Same key and current predicate as declaration-registry.resolve; never
    // derive a source from the instance name or from a connector URI suffix.
    const rows = db
      .prepare(
        "SELECT snapshot_json FROM pdpp_current_declarations WHERE source_id = ? AND is_current = 1 LIMIT 2",
      )
      .all(sourceId) as { snapshot_json: string }[];
    if (rows.length !== 1)
      throw new OfflineDeclarationWitnessError("unverifiable_source");
    const snapshot: unknown = JSON.parse(rows[0]!.snapshot_json);
    if (
      !snapshot ||
      typeof snapshot !== "object" ||
      !("source_id" in snapshot) ||
      snapshot.source_id !== sourceId ||
      !("streams" in snapshot) ||
      !Array.isArray(snapshot.streams) ||
      !snapshot.streams.every(
        (entry: unknown) =>
          entry !== null &&
          typeof entry === "object" &&
          "name" in entry &&
          typeof entry.name === "string" &&
          entry.name.length > 0,
      )
    ) {
      throw new OfflineDeclarationWitnessError("unverifiable_source");
    }
    if (
      !snapshot.streams.some((entry: { name: string }) => entry.name === stream)
    ) {
      throw new OfflineDeclarationWitnessError("missing_stream");
    }
  } catch (error) {
    if (error instanceof OfflineDeclarationWitnessError) throw error;
    throw new OfflineDeclarationWitnessError("unverifiable_source");
  }
}

/**
 * Validate a declaration offline, before starting the server.
 *
 * The walk reads the store the server reads for `owner`: its saved
 * account-mode answer (`account-mode/`, read as the server reads it) picks the
 * stream-sync database for an owner switched On and the PDPP records database
 * for Off. No answer, or a store that is missing or not the owner's, throws;
 * it never passes. The result names the store it read and how many records
 * that store holds for the stream, and a pass that checked none of them
 * throws `unverifiable_store`.
 *
 * The caller supplies the exact bootstrap database path and MUST guarantee
 * exclusive use of BOTH databases from the start of this call through the upgrade decision.
 * No shared bootstrap lock is available here: readonly is NOT a writer fence
 * or a snapshot, and this API does not detect other running server processes.
 *
 * Two read-only databases and one read-port own every continuation in this call.
 * Every live connection bound to the selected source is checked, under one
 * shared deadline; a pass requires all of them to pass.
 * No main database is created, migrated or pruned. SQLite may create WAL/SHM
 * sidecars or update SHM reader marks, including during crash recovery; main
 * database bytes and existing WAL frame contents remain unchanged. Missing/incompatible databases
 * throw typed errors. Only a registered source and a declared stream whose
 * store holds no records for it may pass with checked: 0. Stream authority comes from the current declaration in the
 * separate registry; absent or malformed authority fails closed.
 *
 * The deadline is checked before and after every bounded page, including the
 * terminal page. Synchronous SQLite/JSON parsing/schema compilation cannot be
 * interrupted, so budgetMs is not a hard process timeout. A caller requiring
 * hard cancellation must use a supervised process and reap it before boot.
 * A partial result cannot be resumed across calls; rerun the entire walk.
 * Both databases are closed before this promise resolves or rejects.
 */
export async function runDeclarationWitness(
  options: OfflineDeclarationWitnessOptions,
): Promise<OfflineDeclarationWitnessResult> {
  const pageSize =
    options?.pageSize !== undefined ? options.pageSize : options?.limit;
  if (
    !options ||
    typeof options.dbPath !== "string" ||
    !options.dbPath ||
    (options.declarationsDbPath !== undefined &&
      (typeof options.declarationsDbPath !== "string" ||
        !options.declarationsDbPath)) ||
    typeof options.owner !== "string" ||
    !options.owner ||
    (options.serverConfigPath !== undefined &&
      (typeof options.serverConfigPath !== "string" ||
        !options.serverConfigPath)) ||
    (options.connectors !== undefined &&
      (!Array.isArray(options.connectors) ||
        !options.connectors.every(
          (connector) => typeof connector === "string" && connector.length > 0,
        ))) ||
    (options.sourceKey === undefined) === (options.sourceId === undefined) ||
    (options.sourceKey !== undefined &&
      (typeof options.sourceKey !== "string" || !options.sourceKey)) ||
    (options.sourceId !== undefined &&
      (typeof options.sourceId !== "string" || !options.sourceId)) ||
    typeof options.stream !== "string" ||
    !options.stream ||
    typeof pageSize !== "number" ||
    !Number.isSafeInteger(pageSize) ||
    pageSize <= 0 ||
    !Number.isFinite(options.budgetMs) ||
    options.budgetMs < 0
  ) {
    throw new OfflineDeclarationWitnessError("invalid_argument");
  }

  const started = performance.now();
  const { dbPath, sourceKey, stream, budgetMs } = options;
  const expired = () => performance.now() - started >= budgetMs;
  const limit = Math.min(pageSize, 1_000);
  let schema: Record<string, unknown>;
  try {
    // Freeze the walk's schema against caller mutations between async pages.
    schema = structuredClone(options.nextSchema);
  } catch {
    throw new OfflineDeclarationWitnessError("invalid_schema");
  }

  let db: InstanceType<typeof Database> | undefined;
  let declarationsDb: InstanceType<typeof Database> | undefined;
  let stage: OfflineDeclarationWitnessErrorCode = "open_failed";
  let primaryError: OfflineDeclarationWitnessError | undefined;
  const openDeclarations = () => {
    try {
      const path =
        options.declarationsDbPath ??
        join(dirname(dbPath), "pdpp-declarations.db");
      if (!statSync(path).isFile()) throw new Error("unavailable");
      return new Database(path, {
        readonly: true,
        fileMustExist: true,
        timeout: 0,
      });
    } catch {
      throw new OfflineDeclarationWitnessError("unverifiable_source");
    }
  };
  try {
    const root = dirname(dbPath);
    const mode = await readAccountStore(root, options.owner);
    if (mode === "stream_sync") {
      // Stream sync keeps records by connector, so the walk takes the
      // connectors and the declaration's source ID, never a legacy binding.
      if (options.sourceId === undefined || !options.connectors?.length)
        throw new OfflineDeclarationWitnessError("invalid_argument");
      stage = "unverifiable_source";
      declarationsDb = openDeclarations();
      assertRetainedStreamDeclaration(declarationsDb, options.sourceId, stream);
      stage = "invalid_schema";
      const witness = compileDeclarationWitness(schema);
      stage = "unverifiable_store";
      const network = readStreamSyncNetwork(
        options.serverConfigPath ?? join(root, "config.json"),
      );
      const path = localDatabaseFile(root, options.owner, network);
      assertFile(path);
      stage = "open_failed";
      db = new Database(path, {
        readonly: true,
        fileMustExist: true,
        timeout: 0,
      });
      stage = "unverifiable_store";
      assertLocalDatabaseOf(db, options.owner, network);
      stage = "read_failed";
      const result = await witnessLocalStream(sqlReader(db), {
        connectors: options.connectors,
        stream,
        witness,
        expired,
      });
      const { connectionId, unreadRows, ...walk } = result;
      // A pass must have read every record a reader is served and every
      // connection that still holds records, unless it is deleted.
      if (
        walk.verdict === "pass" &&
        (unreadRows > 0 || walk.checked !== walk.storeRows)
      )
        throw new OfflineDeclarationWitnessError("unverifiable_store");
      return settled("stream_sync", {
        ...walk,
        ...(connectionId === undefined
          ? {}
          : {
              connectionHash: createHash("sha256")
                .update(connectionId)
                .digest("hex"),
            }),
      });
    }
    assertFile(dbPath);
    db = new Database(dbPath, {
      readonly: true,
      fileMustExist: true,
      timeout: 0,
    });
    stage = "unverifiable_source";
    const sourceId = options.sourceId ?? assertRegisteredSource(db, sourceKey!);
    const connections = db
      .prepare(
        "SELECT instance FROM pdpp_instance_binding WHERE source_id = ? AND deleted_at IS NULL ORDER BY instance",
      )
      .all(sourceId) as { instance: string }[];
    stage = "read_failed";
    const { rows: storeRows } = db
      .prepare(
        `SELECT COUNT(*) AS rows FROM pdpp_records r
           JOIN pdpp_instance_binding b ON b.instance = r.instance
          WHERE b.source_id = ? AND b.deleted_at IS NULL
            AND r.stream = ? AND r.deleted = 0`,
      )
      .get(sourceId, stream) as { rows: number };
    const legacy = (
      result: Omit<OfflineDeclarationWitnessResult, "store" | "storeRows">,
    ) => settled("legacy", { ...result, storeRows });
    stage = "unsupported_store";
    const store = createSqliteRecordStore(db);
    stage = "unverifiable_source";
    declarationsDb = openDeclarations();
    assertRetainedStreamDeclaration(declarationsDb, sourceId, stream);
    // Witness validation uses nextSchema, never declaration registry lookups.
    const readPort = fromSyncRecordStore({
      ...store,
      forInstance: () => undefined,
    });
    stage = "read_failed";
    let checked = 0;
    if (connections.length === 0) {
      if (performance.now() - started >= budgetMs)
        return legacy({ verdict: "partial", checked });
      // Still compile/validate nextSchema, but never read orphaned or unrelated
      // rows merely because an instance happens to share the source ID.
      const emptyPort = fromSyncRecordStore({
        ...store,
        forInstance: () => undefined,
        listRecords: () => ({ data: [], hasMore: false }),
      });
      await witnessDeclarationUpgrade({
        readPort: emptyPort,
        sourceKey: sourceId,
        stream,
        nextSchema: schema,
        limit,
      });
    }
    for (const { instance } of connections) {
      let cursor: string | undefined;
      for (;;) {
        if (performance.now() - started >= budgetMs) {
          return legacy({ verdict: "partial", checked });
        }
        const page = await witnessDeclarationUpgrade({
          readPort,
          sourceKey: instance,
          stream,
          nextSchema: schema,
          limit,
          ...(cursor === undefined ? {} : { cursor }),
        });
        checked += page.checked;
        if (page.verdict === "fail") {
          return legacy({
            verdict: "fail",
            checked,
            failure: page.failure,
            connectionHash: createHash("sha256").update(instance).digest("hex"),
          });
        }
        if (performance.now() - started >= budgetMs) {
          return legacy({ verdict: "partial", checked });
        }
        if (page.verdict === "pass") break;
        if (!page.nextCursor)
          throw new OfflineDeclarationWitnessError("read_failed");
        cursor = page.nextCursor;
      }
    }
    // Also enforce the deadline for a declared source with no live bindings.
    return legacy(
      expired()
        ? { verdict: "partial", checked }
        : { verdict: "pass", checked },
    );
  } catch (error) {
    primaryError =
      error instanceof OfflineDeclarationWitnessError
        ? error
        : new OfflineDeclarationWitnessError(
            isUnreadable(error)
              ? "store_unreadable"
              : error instanceof DeclarationWitnessSchemaError
                ? "invalid_schema"
                : stage,
          );
    throw primaryError;
  } finally {
    let closeFailed = false;
    for (const handle of [declarationsDb, db]) {
      if (!handle?.open) continue;
      try {
        handle.close();
      } catch {
        closeFailed = true;
      }
    }
    if (closeFailed) {
      if (!primaryError)
        throw new OfflineDeclarationWitnessError("close_failed");
      primaryError.cleanupErrorCode = "close_failed";
    }
  }
}

/** The store the server reads for this owner, from its saved account-mode answer. */
async function readAccountStore(
  root: string,
  owner: string,
): Promise<WitnessStore> {
  // The same record store and authority the server boots with
  // (bootstrap.ts); `read` is the decision reads and listings follow.
  const authority = createModeAuthority({
    store: createFileModeRecordStore(join(root, "account-mode")),
    onWarning: () => undefined,
  });
  await authority.ready;
  const decision = authority.read(owner);
  await authority.close();
  if (decision.kind === "streams") return "stream_sync";
  if (decision.kind === "legacy") return "legacy";
  throw new OfflineDeclarationWitnessError("mode_unknown");
}

/** The stream-sync network the server's saved config names (bootstrap.ts). */
function readStreamSyncNetwork(configPath: string): string {
  try {
    const config = ServerConfigSchema.parse(
      parseConfigJson(readFileSync(configPath, "utf8")),
    );
    return streamSyncNetwork(config.gateway);
  } catch {
    throw new OfflineDeclarationWitnessError("unverifiable_store");
  }
}

function assertFile(path: string): void {
  try {
    if (!statSync(path).isFile()) {
      throw new OfflineDeclarationWitnessError("store_unreadable");
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new OfflineDeclarationWitnessError("missing_database");
    }
    if (error instanceof OfflineDeclarationWitnessError) throw error;
    throw new OfflineDeclarationWitnessError(
      isUnreadable(error) ? "store_unreadable" : "open_failed",
    );
  }
}

/** The stream-sync database records which owner and network it belongs to. */
function assertLocalDatabaseOf(
  db: InstanceType<typeof Database>,
  owner: string,
  network: string,
): void {
  const meta = db
    .prepare("SELECT owner, network FROM db_meta WHERE id = 1")
    .get() as { owner: string; network: string } | undefined;
  if (
    !meta ||
    normalizeOwner(meta.owner) !== normalizeOwner(owner) ||
    meta.network !== network
  ) {
    throw new OfflineDeclarationWitnessError("unverifiable_store");
  }
}

function sqlReader(db: InstanceType<typeof Database>): SqlReader {
  return {
    query: async <R>(sql: string, params: readonly unknown[] = []) =>
      db.prepare(sql).all(...params) as R[],
  };
}

/** A pass that checked no records of a store that holds some proves nothing. */
function settled(
  store: WitnessStore,
  result: Omit<OfflineDeclarationWitnessResult, "store">,
): OfflineDeclarationWitnessResult {
  if (
    result.verdict === "pass" &&
    result.checked === 0 &&
    result.storeRows > 0
  ) {
    throw new OfflineDeclarationWitnessError("unverifiable_store");
  }
  return { ...result, store };
}
