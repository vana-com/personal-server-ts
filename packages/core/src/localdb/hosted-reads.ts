import {
  controlScope,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type {
  OnDemandGrantReads,
  OnDemandStreamReads,
  StreamSourceNotice,
} from "../api/on-demand-reads.js";
import { ProtocolError } from "../errors/catalog.js";
import type { StreamSyncRegistryReader } from "../stream-sync/ports.js";
import { sourceKeyFromId } from "../stream-sync-read/routing.js";
import {
  createStreamScopeResolver,
  type SourceStreamDeclaration,
} from "../stream-sync-read/scope-resolution.js";
import {
  HostedReadError,
  type HostedGrantReader,
  type HostedSourcePosition,
  type HostedSourceStatus,
  type HostedStreamReader,
} from "./hosted-reader.js";
import { targetsForScope } from "./read-selection.js";
import type { AliasScopes, AliasTargets } from "./resolve.js";

/**
 * Keeps the newest position seen of each source outside the server, so a new
 * server refuses a Gateway that shows less. A failed `load` refuses reads; a
 * failed `save` is logged. There is no store yet: the default keeps nothing,
 * and then only a rollback within one server's life is noticed.
 */
export interface HostedPositionStore {
  load(): Promise<readonly HostedSourcePosition[]>;
  save(position: HostedSourcePosition): Promise<void>;
}

const NO_POSITION_STORE: HostedPositionStore = {
  load: async () => [],
  save: async () => undefined,
};

export interface HostedStreamReadsOptions {
  /** Opens the one reader of this process. Called again after it failed. */
  readonly open: (
    onPosition: (position: HostedSourcePosition) => void,
  ) => Promise<HostedStreamReader>;
  readonly registry: Pick<StreamSyncRegistryReader, "listOwnerRows">;
  /** The same declarations and aliases the reader was given. */
  readonly streamScopeDeclarations: readonly SourceStreamDeclaration[];
  readonly aliasScopes: AliasScopes;
  readonly aliasTargets: AliasTargets;
  /** Names of sources that title case gets wrong, by source key. */
  readonly displayNames?: Readonly<Record<string, string>>;
  readonly positions?: HostedPositionStore;
  readonly waitMs: number;
  /** How many reads may hold a whole scope in memory at once. Default 2. */
  readonly maxConcurrentBodies?: number;
  readonly logger: {
    warn(details: Record<string, unknown>, message: string): void;
  };
}

export interface HostedStreamReads extends OnDemandStreamReads {
  /** Opens the reader and asks the Gateway. Throws what a read would. */
  check(): Promise<void>;
  /** Drops all loaded data. Every later read is refused. */
  close(): Promise<void>;
}

const CANNOT_REACH = "Vana can't reach your data right now. Try again shortly.";
const SET_UP_AGAIN = "Always-on needs to be set up again in Vana.";
const STILL_LOADING = "Your data is still loading. Try again in a few seconds.";
const CANNOT_READ =
  "Always-on can't read your data right now. Open Vana on your computer to use it.";

function withoutNotices(error: HostedReadError, message: string) {
  return new ProtocolError(error.code, error.errorCode, message, {
    retryable: error.retryable,
  });
}

/**
 * The reads of a hosted server: chooses the sources a grant names, so nothing
 * else is loaded, and says in plain words why a source has no answer.
 */
export function createHostedStreamReads(
  options: HostedStreamReadsOptions,
): HostedStreamReads {
  const scopes = createStreamScopeResolver(options.streamScopeDeclarations);
  const aliasNames = new Set(options.aliasScopes());
  const sourceKeys = new Map<string, string>();
  for (const { connector, sourceId } of options.streamScopeDeclarations) {
    const key = sourceKeyFromId(sourceId);
    if (key !== null) sourceKeys.set(connector, key);
  }
  const displayName = (connector: string): string => {
    const key = sourceKeys.get(connector) ?? connector;
    return (
      options.displayNames?.[key] ??
      key
        .split(/[_-]/)
        .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
        .join(" ")
    );
  };

  const named = (scope: string): string[] =>
    targetsForScope(scope, aliasNames, options.aliasTargets, scopes).map(
      ({ connector }) => connector as string,
    );

  /** The connectors one grant entry names; "all" for one that names any. */
  function connectorsOf(entry: string): ReadonlySet<string> | "all" {
    if (entry === "*" || entry === "pdpp.*") return "all";
    if (!entry.endsWith(".*")) return new Set(named(entry));
    const prefix = entry.slice(0, -1);
    const connectors = new Set(
      [...aliasNames].filter((name) => name.startsWith(prefix)).flatMap(named),
    );
    const source = /^pdpp\.([^.]+)\./.exec(prefix)?.[1];
    if (source !== undefined) {
      connectors.add(source);
      for (const [connector, key] of sourceKeys)
        if (key === source) connectors.add(connector);
    }
    return connectors;
  }

  function notice(
    status: HostedSourceStatus,
    entries: readonly string[],
  ): StreamSourceNotice {
    const name = displayName(status.connector);
    const said = (message: string, retryable: boolean) => ({
      message,
      retryable,
    });
    const why = () => {
      switch (status.state) {
        case "ready":
        case "absent":
          return undefined;
        case "loading":
          return said(
            `Your ${name} data is still loading. Try again in a few seconds.`,
            true,
          );
        case "too_large":
          return said(
            `Your ${name} data is too large for always-on right now. Open Vana on your computer to use it.`,
            false,
          );
        case "deleted":
          return said("This source was disconnected.", false);
        case "update_required":
          return said(
            "Always-on needs an update before it can read this source.",
            false,
          );
        case "not_granted":
          return said(
            "This connection no longer has access to this source.",
            false,
          );
        case "failed":
          if (
            status.reason === "key_mismatch" ||
            status.reason === "unreadable"
          )
            return said(SET_UP_AGAIN, false);
          return status.retryable || status.reason === "closed"
            ? said(CANNOT_REACH, true)
            : said(
                `Always-on can't read your ${name} data. Open Vana on your computer to use it.`,
                false,
              );
      }
    };
    return {
      source: status.connector,
      name,
      state: status.state,
      ...why(),
      scopes: entries.filter((entry) => {
        const connectors = connectorsOf(entry);
        return connectors === "all" || connectors.has(status.connector);
      }),
    };
  }

  function refusal(error: unknown, entries: readonly string[]): unknown {
    if ((error as { code?: unknown } | null)?.code === "STREAM_SYNC_KEY_CONFIG")
      return new ProtocolError(503, "ALWAYS_ON_SETUP_REQUIRED", SET_UP_AGAIN, {
        retryable: false,
      });
    if (!(error instanceof HostedReadError)) return error;
    const notices = error.sources.map((source) => notice(source, entries));
    const first = notices.find(({ message }) => message !== undefined);
    if (first)
      return new ProtocolError(error.code, error.errorCode, first.message!, {
        retryable: first.retryable,
        sources: notices,
      });
    switch (error.errorCode) {
      case "GATEWAY_UNAVAILABLE":
        return withoutNotices(error, CANNOT_REACH);
      case "GATEWAY_REFUSED":
        return withoutNotices(error, CANNOT_READ);
      case "READ_CHANGED":
        return withoutNotices(error, STILL_LOADING);
      case "READER_CLOSED":
        return new ProtocolError(error.code, error.errorCode, CANNOT_REACH, {
          retryable: true,
        });
      default:
        return error;
    }
  }

  const positions = options.positions ?? NO_POSITION_STORE;
  let floors: readonly HostedSourcePosition[] = [];
  const newest = new Map<string, HostedSourcePosition>();
  function onPosition(position: HostedSourcePosition): void {
    const id = controlScope(position.connector, position.namespace);
    const known = newest.get(id);
    if (
      known &&
      (position.controlVersion < known.controlVersion ||
        (position.controlVersion === known.controlVersion &&
          position.logPosition <= known.logPosition))
    )
      return;
    newest.set(id, position);
    void positions
      .save(position)
      .catch((error: unknown) =>
        options.logger.warn(
          { error: String(error) },
          "hosted reads: a source position was not saved",
        ),
      );
  }

  let closed = false;
  let opening: Promise<HostedStreamReader> | undefined;
  function reader(): Promise<HostedStreamReader> {
    if (closed)
      return Promise.reject(
        new HostedReadError(503, "READER_CLOSED", "The reader is closed", true),
      );
    opening ??= (async () => {
      floors = await positions.load().catch((cause: unknown) => {
        throw new HostedReadError(
          503,
          "GATEWAY_UNAVAILABLE",
          "The saved source positions could not be read",
          true,
          [],
          { cause },
        );
      });
      for (const position of floors)
        newest.set(
          controlScope(position.connector, position.namespace),
          position,
        );
      return options.open(onPosition);
    })();
    const attempt = opening;
    attempt.catch(() => {
      if (opening === attempt) opening = undefined;
    });
    return attempt;
  }

  /** Every connector the owner has, for a grant entry that names them all. */
  async function ownerConnectors(): Promise<string[]> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const rows = await Promise.race([
        options.registry.listOwnerRows(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error("the Gateway did not answer in time")),
            options.waitMs,
          );
        }),
      ]);
      return rows.flatMap(({ scope }) => {
        const parsed = parseScope(scope);
        return parsed?.kind === "control" ? [parsed.connector] : [];
      });
    } catch (cause) {
      throw new HostedReadError(
        503,
        "GATEWAY_UNAVAILABLE",
        "The Gateway did not answer",
        true,
        [],
        { cause },
      );
    } finally {
      clearTimeout(timer);
    }
  }

  function forGrant(granted: readonly string[] | null): OnDemandGrantReads {
    const entries = granted ?? ["*"];
    async function ask<T>(
      work: (reader: HostedGrantReader) => Promise<T>,
    ): Promise<T> {
      try {
        const open = await reader();
        const sets = entries.map(connectorsOf);
        const connectors = sets.includes("all")
          ? await ownerConnectors()
          : sets.flatMap((set) => [...(set as ReadonlySet<string>)]);
        return await work(
          open.forGrant({
            connectors: [...new Set(connectors)],
            floors,
            waitMs: options.waitMs,
          }),
        );
      } catch (error) {
        throw refusal(error, entries);
      }
    }
    return {
      resolve: (input) => ask((r) => r.resolve(input)),
      resolveStreaming: (input) => ask((r) => r.resolveStreaming(input)),
      list: (input) =>
        ask(async (r) => {
          const { scopes: listed, sources } = await r.list(input);
          return {
            scopes: listed,
            sources: sources.map((source) => notice(source, entries)),
          };
        }),
      history: {
        versions: (input) => ask((r) => r.history.versions(input)),
        lineage: (input) => ask((r) => r.history.lineage(input)),
      },
    };
  }

  let turnsLeft = options.maxConcurrentBodies ?? 2;
  const waiting: (() => void)[] = [];
  return {
    waitMs: options.waitMs,
    forGrant,
    async inTurn(work) {
      if (turnsLeft > 0) turnsLeft--;
      else await new Promise<void>((resolve) => waiting.push(resolve));
      try {
        return await work();
      } finally {
        const next = waiting.shift();
        if (next) next();
        else turnsLeft++;
      }
    },
    async check() {
      try {
        await reader();
        await ownerConnectors();
      } catch (error) {
        throw refusal(error, []);
      }
    },
    async close() {
      closed = true;
      const open = await opening?.catch(() => undefined);
      await open?.close();
    },
  };
}
