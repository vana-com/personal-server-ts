import {
  createHostedDataReadClient,
  handleMcpProfileRequest,
  isMcpHandshake,
  requestedDataScopes,
  searchScopeLimit,
  type McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  failedLoad,
  type HydrateScopesOptions,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import {
  MCP_SERVER_PARTS,
  type McpExecutionDeps,
  type McpRequestAccess,
} from "../routes/mcp.js";
import { executeMcpRequest, type McpHostParts } from "./execute.js";

/** Loads the old files of scopes, for an account without stream sync. */
export type LoadScopes = (
  scopes: string[],
  options?: HydrateScopesOptions,
) => Promise<ScopeLoad[]>;

export interface HostedMcpExecutorDeps extends Omit<
  McpExecutionDeps,
  "access" | "isSearch"
> {
  /**
   * The mode the reads go by. `loadScopes` may settle it: it is read again
   * after each load.
   */
  accountStorageMode: NonNullable<McpExecutionDeps["accountStorageMode"]>;
  /** Absent: an account that reads files has no data here. */
  loadScopes?: LoadScopes;
}

/**
 * A server with no app around it: every request brings its own grant checks,
 * nothing can be written, and the profile has to be named.
 */
const READS_ONLY: McpHostParts = {
  readClient: createHostedDataReadClient,
  handle(request, { profile, ...options }) {
    if (!profile) throw new Error("A hosted MCP server must name its profile");
    return handleMcpProfileRequest(request, { ...options, profile });
  },
};

/** Loads of files that name an account which reads streams. */
export const nameStreamSync = (loads: readonly ScopeLoad[]): boolean =>
  loads.some(
    (load) =>
      load.state === "failed" && load.reason === "stream_sync_unavailable",
  );

/** The ordinary server keeps its default profile and its own auth and storage. */
export function createHostedMcpExecutor(deps: HostedMcpExecutorDeps) {
  return buildHostedExecutor(deps, MCP_SERVER_PARTS);
}

/** A separate entry lets the bundler discard the full server and its tools. */
export function createPersonMcpExecutor(
  deps: HostedMcpExecutorDeps & {
    profile: NonNullable<HostedMcpExecutorDeps["profile"]>;
  },
) {
  return buildHostedExecutor(deps, READS_ONLY);
}

/**
 * Answers one MCP request on a server that holds nothing in advance: loads
 * what the request names, from streams or from old files, and then answers.
 * `access` replaces the key and the grant checks of the connection.
 */
function buildHostedExecutor(
  deps: HostedMcpExecutorDeps,
  host: McpHostParts,
): (
  request: Request,
  connection: McpConnectionRecord,
  access?: McpRequestAccess,
) => Promise<Response> {
  const { accountStorageMode, streamSyncRead } = deps;
  const onDemand = streamSyncRead?.onDemand;
  const loadScopes: LoadScopes =
    deps.loadScopes ??
    (async (scopes) =>
      scopes.map((scope) => failedLoad(scope, "gateway_unavailable")));

  return async (request, connection, access) => {
    // One deadline for the load and for the reads that follow it.
    const reads = onDemand?.forRequest();
    // `initialize` and `tools/list` need no data and must not fail.
    const message: unknown = await request.clone().json();
    const scopesFor = (granted: typeof connection) =>
      isMcpHandshake(message) ? [] : requestedDataScopes(granted, message);
    const asked = {
      limit: searchScopeLimit(message),
      signal: request.signal,
    };
    // What the request loaded last stays until it is answered.
    let reading = new AbortController();
    const loadFor = async (some: string[]) => {
      reading.abort();
      reading = new AbortController();
      const files =
        some.length > 0
          ? await loadScopes(some, {
              ...asked,
              heldUntil: reading.signal,
              checkWithinMs: reads && reads.deadlineAt - Date.now(),
            })
          : [];
      // Another request may have learned of the switch during the load: then
      // what the files say, also that there is none, is old.
      if (
        !(reads && nameStreamSync(files)) &&
        accountStorageMode.read() !== "switched"
      )
        return files;
      return reads
        ? reads.load(some, asked)
        : some.map((scope) => failedLoad(scope, "stream_sync_unavailable"));
    };
    const scopes = scopesFor(connection);
    try {
      const loads = await loadFor(scopes);
      return await executeMcpRequest(
        request,
        connection,
        {
          ...deps,
          ...(access && { access }),
          isSearch: asked.limit !== undefined,
          ...(reads &&
            streamSyncRead && {
              streamSyncRead: { ...streamSyncRead, onDemand: reads },
            }),
        },
        host,
        loads,
        // Made again, or for fewer grants: the places of a limited search go
        // to the scopes granted now.
        async (granted, again, afresh) => {
          const now = scopesFor(granted);
          const same = now.join("\n") === scopes.join("\n");
          if (same && !(afresh && again)) return loads;
          return again ? again.load(now, asked) : loadFor(now);
        },
      );
    } finally {
      reading.abort();
    }
  };
}
