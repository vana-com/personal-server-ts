import {
  gatewayGrantLiveness,
  type GatewayGrantResponse,
} from "@opendatalabs/personal-server-ts-core/grants";
import {
  holdReadRecords,
  type OnDemandStreamReads,
  type PersonalServerApiAuthPort,
  type PersonalServerDataApiDeps,
} from "@opendatalabs/personal-server-ts-core/api";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { ServerAccount } from "@opendatalabs/personal-server-ts-core/keys";
import {
  createFileSearchCheck,
  type FileSearchCheck,
  type createMcpDataReadClient,
  liveMcpGrants,
  loadMcpGranteeAccount,
  lookUpLiveMcpGrants,
  withScopeLoads,
  type HandleMcpRequestOptions,
  type McpConnectionRecord,
  type McpDataWriteClient,
} from "@opendatalabs/personal-server-ts-core/mcp";
import type { DataStoragePort } from "@opendatalabs/personal-server-ts-core/ports";
import {
  assertReadsFiles,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import type { McpExecutionDeps } from "../routes/mcp.js";

export function resolveOrigin(origin: string | (() => string)): string {
  return typeof origin === "function" ? origin() : origin;
}

/**
 * A switched request must never accidentally answer from the old store.
 * Every operation fails loudly, including optional reads that callers might
 * otherwise treat as a missing entry or an empty listing.
 */
function sealedMcpLegacyStorage(mode: "switched" | "unknown"): DataStoragePort {
  return new Proxy({} as DataStoragePort, {
    get() {
      return () => {
        throw mode === "unknown"
          ? new ProtocolError(
              503,
              "ACCOUNT_MODE_UNKNOWN",
              "The account's storage mode is not known yet. Try again shortly.",
            )
          : new ProtocolError(
              503,
              "STREAM_SYNC_LEGACY_STORAGE",
              "Legacy storage is sealed for a switched account.",
            );
      };
    },
  });
}

/**
 * What a server adds that has an app around it: its own grant checks, its
 * files on disk and memory writes. Given as a value, so a program that only
 * reads for another process is built without them.
 */
export interface McpHostParts {
  readClient: typeof createMcpDataReadClient;
  /** Answers the message, with the tools of the profile in `options`. */
  handle(request: Request, options: HandleMcpRequestOptions): Promise<Response>;
  /** The old files, for a request with no `dataStorage`. */
  storage?(deps: McpExecutionDeps): DataStoragePort | undefined;
  /** The grant checks of a request that does not bring its own. */
  auth?(
    deps: McpExecutionDeps,
    dataStorage: DataStoragePort | undefined,
  ): PersonalServerApiAuthPort;
  /** `loads`: see `executeMcpRequest`. */
  writeClient?(
    deps: McpExecutionDeps,
    granteeAccount: ServerAccount,
    dataApiDeps: PersonalServerDataApiDeps,
    loads: readonly ScopeLoad[] | undefined,
  ): McpDataWriteClient | undefined;
}

export function buildDataApiDeps(
  deps: McpExecutionDeps,
  host: McpHostParts,
  loads?: readonly ScopeLoad[],
): PersonalServerDataApiDeps {
  // Pin the account's answer before constructing either path. A reader being
  // wired is a runtime capability, not permission to use it.
  const mode = deps.accountStorageMode?.read() ?? "unknown";
  const switched = mode === "switched";
  const dataStorage =
    mode !== "unswitched"
      ? sealedMcpLegacyStorage(mode)
      : ((loads && deps.loadedStorage?.(loads)) ??
        deps.dataStorage ??
        host.storage?.(deps));
  if (!dataStorage) {
    throw new Error(
      "mcpRoutes requires either `dataStorage` or `{ indexManager, hierarchyOptions }` to build the read path",
    );
  }

  const auth =
    deps.access?.auth ??
    host.auth?.(deps, mode === "unswitched" ? dataStorage : undefined);
  if (!auth) {
    throw new Error("An MCP request needs its own grant checks here");
  }

  return {
    storage: dataStorage,
    streamSyncRead: switched ? deps.streamSyncRead : undefined,
    history: switched ? deps.history : undefined,
    accountStorageMode: {
      owner: deps.accountStorageMode?.owner ?? deps.serverOwner ?? "",
      read: () => mode,
    },
    auth,
    scopeDeletions: deps.scopeDeletions,
    serverOwner: deps.serverOwner,
    accessLogWriter: deps.accessLogWriter,
    readFulfillmentReporter: deps.readFulfillmentReporter,
    runtimeAvailability: deps.runtimeAvailability,
    logger: deps.logger,
  };
}

/**
 * Shared engine for ordinary MCP connections, authenticated TEE dispatch and
 * the hosted program of one person.
 * `loads` is what an always-on server just loaded for this request: a scope
 * that could not be loaded is named, and nothing can be written. `loadsFor`
 * gives the loads of an answer made for `granted`, which may be fewer than the
 * stored grants `loads` was chosen by, or of one made `afresh`, through the
 * stream reads of that answer.
 */
export function executeMcpRequest(
  request: Request,
  connection: McpConnectionRecord,
  deps: McpExecutionDeps,
  host: McpHostParts,
  loads?: readonly ScopeLoad[],
  loadsFor?: (
    granted: McpConnectionRecord,
    reads: OnDemandStreamReads | undefined,
    afresh: boolean,
  ) => Promise<readonly ScopeLoad[]>,
): Promise<Response> {
  const granteeAccount =
    deps.access?.granteeAccount ??
    loadMcpGranteeAccount({
      address: connection.granteeAddress,
      publicKey: connection.granteePublicKey,
      encryptedPrivateKey: connection.encryptedGranteePrivateKey,
    });
  const dataApiDeps = buildDataApiDeps(deps, host, loads);
  let chosen = { loads, dataApiDeps };
  /** The last grants the Gateway showed, to see them expire without asking. */
  const shown = new Map<string, GatewayGrantResponse>();
  const isLive = (grant: GatewayGrantResponse) =>
    gatewayGrantLiveness(grant, Date.now()).status === "live";
  const readClientOver = (
    over: Partial<PersonalServerDataApiDeps> = {},
    fileSearch?: FileSearchCheck,
  ) =>
    host.readClient({
      fileSearch,
      serverOrigin: resolveOrigin(deps.serverOrigin),
      granteeAccount,
      dataApiDeps: { ...chosen.dataApiDeps, ...over },
    });
  // Only a switched account reads streams; see `buildDataApiDeps`.
  const { streamSyncRead } = dataApiDeps;
  const loaded = streamSyncRead?.onDemand?.forRequest();
  return host.handle(request, {
    ...(deps.profile && { profile: deps.profile }),
    connection,
    readClient: readClientOver(),
    writeClient: host.writeClient?.(deps, granteeAccount, dataApiDeps, loads),
    activityRecorder: deps.activityRecorder,
    verifyGrantsLive: () =>
      loads
        ? lookUpLiveMcpGrants(connection, {
            async getGrant(id) {
              const grant = await deps.gateway.getGrant(id);
              if (grant && isLive(grant)) shown.set(id, grant);
              else shown.delete(id);
              return grant;
            },
          })
        : liveMcpGrants(connection, deps.gateway),
    hosted: loads && {
      beforeReleaseChecks: deps.access?.beforeReleaseChecks,
      async openAnswer(granted, afresh) {
        const reads = loaded?.forAnswer({ afresh });
        const now = loadsFor ? await loadsFor(granted, reads, afresh) : loads;
        if (now !== chosen.loads)
          chosen = {
            loads: now,
            dataApiDeps: buildDataApiDeps(deps, host, now),
          };
        const { take, ...records } = holdReadRecords(chosen.dataApiDeps);
        const mode = deps.accountStorageMode;
        // Set once per request; another request may learn of a switch since.
        const readsFiles =
          dataApiDeps.accountStorageMode?.read() === "unswitched";
        // An answer that touched no file holds in either mode.
        const touchedFiles =
          readsFiles && now.some((load) => load.state !== "failed");
        const { refreshAccountMode } = deps;
        const fileSearch =
          deps.isSearch && touchedFiles && refreshAccountMode
            ? createFileSearchCheck(request.signal)
            : undefined;
        // Its many log entries are written as it reads, so that nothing slow
        // is left to do after the last check. Reports wait for the release.
        if (fileSearch)
          records.accessLogWriter = chosen.dataApiDeps.accessLogWriter;
        return {
          fileSearch,
          readClient: withScopeLoads(
            readClientOver(
              {
                ...records,
                ...(streamSyncRead &&
                  reads && {
                    streamSyncRead: { ...streamSyncRead, onDemand: reads },
                  }),
              },
              fileSearch,
            ),
            now,
            reads &&
              ((scope) => reads.load([scope], { signal: request.signal })),
          ),
          ...(reads && {
            isNewest: reads.isNewest,
            outdated: {
              catchUp: reads.catchUp,
              isStillHeld: reads.isStillHeld,
            },
          }),
          assertCurrent() {
            request.signal.throwIfAborted();
            if (mode && readsFiles) assertReadsFiles(mode);
            // The release loop handles removed grants. Those still shown
            // can expire during the other checks or the access log write.
            for (const { grantId } of granted.grants) {
              const grant = shown.get(grantId);
              if (grant && !isLive(grant))
                throw new Error("A grant of this answer has expired");
            }
          },
          // Nothing tells this server of a switch, so an answer from old files
          // waits for the Gateway to say the account still reads them.
          ...(mode &&
            touchedFiles &&
            refreshAccountMode && {
              async confirmCurrent() {
                await refreshAccountMode();
                assertReadsFiles(mode);
              },
            }),
          takeRecords: take,
        };
      },
    },
    // Denied tool calls are recorded by the wrapper, not the read path.
    reporterDeps: {
      readFulfillmentReporter: deps.readFulfillmentReporter,
      logger: deps.logger,
    },
  });
}
