import type { Context, MiddlewareHandler } from "hono";
import {
  selectedGrantId,
  type OwnedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/api";
import { parseDataScopeContract } from "@opendatalabs/personal-server-ts-core/contracts";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import {
  assertReadsFiles,
  failedLoad,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import type { createServerApiAuth } from "../api-auth.js";

export interface HostedReadsDeps {
  auth: ReturnType<typeof createServerApiAuth>;
  accountStorageMode: OwnedAccountStorageMode;
  /** Establish the account mode as of now. Never rejects. */
  refreshAccountMode: () => Promise<void>;
  /** Load scopes as they are now. Establishes the mode as well. */
  loadScopes: (scopes: string[]) => Promise<ScopeLoad[]>;
  /**
   * Answer a data read from what `loads` verified, and nothing else. A read
   * that loads by itself has what is left of the time since `startedAt`.
   */
  serveData: (
    c: Context,
    loads: readonly ScopeLoad[],
    startedAt: number,
  ) => Promise<Response>;
}

/**
 * Paths that serve no account data, or that authenticate and load by
 * themselves (`/enclave/*`). The start probe polls `/v1/sync/status`, which
 * answers from what the server already knows.
 */
const SELF_CONTAINED_PATHS =
  /^\/(?:health|\.well-known\/.*|auth\/.*|enclave\/.*|v1\/account-mode\/.*|v1\/sync\/status)$/;
const ADDITIONS_PATH = "/v1/data/additions";
const DATA_READ_PATH = /^\/v1\/data(?:\/([^/]+))?(?:\/|$)/;

/**
 * Runs before the routes of a server that keeps no full copy of the account.
 * The caller is authenticated first; only then is the mode checked and the
 * scope loaded, so a stranger cannot make the server work. The route then
 * answers as on any server, and authorizes again.
 *
 * Every path that is not a data read is the owner's.
 */
export function hostedReads(deps: HostedReadsDeps): MiddlewareHandler {
  const { auth, accountStorageMode, refreshAccountMode, loadScopes } = deps;
  const isUnswitched = () => accountStorageMode.read() === "unswitched";
  const nothing = [failedLoad("*", "gateway_unavailable")];

  async function loadOrRefuse(scopes: string[]): Promise<ScopeLoad[]> {
    const loads = await loadScopes(scopes);
    const failed = loads.find((load) => load.state === "failed");
    // In the other modes the route's own refusal says more.
    if (failed?.state === "failed" && isUnswitched())
      throw new ProtocolError(
        503,
        "DATA_LOAD_UNAVAILABLE",
        "This server could not load the latest data. Try again.",
        {
          scope: failed.scope,
          reason: failed.reason,
          retryable: failed.retryable,
        },
      );
    return loads;
  }

  /** Another request may learn of the switch while this one answers. */
  async function serveData(
    c: Context,
    loads: readonly ScopeLoad[],
    startedAt: number,
  ): Promise<Response> {
    const readsFiles = isUnswitched();
    const response = await deps.serveData(c, loads, startedAt);
    if (readsFiles) assertReadsFiles(accountStorageMode);
    return response;
  }

  return async (c, next) => {
    const startedAt = Date.now();
    const { path, method } = c.req;
    const request = c.req.raw;
    const isRead = method === "GET" || method === "HEAD";
    if (SELF_CONTAINED_PATHS.test(path)) return next();
    // This server holds a downloaded copy and no key. A write accepted here
    // would never be uploaded, so none may look done.
    if (!isRead)
      throw new ProtocolError(
        409,
        "READ_ONLY_SERVER",
        "This server is read-only. Make the change from the Vana app.",
      );

    const dataRead = path === ADDITIONS_PATH ? null : DATA_READ_PATH.exec(path);
    if (!dataRead) {
      await auth.authorizeOwner(request);
      await refreshAccountMode();
      const readsFiles = isUnswitched();
      await next();
      if (readsFiles && !isUnswitched()) {
        c.res = undefined;
        assertReadsFiles(accountStorageMode);
      }
      return;
    }

    const grantId = selectedGrantId(request, new URL(request.url));
    if (dataRead[1] === undefined) {
      const builder = await auth.authorizeBuilderList(request, { grantId });
      if (builder) {
        return serveData(
          c,
          builder.grantedScopes.length > 0
            ? await loadOrRefuse([...builder.grantedScopes])
            : [],
          startedAt,
        );
      }
      await refreshAccountMode();
      if (isUnswitched())
        throw new ProtocolError(
          503,
          "DATA_LIST_UNAVAILABLE",
          "This server loads scopes when they are read and cannot list them all.",
        );
      return serveData(c, nothing, startedAt);
    }

    const parsed = parseDataScopeContract(decodeScope(dataRead[1]));
    await auth.authorizeBuilderRead({
      request,
      scope: parsed.ok ? parsed.scope : decodeScope(dataRead[1]),
      grantId,
      metadataOnly: true,
    });
    if (parsed.ok)
      return serveData(c, await loadOrRefuse([parsed.scope]), startedAt);
    await refreshAccountMode();
    return serveData(c, nothing, startedAt);
  };
}

function decodeScope(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}
