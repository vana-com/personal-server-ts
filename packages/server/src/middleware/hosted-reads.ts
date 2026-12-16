import type { Context, MiddlewareHandler } from "hono";
import {
  selectedGrantId,
  type OwnedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/api";
import { parseDataScopeContract } from "@opendatalabs/personal-server-ts-core/contracts";
import {
  GRANT_LIVENESS_TIMEOUT_MS,
  withTimeout,
} from "@opendatalabs/personal-server-ts-core/mcp";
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
  loadScopes: (
    scopes: string[],
    options: { signal: AbortSignal },
  ) => Promise<ScopeLoad[]>;
  /** Answer a data read from what `loads` verified, and nothing else. */
  serveData: (c: Context, loads: readonly ScopeLoad[]) => Promise<Response>;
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

  async function loadOrRefuse(
    { signal }: Request,
    scopes: string[],
  ): Promise<ScopeLoad[]> {
    const loads = await loadScopes(scopes, { signal });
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

  /**
   * The one way out for every data read, with an answer or an error: loading
   * takes time, and another request may learn of a switch meanwhile. `confirm`
   * authorizes the caller again, and its refusal replaces what was made.
   */
  async function release(
    c: Context,
    load: () => Promise<ScopeLoad[]>,
    confirm: () => Promise<unknown>,
  ): Promise<Response> {
    let readsFiles = false;
    const made = await (async () => {
      const loads = await load();
      readsFiles = isUnswitched();
      return deps.serveData(c, loads);
    })().then(
      (response) => ({ response }),
      (error: unknown) => ({ error }),
    );
    try {
      await withTimeout(confirm(), GRANT_LIVENESS_TIMEOUT_MS, "grant check");
      if (readsFiles) assertReadsFiles(accountStorageMode);
    } catch (refusal) {
      if ("response" in made) await made.response.body?.cancel();
      // Anything else failed to look: it says nothing about the access.
      throw refusal instanceof ProtocolError
        ? refusal
        : accessNotConfirmed(refusal);
    }
    if ("error" in made) throw made.error;
    return made.response;
  }

  return async (c, next) => {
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
      const load = async () => {
        if (builder)
          return builder.grantedScopes.length > 0
            ? loadOrRefuse(request, [...builder.grantedScopes])
            : [];
        await refreshAccountMode();
        if (isUnswitched())
          throw new ProtocolError(
            503,
            "DATA_LIST_UNAVAILABLE",
            "This server loads scopes when they are read and cannot list them all.",
          );
        return nothing;
      };
      return release(c, load, async () => {
        const now = await auth.authorizeBuilderList(request, { grantId });
        if (!sameScopes(builder?.grantedScopes, now?.grantedScopes))
          throw accessNotConfirmed();
      });
    }

    const parsed = parseDataScopeContract(decodeScope(dataRead[1]));
    const authorize = () =>
      auth.authorizeBuilderRead({
        request,
        scope: parsed.ok ? parsed.scope : decodeScope(dataRead[1]!),
        grantId,
        metadataOnly: true,
      });
    await authorize();
    const load = async () => {
      if (parsed.ok) return loadOrRefuse(request, [parsed.scope]);
      await refreshAccountMode();
      return nothing;
    };
    return release(c, load, authorize);
  };
}

/** The caller's access changed, or could not be looked up in time. */
function accessNotConfirmed(cause?: unknown): ProtocolError {
  const error = new ProtocolError(
    503,
    "ACCESS_NOT_CONFIRMED",
    "This server could not confirm your access to this data. Try again.",
    { retryable: true },
  );
  error.cause = cause;
  return error;
}

function sameScopes(
  x: readonly string[] | undefined,
  y: readonly string[] | undefined,
): boolean {
  return (
    JSON.stringify(x && [...x].sort()) === JSON.stringify(y && [...y].sort())
  );
}

function decodeScope(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}
