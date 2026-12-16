import type { MiddlewareHandler } from "hono";
import {
  selectedGrantId,
  type OwnedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/api";
import { parseDataScopeContract } from "@opendatalabs/personal-server-ts-core/contracts";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { ScopeLoad } from "@opendatalabs/personal-server-ts-core/sync";
import type { createServerApiAuth } from "../api-auth.js";

export interface HostedReadsDeps {
  auth: ReturnType<typeof createServerApiAuth>;
  accountStorageMode: OwnedAccountStorageMode;
  /** Establish the account mode as of now. Never rejects. */
  refreshAccountMode: () => Promise<void>;
  /** Load scopes as they are now. Establishes the mode as well. */
  loadScopes: (scopes: string[]) => Promise<ScopeLoad[]>;
}

/**
 * Paths that serve no account data, or that authenticate and load by
 * themselves (`/enclave/*`). The start probe polls `/v1/sync/status`, which
 * answers from what the server already knows.
 */
const SELF_CONTAINED_PATHS =
  /^\/(?:health|\.well-known\/.*|auth\/.*|enclave\/.*|v1\/account-mode\/.*|v1\/sync\/status)$/;
const LEGACY_WRITE_PATHS =
  /^\/v1\/(?:data|import|derivatives|owner\/connectors)(?:\/|$)/;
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

  async function loadOrRefuse(scopes: string[]): Promise<void> {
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
  }

  return async (c, next) => {
    const { path, method } = c.req;
    const request = c.req.raw;
    const isRead = method === "GET" || method === "HEAD";
    // This server only holds a downloaded copy. A write accepted here would
    // never be uploaded, so an unswitched account must not make it "done".
    // An addition is uploaded by the request that makes it.
    if (!isRead && path !== ADDITIONS_PATH && LEGACY_WRITE_PATHS.test(path))
      throw new ProtocolError(
        409,
        "READ_ONLY_SERVER",
        "This server is read-only. Make the change from the Vana app.",
      );
    if (SELF_CONTAINED_PATHS.test(path)) return next();

    const dataRead =
      isRead && path !== ADDITIONS_PATH ? DATA_READ_PATH.exec(path) : null;
    if (!dataRead) {
      await auth.authorizeOwner(request);
      await refreshAccountMode();
      return next();
    }

    const grantId = selectedGrantId(request, new URL(request.url));
    if (dataRead[1] === undefined) {
      const builder = await auth.authorizeBuilderList(request, { grantId });
      if (builder) {
        if (builder.grantedScopes.length > 0)
          await loadOrRefuse([...builder.grantedScopes]);
        return next();
      }
      await refreshAccountMode();
      if (isUnswitched())
        throw new ProtocolError(
          503,
          "DATA_LIST_UNAVAILABLE",
          "This server loads scopes when they are read and cannot list them all.",
        );
      return next();
    }

    const parsed = parseDataScopeContract(decodeScope(dataRead[1]));
    await auth.authorizeBuilderRead({
      request,
      scope: parsed.ok ? parsed.scope : decodeScope(dataRead[1]),
      grantId,
      metadataOnly: true,
    });
    if (parsed.ok) await loadOrRefuse([parsed.scope]);
    else await refreshAccountMode();
    return next();
  };
}

function decodeScope(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}
