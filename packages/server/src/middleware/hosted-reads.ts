import type { Context, MiddlewareHandler } from "hono";
import {
  selectedGrantId,
  type HeldReadRecords,
  type OwnedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/api";
import { parseDataScopeContract } from "@opendatalabs/personal-server-ts-core/contracts";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import {
  GRANT_LIVENESS_TIMEOUT_MS,
  withTimeout,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  assertReadsFiles,
  failedLoad,
  scopeLoadMessage,
  type ScopeLoad,
} from "@opendatalabs/personal-server-ts-core/sync";
import { accessNotConfirmed, lookUpAccess } from "../access-lookups.js";
import type { createServerApiAuth } from "../api-auth.js";

export interface HostedReadsDeps {
  auth: ReturnType<typeof createServerApiAuth>;
  accountStorageMode: OwnedAccountStorageMode;
  /** Establish the account mode as of now. Never rejects. */
  refreshAccountMode: () => Promise<void>;
  /** When a data read that began at `startedAt` must end. Absent: no limit. */
  deadlineOf?: (startedAt: number) => number | undefined;
  /**
   * Load scopes as they are now. Establishes the mode as well. `heldUntil`
   * aborts once the answer is made, and its files are needed until then.
   */
  loadScopes: (
    scopes: string[],
    options: { signal: AbortSignal; startedAt: number; heldUntil: AbortSignal },
  ) => Promise<ScopeLoad[]>;
  /**
   * Answer a data read from what `loads` verified, and nothing else. A read
   * that loads by itself has what is left of the time since `startedAt`.
   */
  serveData: (
    c: Context,
    loads: readonly ScopeLoad[],
    startedAt: number,
  ) => Promise<HostedDataAnswer>;
}

export interface HostedDataAnswer {
  readonly response: Response;
  /** Has nothing newer been seen of the sources it was made from? */
  isNewest(): boolean;
  /** Take its access records, for a write once the answer is released. */
  takeRecords(): HeldReadRecords;
  /** When the time is over in which a stream read may be made again. */
  readonly againUntil?: number;
}

/** How often an answer is made while its grant or sources keep changing. */
const ANSWER_ATTEMPTS = 3;
/** The time a remade answer must have left, so that it ends no later. */
const AGAIN_MIN_MS = 5_000;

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

  /** The mode as of now, or a retryable refusal at the read's deadline. */
  async function checkMode(startedAt: number): Promise<void> {
    const until = deps.deadlineOf?.(startedAt);
    if (until === undefined) return refreshAccountMode();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const isChecked = await Promise.race([
        refreshAccountMode().then(() => true),
        new Promise<false>((resolve) => {
          timer = setTimeout(resolve, Math.max(0, until - Date.now()), false);
        }),
      ]);
      // An older check does not say how the account is read now.
      if (!isChecked) assertReadsFiles({ read: () => "unknown" });
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Nothing tells this server of a switch, so what was made from old files
   * leaves only once the Gateway says, within the limit of an access lookup,
   * that the account still reads them.
   */
  async function confirmReadsFiles(): Promise<void> {
    await withTimeout(
      refreshAccountMode(),
      GRANT_LIVENESS_TIMEOUT_MS,
      "account mode check",
    ).catch((cause: unknown) => {
      const error = new ProtocolError(
        503,
        "ACCOUNT_MODE_UNKNOWN",
        "The account's storage mode is not known yet. Try again shortly.",
        { retryable: true },
      );
      error.cause = cause;
      throw error;
    });
    assertReadsFiles(accountStorageMode);
  }

  async function loadOrRefuse(
    { signal }: Request,
    scopes: string[],
    startedAt: number,
    heldUntil: AbortSignal,
  ): Promise<ScopeLoad[]> {
    const loads = await loadScopes(scopes, { signal, startedAt, heldUntil });
    const failed = loads.find((load) => load.state === "failed");
    // In the other modes the route's own refusal says more.
    if (failed?.state === "failed" && isUnswitched())
      throw new ProtocolError(
        503,
        "DATA_LOAD_UNAVAILABLE",
        failed.retryable
          ? "This server could not load the latest data. Try again."
          : scopeLoadMessage(failed),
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
   * takes time, and meanwhile the grant can change, and another request can
   * learn of a switch or of newer data. Just before an answer leaves, the
   * caller is authorized again, and a refusal replaces what was made. A stream
   * read that is no longer true is made again, within the time it has, and is
   * refused if it stops being true while its records are written.
   */
  async function release<A>(
    c: Context,
    startedAt: number,
    authorize: () => Promise<A>,
    load: (access: A) => Promise<ScopeLoad[]>,
    isSame: (before: A, now: A) => boolean,
  ): Promise<Response> {
    let access = await lookUpAccess(authorize);
    let loads: ScopeLoad[] | undefined;
    for (let attempt = 1; ; attempt += 1) {
      let readsFiles = false;
      let answer: HostedDataAnswer | undefined;
      let failure: unknown;
      try {
        loads ??= await load(access);
        // An answer that touched no file holds in either mode.
        readsFiles =
          isUnswitched() && loads.some((load) => load.state !== "failed");
        answer = await deps.serveData(c, loads, startedAt);
      } catch (error) {
        failure = error;
      }
      const records = answer?.takeRecords();
      try {
        const [now] = await Promise.all([
          lookUpAccess(authorize),
          readsFiles && confirmReadsFiles(),
        ]);
        const isNewest = () => answer?.isNewest() ?? true;
        if (isSame(access, now) && isNewest()) {
          if (!answer) throw failure;
          // The data may change while its records are written: what leaves
          // must still be true after. Known limit: a refusal here keeps them.
          await records!.write();
          if (readsFiles) assertReadsFiles(accountStorageMode);
          if (!isNewest()) throw changedMeanwhile();
          records!.report();
          return answer.response;
        }
        const until = readsFiles ? undefined : answer?.againUntil;
        if (
          attempt === ANSWER_ATTEMPTS ||
          !(until && Date.now() < until - AGAIN_MIN_MS)
        )
          throw isSame(access, now) ? changedMeanwhile() : accessNotConfirmed();
        access = now;
        await answer!.response.body?.cancel();
      } catch (refusal) {
        await answer?.response.body?.cancel();
        throw refusal;
      }
    }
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
      if (readsFiles)
        await confirmReadsFiles().catch((refusal: unknown) => {
          c.res = undefined;
          throw refusal;
        });
      return;
    }

    const grantId = selectedGrantId(request, new URL(request.url));
    const reading = new AbortController();
    const done = () => reading.abort();
    const load = (scopes: string[]) =>
      loadOrRefuse(request, scopes, startedAt, reading.signal);
    if (dataRead[1] === undefined)
      return release(
        c,
        startedAt,
        () => auth.authorizeBuilderList(request, { grantId }),
        async (builder) => {
          if (builder)
            return builder.grantedScopes.length > 0
              ? load([...builder.grantedScopes])
              : [];
          await checkMode(startedAt);
          if (isUnswitched())
            throw new ProtocolError(
              503,
              "DATA_LIST_UNAVAILABLE",
              "This server loads scopes when they are read and cannot list them all.",
            );
          return nothing;
        },
        (before, now) => sameScopes(before?.grantedScopes, now?.grantedScopes),
      ).finally(done);

    const parsed = parseDataScopeContract(decodeScope(dataRead[1]));
    return release(
      c,
      startedAt,
      () =>
        auth.authorizeBuilderRead({
          request,
          scope: parsed.ok ? parsed.scope : decodeScope(dataRead[1]!),
          grantId,
          metadataOnly: true,
        }),
      async () => {
        if (parsed.ok) return load([parsed.scope]);
        await checkMode(startedAt);
        return nothing;
      },
      // Its grant still covers the scope, or it would have been refused.
      () => true,
    ).finally(done);
  };
}

function changedMeanwhile(): ProtocolError {
  return new ProtocolError(
    503,
    "READ_CHANGED",
    "The data changed while it was read. Try again.",
    { retryable: true },
  );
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
