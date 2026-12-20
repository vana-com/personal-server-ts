import type { Logger } from "../../logger/index.js";
import { raceAbort, type StorageReadAuthorizer } from "./vana-audience.js";

/** Longest a read waits for its claim before it goes without one. */
const READ_SIGNING_TIMEOUT_MS = 5_000;
/** At most one warning per failure kind in this window. */
const WARNING_INTERVAL_MS = 5 * 60_000;
const MAX_WARNING_REASONS = 32;

export type ReadClaim = (request: {
  method: "GET" | "HEAD";
  url: string;
  signal?: AbortSignal;
}) => Promise<string | undefined>;

/**
 * A read that was not signed, so nothing was sent. It carries no HTTP status
 * of its own: storage did not answer, and a signer's 404 must never be read as
 * a missing blob. The signer's failure is the `cause`, which decides whether a
 * retry may help.
 */
export class StorageReadNotSignedError extends Error {
  override readonly name = "StorageReadNotSignedError";
  constructor(cause: unknown) {
    super("The storage read was not signed, so it was not sent", { cause });
  }
}

/**
 * The claim for a read that storage served unsigned before read auth: a
 * signing failure (refusal, error, timeout) leaves the read unsigned, as it
 * was, and storage answers 401 itself when it enforces. Only the caller's
 * cancellation rejects, and then nothing is sent. The claim is settled before
 * the request leaves, so a late signature can never ride on an unsigned read.
 *
 * With `failClosed` a signing failure rejects with `StorageReadNotSignedError`
 * instead, and so does an empty claim: no read ever leaves without one.
 */
export function readClaims(input: {
  authorize: StorageReadAuthorizer | undefined;
  logger?: Pick<Logger, "warn">;
  timeoutMs?: number;
  failClosed?: boolean;
}): ReadClaim {
  const { authorize, failClosed = false } = input;
  if (!authorize)
    return async ({ signal }) => {
      signal?.throwIfAborted();
      if (failClosed)
        throw new StorageReadNotSignedError(new Error("There is no signer"));
      return undefined;
    };
  const logger = input.logger ?? console;
  const warned = new Map<string, { at: number; suppressed: number }>();
  function warn(error: unknown) {
    const reason = failureKind(error);
    const now = Date.now();
    const last = warned.get(reason);
    if (last && now - last.at < WARNING_INTERVAL_MS) {
      last.suppressed++;
      return;
    }
    if (!last && warned.size >= MAX_WARNING_REASONS) {
      const oldest = warned.keys().next().value;
      if (oldest !== undefined) warned.delete(oldest);
    }
    warned.set(reason, { at: now, suppressed: 0 });
    logger.warn(
      {
        reason,
        message:
          error instanceof Error ? error.message.slice(0, 200) : undefined,
        suppressedSinceLastWarning: last?.suppressed ?? 0,
      },
      failClosed
        ? "Storage read signing failed; the read was not sent"
        : "Storage read signing failed; reading without authorization",
    );
  }
  return async ({ method, url, signal }) => {
    signal?.throwIfAborted();
    const timeout = new AbortController();
    const timer = setTimeout(
      () =>
        timeout.abort(
          new DOMException("Storage read signing timed out", "TimeoutError"),
        ),
      input.timeoutMs ?? READ_SIGNING_TIMEOUT_MS,
    );
    const stop = signal
      ? AbortSignal.any([signal, timeout.signal])
      : timeout.signal;
    try {
      const claim = await raceAbort(
        authorize({ method, url, signal: stop }),
        stop,
      );
      // The type promises text; a caller's own authorizer may not keep to it.
      if (failClosed && (typeof claim !== "string" || claim.trim() === ""))
        throw new Error("The signer gave no claim");
      return claim;
    } catch (error) {
      if (signal?.aborted) throw signal.reason;
      warn(error);
      if (failClosed) throw new StorageReadNotSignedError(error);
      return undefined;
    } finally {
      clearTimeout(timer);
    }
  };
}

/**
 * What a signing failure is suppressed by: the error's name plus its HTTP
 * status when it has one. Bounded, unlike the message text, which can carry a
 * URL or a server's words and would give every failure its own warning.
 */
function failureKind(error: unknown): string {
  if (!(error instanceof Error)) return "unknown";
  const status = (error as { status?: unknown }).status;
  const name = error.name.slice(0, 64);
  return typeof status === "number" ? `${name} ${status}` : name;
}
