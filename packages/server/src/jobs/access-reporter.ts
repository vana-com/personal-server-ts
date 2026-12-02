/**
 * Buffered access-record reporter (enclave profile only).
 *
 * Every MCP read the sandbox PS serves or refuses becomes one access record.
 * The sandbox cannot reach the Gateway itself, so records go to the enclave
 * agent, which signs them with the user's enclave key and relays them:
 *
 *   sandbox PS  --Bearer PS_ACCESS_TOKEN-->  agent  --node bearer-->  Gateway
 *
 * Reporting is best effort by contract: a read is never delayed or failed
 * because its record could not be delivered. Delivery itself is not best
 * effort — a failed batch is retried with backoff, and a batch that is finally
 * given up on is logged as dropped so the gap in the owner's audit trail is
 * visible rather than silent (security #9).
 */

import type {
  PersonalServerReadFulfillment,
  PersonalServerReadFulfillmentReporter,
} from "@opendatalabs/personal-server-ts-core/api";

const ACCESS_RECORDS_PATH = "/agent/v1/access-records";
const ACTION_READ = "read";
const POST = "POST";
const JSON_CONTENT_TYPE = "application/json";

/** One request carries at most this many records; the agent enforces it too. */
const MAX_BATCH_RECORDS = 50;
/** A partial batch waits at most this long before it is sent. */
const FLUSH_INTERVAL_MS = 5_000;
/** Backstop for an unreachable agent: drop oldest rather than grow forever. */
const MAX_QUEUED_RECORDS = 500;
const REQUEST_TIMEOUT_MS = 10_000;
const HTTP_BAD_REQUEST = 400;
const HTTP_TOO_MANY_REQUESTS = 429;
const HTTP_SERVER_ERROR = 500;

/** Delivery attempts per batch before it is given up on and logged. */
const MAX_SEND_ATTEMPTS = 3;
/** Backoff between attempts: 500 ms, then 1 s. */
const RETRY_BASE_DELAY_MS = 500;

/** Log line a dropped batch always emits; the audit gap is a metric, not noise. */
export const ACCESS_RECORDS_DROPPED = "Access records dropped";

export interface AccessReporterLogger {
  warn(payload: Record<string, unknown>, message: string): void;
}

export interface AccessReporterOptions {
  agentEndpoint: string;
  accessToken: string;
  chainId: number;
  logger?: AccessReporterLogger;
  fetch?: typeof fetch;
}

export interface AccessReporter extends PersonalServerReadFulfillmentReporter {
  /** Sends everything buffered. Resolves even when delivery failed. */
  flush(): Promise<void>;
  /** Stops the timer and flushes; call on shutdown. */
  stop(): Promise<void>;
}

/** Wire shape of one record. The agent adds userPsId, epoch, nodeId, signature. */
interface AccessRecordPayload {
  action: typeof ACTION_READ;
  chainId: number;
  denyReason?: string;
  grantId: string;
  granteeAddress: string;
  logId: string;
  occurredAt: string;
  outcome: PersonalServerReadFulfillment["outcome"];
  scope: string;
  source: PersonalServerReadFulfillment["source"];
  tool?: string;
}

/** Why a batch did not land, and what the responder said about it. */
interface SendFailure {
  reason: string;
  /** A refusal of these records rather than a blip: retrying changes nothing. */
  permanent: boolean;
  /** Error code from the refusal body, when it carried one. */
  code?: string;
  /** Positions in the batch the responder objected to, when it named them. */
  rejected?: readonly number[];
}

export function createAccessReporter(
  options: AccessReporterOptions,
): AccessReporter {
  const requestFetch = options.fetch ?? fetch;
  const endpoint = `${options.agentEndpoint.replace(/\/$/, "")}${ACCESS_RECORDS_PATH}`;
  const logger = options.logger ?? consoleAccessReporterLogger;
  const queue: AccessRecordPayload[] = [];
  let timer: ReturnType<typeof setTimeout> | undefined;
  let sending: Promise<void> | undefined;
  // Shutdown must not wait out the backoff; a stopping reporter sends once.
  let stopping = false;
  let wakeBackoff: (() => void) | undefined;
  // Every record this reporter never delivered, across both drop paths.
  let dropped = 0;

  function enqueue(event: PersonalServerReadFulfillment): void {
    queue.push(toPayload(options.chainId, event));

    if (queue.length > MAX_QUEUED_RECORDS) {
      const overflow = queue.splice(0, queue.length - MAX_QUEUED_RECORDS);
      drop(overflow, { reason: "queue_full" });
    }

    // The active drain will take new records as soon as its current send settles.
    if (sending) return;

    if (queue.length >= MAX_BATCH_RECORDS) {
      void flush();
      return;
    }

    startTimer();
  }

  function startTimer(): void {
    if (timer) return;
    timer = setTimeout(() => {
      timer = undefined;
      void flush();
    }, FLUSH_INTERVAL_MS);
    timer.unref?.();
  }

  function clearFlushTimer(): void {
    if (!timer) return;
    clearTimeout(timer);
    timer = undefined;
  }

  // One shared drain: notifications and repeated flushes do not queue promises
  // behind a slow delivery. The drain also sees records added while it sends.
  function flush(): Promise<void> {
    clearFlushTimer();
    if (sending) return sending;
    sending = Promise.resolve().then(async () => {
      try {
        while (queue.length > 0) {
          const batch = queue.splice(0, MAX_BATCH_RECORDS);
          await send(batch);
        }
      } finally {
        sending = undefined;
      }
    });
    return sending;
  }

  /**
   * Deliver one batch, retrying a transient failure with backoff.
   *
   *   attempt 1 --fail--> 500 ms --> attempt 2 --fail--> 1 s --> attempt 3
   *
   * A 4xx other than a rate limit is the agent refusing these records, so it is not
   * retried. Whatever is finally undelivered goes through `drop`, which is the
   * one place an audit gap becomes visible.
   */
  async function send(records: AccessRecordPayload[]): Promise<void> {
    for (let attempt = 1; attempt <= MAX_SEND_ATTEMPTS; attempt += 1) {
      const outcome = await attemptSend(records);
      if (outcome === null) return;

      // A 400 that names the records it objects to indicts those records, not
      // the batch: the rest still describe reads the owner is owed.
      if (outcome.rejected) {
        await sendWithoutRejected(records, outcome);
        return;
      }

      const lastChance = attempt === MAX_SEND_ATTEMPTS || stopping;
      if (outcome.permanent || lastChance) {
        drop(records, { ...detailOf(outcome), attempts: attempt });
        return;
      }

      await delay(RETRY_BASE_DELAY_MS * 2 ** (attempt - 1));
      if (stopping) {
        drop(records, { ...detailOf(outcome), attempts: attempt });
        return;
      }
    }
  }

  /**
   * Drop only the records the responder named and resend the remainder once.
   *
   *   [a bad b] --400 index 1--> drop [bad] --resend--> [a b]
   *
   * One attempt, not the full backoff ladder: the batch has already cost a
   * round trip, and a second refusal means the remainder is no better.
   */
  async function sendWithoutRejected(
    records: AccessRecordPayload[],
    failure: SendFailure,
  ): Promise<void> {
    const rejected = new Set(failure.rejected);
    drop(
      records.filter((_, index) => rejected.has(index)),
      { ...detailOf(failure), attempts: 1 },
    );

    const remainder = records.filter((_, index) => !rejected.has(index));
    if (remainder.length === 0) return;

    const outcome = await attemptSend(remainder);
    if (outcome === null) return;

    drop(remainder, { ...detailOf(outcome), attempts: 1 });
  }

  /** null when the batch landed; otherwise why it did not. */
  async function attemptSend(
    records: AccessRecordPayload[],
  ): Promise<SendFailure | null> {
    try {
      const response = await requestFetch(endpoint, {
        method: POST,
        headers: {
          Authorization: `Bearer ${options.accessToken}`,
          "Content-Type": JSON_CONTENT_TYPE,
        },
        body: JSON.stringify({ records }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (response.ok) return null;

      return {
        reason: `refused_${response.status}`,
        permanent:
          response.status >= HTTP_BAD_REQUEST &&
          response.status < HTTP_SERVER_ERROR &&
          response.status !== HTTP_TOO_MANY_REQUESTS,
        ...(await readRefusal(response, records.length)),
      };
    } catch (err) {
      return {
        reason: err instanceof Error ? err.message : String(err),
        permanent: false,
      };
    }
  }

  /**
   * What a dropped batch is logged with. `rejected` positions are meaningless
   * once the records they point at are gone, so they stay out of the line.
   */
  function detailOf(failure: SendFailure): {
    reason: string;
    code?: string;
  } {
    return {
      reason: failure.reason,
      ...(failure.code === undefined ? {} : { code: failure.code }),
    };
  }

  /**
   * Records that will never reach the Gateway. Reads were already served, so
   * this is the audit trail's gap: it is counted and logged under one stable
   * message, never swallowed.
   */
  function drop(
    records: AccessRecordPayload[],
    detail: { reason: string; attempts?: number },
  ): void {
    dropped += records.length;
    const payload = { count: records.length, droppedTotal: dropped, ...detail };
    try {
      logger.warn(payload, ACCESS_RECORDS_DROPPED);
    } catch {
      // An unavailable warning sink must not poison the delivery queue.
      if (logger !== consoleAccessReporterLogger) {
        try {
          consoleAccessReporterLogger.warn(payload, ACCESS_RECORDS_DROPPED);
        } catch {
          // Count the drop even if neither sink can report it.
        }
      }
    }
  }

  function delay(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const wake = () => {
        clearTimeout(handle);
        wakeBackoff = undefined;
        resolve();
      };
      const handle = setTimeout(wake, ms);
      wakeBackoff = wake;
      handle.unref?.();
    });
  }

  return {
    async report(event): Promise<void> {
      enqueue(event);
    },
    async reportDenied(event): Promise<void> {
      enqueue(event);
    },
    flush,
    async stop(): Promise<void> {
      stopping = true;
      wakeBackoff?.();
      clearFlushTimer();
      await flush();
    },
  };
}

/**
 * What a refusal body says: the error code, and — on a 400 — which records it
 * objects to. Anything unparseable leaves both unset, so a bodyless refusal
 * behaves exactly as it did before.
 */
async function readRefusal(
  response: Response,
  batchSize: number,
): Promise<{ code?: string; rejected?: readonly number[] }> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return {};
  }
  if (typeof body !== "object" || body === null) return {};

  const refusal = body as Record<string, unknown>;
  const code = refusal["code"];
  const rejected =
    response.status === HTTP_BAD_REQUEST
      ? rejectedIndices(refusal, batchSize)
      : undefined;

  return {
    ...(typeof code === "string" ? { code } : {}),
    ...(rejected === undefined ? {} : { rejected }),
  };
}

/**
 * Positions the responder objected to, in either shape it may use:
 *
 *   { rejected: [{ index: 1, code }, ...] }   per-record report
 *   { error, index: 1 }                       single offending record
 *
 * Out-of-range or absent indices yield undefined, which keeps the caller on
 * the whole-batch path rather than dropping records nobody named.
 */
function rejectedIndices(
  refusal: Record<string, unknown>,
  batchSize: number,
): readonly number[] | undefined {
  const entries = Array.isArray(refusal["rejected"])
    ? refusal["rejected"]
    : [refusal];

  const indices = new Set<number>();
  for (const entry of entries) {
    if (typeof entry !== "object" || entry === null) continue;

    const index = (entry as Record<string, unknown>)["index"];
    if (isBatchIndex(index, batchSize)) indices.add(index);
  }

  return indices.size > 0 ? [...indices] : undefined;
}

function isBatchIndex(value: unknown, batchSize: number): value is number {
  return (
    Number.isInteger(value) &&
    (value as number) >= 0 &&
    (value as number) < batchSize
  );
}

function toPayload(
  chainId: number,
  event: PersonalServerReadFulfillment,
): AccessRecordPayload {
  return {
    action: ACTION_READ,
    chainId,
    ...(event.denyReason === undefined ? {} : { denyReason: event.denyReason }),
    grantId: event.grantId,
    granteeAddress: event.builder,
    logId: event.logId,
    occurredAt: event.servedAt,
    outcome: event.outcome,
    scope: event.scope,
    source: event.source,
    ...(event.tool === undefined ? {} : { tool: event.tool }),
  };
}

const consoleAccessReporterLogger: AccessReporterLogger = {
  warn(payload, message) {
    console.warn(message, payload);
  },
};
