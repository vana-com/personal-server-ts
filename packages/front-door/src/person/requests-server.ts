/** The person's side of the requests socket: MCP and shutdown over HTTP/2. */
import http2, {
  type IncomingHttpHeaders,
  type ServerHttp2Stream,
} from "node:http2";
import type { Duplex } from "node:stream";
import {
  ACTIVITY_HEADER,
  DEADLINE_HEADER,
  PERSON_DRAIN_PATH,
  PERSON_MCP_PATH,
  REQUEST_ID_HEADER,
  type PersonMcpRequest,
} from "../contracts/index.js";
import type { LiveRequest, LiveRequests } from "./live-requests.js";
import type { Log } from "./log.js";
import type { PersonAnswer } from "./person-server.js";

/** The front door takes 256 KB of an app, and adds the grants. */
const MAX_BODY_BYTES = 512 * 1024;
const MAX_STREAMS = 32;
// One sixteenth of the sandbox for serialized answers waiting for HTTP/2.
const MAX_QUEUED_BYTES = 32 * 1024 * 1024;
const MAX_ACTIVITY_BYTES = 8 * 1024;
const RESET_DELAY_MS = 100;

function activityHeader(activity: PersonAnswer["activity"]): string {
  const encode = (value: PersonAnswer["activity"]) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const header = encode(activity);
  if (header.length <= MAX_ACTIVITY_BYTES) return header;
  // Source lists can be long. Keep the outcome without cutting a JSON value.
  const summary = encode({ ...activity, sources: [] });
  return summary.length <= MAX_ACTIVITY_BYTES
    ? summary
    : encode({ ...activity, sources: [], tool: null });
}
/** More than the whole time limit of a request. */
const MAX_DEADLINE_MS = 120_000;
const REQUEST_ID = /^[A-Za-z0-9_-]{8,128}$/;

class Refused extends Error {
  constructor(readonly status: number) {
    super("Request refused");
  }
}

function idOf(headers: IncomingHttpHeaders): string {
  const id = headers[REQUEST_ID_HEADER];
  if (typeof id !== "string" || !REQUEST_ID.test(id)) throw new Refused(400);
  return id;
}

function deadlineOf(headers: IncomingHttpHeaders): number {
  const value = headers[DEADLINE_HEADER];
  if (typeof value !== "string" || !/^[0-9]{1,6}$/.test(value))
    throw new Refused(400);
  return Math.min(Number(value), MAX_DEADLINE_MS);
}

async function bodyOf(stream: ServerHttp2Stream): Promise<PersonMcpRequest> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  // The default iterator destroys both directions on early return, losing 413.
  const input = stream.iterator({ destroyOnReturn: false });
  for await (const chunk of input as AsyncIterable<Buffer>) {
    bytes += chunk.byteLength;
    if (bytes > MAX_BODY_BYTES) throw new Refused(413);
    chunks.push(chunk);
  }
  let value: Partial<PersonMcpRequest> | null;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Refused(400);
  }
  const connection = value?.connection;
  if (
    typeof value?.message !== "object" ||
    value.message === null ||
    typeof connection?.id !== "string" ||
    typeof connection.granteeAddress !== "string" ||
    typeof connection.granteePublicKey !== "string" ||
    !Array.isArray(connection.grants) ||
    !connection.grants.every(
      (grant: unknown) =>
        typeof (grant as { grantId?: unknown } | null)?.grantId === "string" &&
        Array.isArray((grant as { scopes?: unknown }).scopes) &&
        (grant as { scopes: unknown[] }).scopes.every(
          (scope) => typeof scope === "string",
        ),
    )
  )
    throw new Refused(400);
  return value as PersonMcpRequest;
}

/**
 * Serves the one connection of `socket`. A stream that is reset, or whose time
 * is over, ends its work: see `LiveRequests`.
 */
export function serveRequests(options: {
  readonly socket: Duplex;
  readonly requests: LiveRequests;
  readonly drainPositions?: (ms: number) => Promise<void>;
  readonly answer: (
    request: PersonMcpRequest,
    live: LiveRequest,
  ) => Promise<PersonAnswer>;
  readonly log: Log;
  /** For the numbers of a request's line. */
  readonly warnings: () => number;
}): { close(): void } {
  const { requests, log } = options;

  let queuedBytes = 0;

  // Keep only the wire buffer while waiting for the peer's receive window.
  function send(
    stream: ServerHttp2Stream,
    { body, activity }: PersonAnswer,
    check: () => void,
  ): Promise<void> {
    check();
    const encoded = body === null ? "" : JSON.stringify(body);
    const size = Buffer.byteLength(encoded);
    if (size > MAX_QUEUED_BYTES) throw new Refused(413);
    if (size > MAX_QUEUED_BYTES - queuedBytes) throw new Refused(503);
    const header = activityHeader(activity);
    const bytes = Buffer.from(encoded);
    check();
    stream.respond({
      ":status": body === null ? 202 : 200,
      "content-type": "application/json",
      "content-length": size,
      [ACTIVITY_HEADER]: header,
    });
    queuedBytes += size;
    return new Promise<void>((resolve) => {
      const release = () => {
        stream.off("close", release);
        stream.off("finish", release);
        queuedBytes -= size;
        resolve();
      };
      stream.once("close", release);
      stream.once("finish", release);
      stream.end(bytes);
    });
  }

  async function handle(
    stream: ServerHttp2Stream,
    headers: IncomingHttpHeaders,
    signal: AbortSignal,
  ): Promise<void> {
    if (headers[":path"] === PERSON_DRAIN_PATH && options.drainPositions) {
      if (headers[":method"] !== "POST") throw new Refused(405);
      await options.drainPositions(deadlineOf(headers));
      stream.respond({ ":status": 204 });
      stream.end();
      return;
    }
    if (headers[":path"] !== PERSON_MCP_PATH) throw new Refused(404);
    if (headers[":method"] !== "POST") throw new Refused(405);
    const id = idOf(headers);
    // A callback names one request by this.
    if (requests.has(id)) throw new Refused(409);
    const ms = deadlineOf(headers);
    const expires = performance.now() + ms;
    const limit = AbortSignal.timeout(ms);
    await requests.run(
      { id, signal: AbortSignal.any([signal, limit]) },
      async (live) => {
        const check = () => {
          live.signal.throwIfAborted();
          if (performance.now() >= expires)
            throw new DOMException("Deadline passed", "TimeoutError");
        };
        const request = await bodyOf(stream);
        check();
        if (queuedBytes >= MAX_QUEUED_BYTES) throw new Refused(503);
        return send(stream, await options.answer(request, live), check);
      },
    );
  }

  const server = http2.createServer({
    // Match the front door so a queued large answer cannot block other streams.
    maxSessionMemory: 128,
    settings: { maxConcurrentStreams: MAX_STREAMS },
  });
  server.on("sessionError", () => undefined);
  server.on("stream", (stream: ServerHttp2Stream, headers) => {
    const startedAt = performance.now();
    const left = new AbortController();
    stream.on("error", () => undefined);
    stream.on("aborted", () => left.abort(new Error("The front door left")));
    stream.on("close", () => {
      // HTTP/2 can close normally before emitting finish on a small write.
      if (
        !stream.writableEnded ||
        stream.rstCode !== http2.constants.NGHTTP2_NO_ERROR
      )
        left.abort(new Error("The front door left"));
    });
    const line = (status: number) => ({
      status,
      ms: Math.round(performance.now() - startedAt),
      count: options.warnings(),
    });
    handle(stream, headers, left.signal).then(
      () => log("request", line(Number(stream.sentHeaders?.[":status"] ?? 0))),
      (error: unknown) => {
        if (left.signal.aborted || stream.destroyed) {
          log("request-cancelled", line(0));
          return;
        }
        const status =
          error instanceof Refused
            ? error.status
            : (error as { name?: unknown } | null)?.name === "TimeoutError"
              ? 504
              : 500;
        if (stream.headersSent) stream.close(http2.constants.NGHTTP2_CANCEL);
        else {
          stream.respond({
            ":status": status,
            "content-length": 0,
            ...((status === 503 || status === 504) && { "retry-after": "1" }),
          });
          stream.end(() => {
            if (stream.readableEnded || stream.destroyed) return;
            // A reset can overtake an answer that is still queued.
            const reset = setTimeout(
              () => stream.close(http2.constants.NGHTTP2_NO_ERROR),
              RESET_DELAY_MS,
            );
            stream.once("close", () => clearTimeout(reset));
          });
        }
        log("request", line(status));
      },
    );
  });
  server.emit("connection", options.socket);
  return {
    close() {
      server.close();
      options.socket.destroy();
    },
  };
}
