/**
 * One person sandbox as the front door sees it: HTTP/2 over the two local
 * sockets of a keeper session. The front door is the client on one and the
 * server on the other. Nothing is dialled twice: when either ends, all ends.
 */

import http2 from "node:http2";
import { connect } from "node:net";
import {
  ACTIVITY_HEADER,
  type ActivityResult,
  DEADLINE_HEADER,
  PERSON_DRAIN_PATH,
  PERSON_MCP_PATH,
  REQUEST_ID_HEADER,
  type PersonMcpRequest,
  type Session,
} from "../contracts/index.js";
import type { Clock } from "./clock.js";
import { SandboxLost, type Link } from "./pool.js";

/** Same as the person entry, including the selected grants. */
const MAX_REQUEST_BYTES = 512 * 1024;
export class PersonRequestTooLarge extends Error {}
const PING_MS = 5_000;
const MISSED_PINGS = 2;
/** Far above what a source may hold; an answer beyond it is a fault. */
const MAX_ANSWER_BYTES = 64 * 1024 * 1024;

/**
 * Node refuses new streams while a session holds more than `maxSessionMemory`,
 * 10 MB by default: one large answer that its reader takes slowly would then
 * stop every other request of the person. The sandbox's side queues what it
 * sends, so it needs the same options.
 */
export const PERSON_HTTP2_OPTIONS = {
  maxSessionMemory: 128,
} as const satisfies http2.SessionOptions;

export interface PersonRequest {
  requestId: string;
  /** What is left of the request's time. */
  deadlineMs: number;
  body: PersonMcpRequest;
  /** close can be delayed by buffered bytes. Check closed directly. */
  onStream?(stream: { closed: boolean }): void;
  /** Aborted when the request ends for any reason but its answer. */
  signal: AbortSignal;
}

export interface PersonAnswer {
  status: number;
  contentType: string;
  /** Private, never copied to a public response or log. */
  activity?: ActivityResult;
  /** Null for an answer without a body. */
  body: ReadableStream<Uint8Array> | null;
}

export interface PersonLink extends Link {
  /**
   * Resolves at the first byte of the answer, or at its end if it has none.
   * Rejects with `SandboxLost`, or with the reason of `signal`; then no byte
   * of an answer was seen. Once resolved, a lost sandbox breaks `body`.
   */
  flushPositions(ms: number): Promise<void>;
  send(request: PersonRequest): Promise<PersonAnswer>;
}

export function connectPerson(options: {
  session: Session;
  clock: Clock;
  onCallback: (
    request: http2.Http2ServerRequest,
    response: http2.Http2ServerResponse,
  ) => void;
}): PersonLink {
  const { session, clock } = options;
  let end!: () => void;
  let ended = false;
  const closed = new Promise<void>((resolve) => (end = resolve));
  const stops: (() => void)[] = [];
  const close = () => {
    if (ended) return;
    ended = true;
    for (const stop of stops) stop();
    end();
  };

  const client = http2.connect("http://person", {
    ...PERSON_HTTP2_OPTIONS,
    createConnection: () => connect(session.requestsSocket),
  });
  client.on("error", close);
  client.on("close", close);
  client.on("goaway", close);
  stops.push(() => client.destroy());

  const server = http2.createServer(PERSON_HTTP2_OPTIONS, options.onCallback);
  const callbacks = connect(session.callbacksSocket);
  callbacks.on("error", close);
  callbacks.on("close", close);
  server.on("sessionError", close);
  server.on("session", (incoming) => {
    stops.push(keepPinging(incoming, clock, close));
    stops.push(() => incoming.destroy());
  });
  server.emit("connection", callbacks);
  stops.push(() => callbacks.destroy());

  stops.push(keepPinging(client, clock, close));
  void session.closed.then(close);

  return {
    closed,
    close,
    async flushPositions(ms) {
      const stream = client.request({
        ":method": "POST",
        ":path": PERSON_DRAIN_PATH,
        [DEADLINE_HEADER]: String(Math.floor(ms)),
      });
      await new Promise<void>((resolve) => {
        stream.on("error", () => resolve());
        stream.once("close", resolve);
        stream.resume();
        stream.end();
      });
    },
    async send({ requestId, deadlineMs, body, signal, onStream }) {
      signal.throwIfAborted();
      if (ended) throw new SandboxLost();
      const encoded = JSON.stringify(body);
      if (Buffer.byteLength(encoded) > MAX_REQUEST_BYTES)
        throw new PersonRequestTooLarge("Person request too large");
      const stream = client.request({
        ":method": "POST",
        ":path": PERSON_MCP_PATH,
        "content-type": "application/json",
        [REQUEST_ID_HEADER]: requestId,
        [DEADLINE_HEADER]: String(Math.max(0, Math.floor(deadlineMs))),
      });
      const cancel = () => stream.close(http2.constants.NGHTTP2_CANCEL);
      signal.addEventListener("abort", cancel, { once: true });
      const over = () => signal.removeEventListener("abort", cancel);
      stream.on("error", () => undefined);
      stream.on("close", over);
      onStream?.(stream);
      let headers: http2.IncomingHttpHeaders & { ":status"?: number } = {};
      let activity: ActivityResult | undefined;
      stream.once("response", (received) => {
        try {
          activity = readActivity(received[ACTIVITY_HEADER]);
          headers = received;
        } catch {
          cancel();
        }
      });
      stream.end(encoded);

      const chunks = wholeStream(stream, () => headers["content-length"]);
      let first: IteratorResult<Uint8Array>;
      try {
        first = await chunks.next();
        if (
          headers[":status"] === undefined ||
          (first.done && headers[":status"] === 200)
        )
          throw new Error("Missing response");
      } catch {
        cancel();
        signal.throwIfAborted();
        // A reset belongs to this stream. Only a closed session warrants
        // replacing the sandbox and retrying a read.
        if (ended || client.destroyed || client.closed) throw new SandboxLost();
        throw new Error("Invalid person response");
      }
      return {
        status: headers[":status"],
        activity,
        contentType: "application/json",
        body: first.done ? null : streamOf(first.value, chunks, cancel),
      };
    },
  };
}

/** Ends without an error only if the sender said that this was all. */
async function* wholeStream(
  stream: http2.ClientHttp2Stream,
  length: () => string | undefined,
): AsyncGenerator<Uint8Array, void> {
  let bytes = 0;
  const unframed: Buffer[] = [];
  for await (const chunk of stream as AsyncIterable<Buffer>) {
    bytes += chunk.length;
    if (bytes > MAX_ANSWER_BYTES || Number(length()) > MAX_ANSWER_BYTES)
      throw new Error("Too much");
    if (length() === undefined) unframed.push(chunk);
    yield chunk;
  }
  // A reset also ends the readable side, and would pass for a short answer.
  if (
    stream.rstCode !== http2.constants.NGHTTP2_NO_ERROR ||
    (length() !== undefined && String(bytes) !== length())
  )
    throw new Error("Cut short");
  // A NO_ERROR reset looks exactly like EOF to Node. Older senders without
  // a length must at least have delivered one complete JSON value.
  if (unframed.length)
    JSON.parse(
      new TextDecoder("utf8", { fatal: true }).decode(Buffer.concat(unframed)),
    );
}

function readActivity(
  header: string | string[] | undefined,
): ActivityResult | undefined {
  if (header === undefined) return;
  if (typeof header !== "string" || header.length > 8192)
    throw new Error("Invalid activity");
  const bytes = Buffer.from(header, "base64url");
  if (bytes.toString("base64url") !== header)
    throw new Error("Invalid activity");
  const value = JSON.parse(
    new TextDecoder("utf8", { fatal: true }).decode(bytes),
  );
  const { tool, sources, outcome, count, reason, ...rest } = value;
  if (
    Object.keys(rest).length ||
    (tool !== null && typeof tool !== "string") ||
    !Array.isArray(sources) ||
    !sources.every((s: unknown) => typeof s === "string") ||
    !["ok", "refused", "failed"].includes(outcome) ||
    (count !== null && (!Number.isSafeInteger(count) || count < 0)) ||
    (reason !== undefined &&
      ![
        "source_too_large",
        "source_loading",
        "not_granted",
        "gateway_down",
      ].includes(reason))
  )
    throw new Error("Invalid activity");
  return value;
}

function streamOf(
  first: Uint8Array,
  rest: AsyncGenerator<Uint8Array, void>,
  reset: () => void,
): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start: (controller) => controller.enqueue(first),
    async pull(controller) {
      const { value, done } = await rest.next();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    async cancel() {
      reset();
      await rest.return();
    },
  });
}

/** A frozen peer keeps its connection open, so silence has to count. */
function keepPinging(
  session: http2.Http2Session,
  clock: Clock,
  onSilence: () => void,
): () => void {
  let unanswered = 0;
  let cancel: () => void = () => undefined;
  const ping = () => {
    if (session.destroyed) return;
    if (unanswered >= MISSED_PINGS) return onSilence();
    unanswered++;
    session.ping((error) => {
      if (!error) unanswered = 0;
    });
    cancel = clock.after(PING_MS, ping);
  };
  cancel = clock.after(PING_MS, ping);
  return () => cancel();
}
