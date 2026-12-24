/** What the person program asks of its front door: HTTP/2 on its own socket. */
import http2 from "node:http2";
import type { Duplex } from "node:stream";
import type { HostedSourceId } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { REQUEST_ID_HEADER, type PersonCallbacks } from "../contracts/index.js";
import {
  POSITION_PERMIT_HEADER,
  POSITION_PAGE_SIZE,
  parsePosition,
  parseSource,
} from "../contracts/person.js";
import type { Log } from "./log.js";

/** Bound every callback, including stalled background saves. */
const TIMEOUT_MS = 5_000;
const MAX_ANSWER_BYTES = 64 * 1024;

export class CallbackFailed extends Error {
  override readonly name = "CallbackFailed";
  constructor(readonly status: number) {
    super("The front door did not answer a callback");
  }
}

type WithSignal<F> = F extends (r: infer R) => infer Result
  ? (r: R, signal: AbortSignal) => Result
  : never;
export type CancellableCallbacks = {
  [Name in keyof PersonCallbacks]: WithSignal<PersonCallbacks[Name]>;
};

export function createCallbacks(
  socket: Duplex,
  log: Log,
): CancellableCallbacks & { close(): void } {
  const session = http2.connect("http://front-door", {
    maxSessionMemory: 128,
    createConnection: () => socket,
  });
  session.on("error", () => undefined);

  async function send(
    method: "POST" | "PUT",
    path: string,
    authority: string,
    body: unknown,
    caller: AbortSignal,
  ): Promise<unknown> {
    const signal = AbortSignal.any([caller, AbortSignal.timeout(TIMEOUT_MS)]);
    signal.throwIfAborted();
    let status = 0;
    try {
      const stream = session.request(
        {
          ":method": method,
          ":path": path,
          [method === "PUT" ? POSITION_PERMIT_HEADER : REQUEST_ID_HEADER]:
            authority,
          "content-type": "application/json",
        },
        { signal },
      );
      // Abort can race the interval between EOF and close after the async
      // iterator detached. The iterator still rejects on errors during a read.
      stream.on("error", () => undefined);
      stream.on("response", (headers) => {
        status = Number(headers[":status"]);
      });
      stream.setEncoding("utf8");
      stream.end(JSON.stringify(body));
      let text = "";
      for await (const chunk of stream) {
        text += chunk;
        if (text.length > MAX_ANSWER_BYTES) {
          stream.close(http2.constants.NGHTTP2_CANCEL);
          throw new CallbackFailed(status);
        }
      }
      signal.throwIfAborted();
      if (status < 200 || status > 299) throw new CallbackFailed(status);
      return text === "" ? undefined : JSON.parse(text);
    } catch (error) {
      caller.throwIfAborted();
      log("callback-failed", { status });
      throw error instanceof CallbackFailed
        ? error
        : new CallbackFailed(status);
    }
  }
  const signed = async (answer: Promise<unknown>) => {
    const { authorization } = ((await answer) ?? {}) as {
      authorization?: unknown;
    };
    if (typeof authorization !== "string" || authorization.trim() === "")
      throw new CallbackFailed(0);
    return { authorization };
  };

  return {
    signStorageRead: ({ requestId, method, uri }, signal) =>
      signed(
        send(
          "POST",
          "/v1/storage-reads/sign",
          requestId,
          { method, uri },
          signal,
        ),
      ),
    signCutoverRead: ({ requestId }, signal) =>
      signed(send("POST", "/v1/cutover-reads/sign", requestId, {}, signal)),
    signReplicationRead: ({ requestId, read }, signal) =>
      signed(
        send("POST", "/v1/replication-reads/sign", requestId, read, signal),
      ),
    async listPositions({ requestId, cursor }, signal) {
      const { sources, next } = ((await send(
        "POST",
        "/v1/positions/list",
        requestId,
        { cursor },
        signal,
      )) ?? {}) as { sources?: unknown; next?: unknown };
      if (
        !Array.isArray(sources) ||
        sources.length > POSITION_PAGE_SIZE ||
        (next !== null && (typeof next !== "string" || next.length > 64))
      )
        throw new CallbackFailed(0);
      return {
        next,
        sources: sources.map((value) => {
          const source = parseSource(value);
          if (!source) throw new CallbackFailed(0);
          return source;
        }),
      };
    },
    async loadPosition({ requestId, source }, signal) {
      const body = await send(
        "POST",
        "/v1/positions/load",
        requestId,
        source,
        signal,
      );
      const { position, permit } = (body ?? {}) as {
        position?: unknown;
        permit?: unknown;
      };
      if (typeof permit !== "string" || !permit) throw new CallbackFailed(0);
      return {
        position: position === null ? null : positionFor(position, source),
        permit,
      };
    },
    async savePosition({ permit, position }, signal) {
      const body = await send("PUT", "/v1/positions", permit, position, signal);
      if (body === "ok" || body === "conflict" || body === "behind")
        return body;
      throw new CallbackFailed(0);
    },
    close: () => session.destroy(),
  };
}

function positionFor(body: unknown, source: HostedSourceId) {
  const position = parsePosition(body);
  if (
    !position ||
    position.connector !== source.connector ||
    position.namespace !== source.namespace
  )
    throw new CallbackFailed(0);
  return position;
}
