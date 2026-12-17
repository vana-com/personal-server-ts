/**
 * Stands in for the person sandbox: HTTP/2 over the fake host's sockets, with
 * the answers and the callbacks a test asks for.
 */

import http2 from "node:http2";
import { connect } from "node:net";
import type {
  OwnerHandoff,
  PersonKeeper,
  PersonMcpRequest,
  Slot,
} from "../contracts/index.js";
import { PERSON_HTTP2_OPTIONS } from "./person-link.js";

export interface PersonCall {
  slotId: string;
  secret: OwnerHandoff;
  requestId: string;
  deadlineMs: number;
  body: PersonMcpRequest;
  /** Aborted when the front door cancels the request. */
  cancelled: AbortSignal;
  response: http2.Http2ServerResponse;
  /** For this request, or for another one. */
  callback(
    method: string,
    path: string,
    body?: unknown,
    requestId?: string,
  ): Promise<{ status: number; body: string }>;
}

export function answerJson(call: PersonCall, value: unknown): void {
  const body = JSON.stringify(value);
  call.response.writeHead(200, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
  });
  call.response.end(body);
}

/** The `person` of a fake host. */
export function personThat(
  answer: (call: PersonCall) => void | Promise<void>,
  options: http2.SessionOptions = PERSON_HTTP2_OPTIONS,
) {
  return async (keeper: PersonKeeper, { slotId }: Slot): Promise<void> => {
    const { session, secret } = await keeper.assignment();
    const front = http2.connect("http://front", {
      createConnection: () => connect(session.callbacksSocket),
    });
    front.on("error", () => undefined);
    const server = http2.createServer(options, async (request, response) => {
      const cancel = new AbortController();
      response.stream.on("close", () => cancel.abort());
      response.stream.on("error", () => undefined);
      const requestId = String(request.headers["x-vana-request-id"]);
      const call: PersonCall = {
        slotId,
        secret,
        requestId,
        deadlineMs: Number(request.headers["x-vana-deadline-ms"]),
        body: JSON.parse(await textOf(request)),
        cancelled: cancel.signal,
        response,
        callback: (method, path, body, id = requestId) =>
          send(front, method, path, body, id),
      };
      try {
        await answer(call);
      } catch {
        response.stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR);
      }
    });
    server.on("sessionError", () => undefined);
    server.emit("connection", connect(session.requestsSocket));
    await keeper.ready(session.sessionId);
  };
}

async function textOf(source: AsyncIterable<Buffer>): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of source) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

async function send(
  session: http2.ClientHttp2Session,
  method: string,
  path: string,
  body: unknown,
  requestId: string,
) {
  const stream = session.request({
    ":method": method,
    ":path": path,
    "x-vana-request-id": requestId,
  });
  let status = 0;
  stream.on("response", (headers) => (status = Number(headers[":status"])));
  stream.end(body === undefined ? undefined : JSON.stringify(body));
  return { body: await textOf(stream), status };
}
