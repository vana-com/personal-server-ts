import { once } from "node:events";
import http2 from "node:http2";
import net from "node:net";
import { Duplex } from "node:stream";
import { expect, it, vi } from "vitest";
import {
  DEADLINE_HEADER,
  PERSON_MCP_PATH,
  REQUEST_ID_HEADER,
} from "../contracts/index.js";
import { createLiveRequests } from "./live-requests.js";
import { serveRequests } from "./requests-server.js";
import type { PersonAnswer } from "./person-server.js";

const activity: PersonAnswer["activity"] = {
  tool: "read_scope",
  sources: [],
  outcome: "ok",
  count: null,
};
const body = JSON.stringify({
  message: {},
  connection: {
    id: "id",
    granteeAddress: "address",
    granteePublicKey: "key",
    grants: [],
  },
});

/** Each write takes a while, as on a busy machine. */
function slowWrites(socket: net.Socket): Duplex {
  const slow = new Duplex({
    read() {},
    write(chunk, _encoding, done) {
      socket.write(chunk);
      setTimeout(done, 10);
    },
    destroy(_error, done) {
      socket.destroy();
      done(null);
    },
  });
  socket.on("data", (chunk) => slow.push(chunk));
  socket.on("close", () => slow.destroy());
  return slow;
}

async function peer(
  answer: () => PersonAnswer,
  initialWindowSize = 65535,
  wrap: (socket: net.Socket) => Duplex = (socket) => socket,
) {
  const requests = createLiveRequests();
  let serving: ReturnType<typeof serveRequests> | undefined;
  const listener = net.createServer((socket) => {
    serving = serveRequests({
      socket: wrap(socket),
      requests,
      answer: async () => answer(),
      log: () => {},
      warnings: () => 0,
    });
  });
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  const port = (listener.address() as net.AddressInfo).port;
  const client = http2.connect("http://127.0.0.1:" + port, {
    settings: { initialWindowSize },
  });
  let index = 0;
  return {
    requests,
    send(deadline = 5000) {
      const id = "request-" + ++index;
      const stream = client.request({
        ":method": "POST",
        ":path": PERSON_MCP_PATH,
        [REQUEST_ID_HEADER]: id,
        [DEADLINE_HEADER]: String(deadline),
      });
      stream.on("error", () => {});
      const headers = once(stream, "response").then(
        ([headers]) => headers as http2.IncomingHttpHeaders,
      );
      return { stream, id, headers };
    },
    close() {
      client.destroy();
      requests.close();
      serving?.close();
      listener.close();
    },
  };
}

it("keeps the deadline through a stalled response and resets it after headers", async () => {
  const p = await peer(() => ({ body: "x".repeat(131072), activity }), 0);
  try {
    const { stream, headers, id } = p.send(300);
    stream.end(body);
    expect((await headers)[":status"]).toBe(200);
    expect(p.requests.has(id)).toBe(true);
    await vi.waitFor(() =>
      expect(stream.rstCode).toBe(http2.constants.NGHTTP2_CANCEL),
    );
    expect(p.requests.has(id)).toBe(false);
  } finally {
    p.close();
  }
});

it("sends 504 and closes an unfinished request body at the deadline", async () => {
  const p = await peer(() => {
    throw new Error("Unexpected call");
  });
  try {
    const { stream, headers, id } = p.send(100);
    stream.write("{");
    stream.resume();
    expect((await headers)[":status"]).toBe(504);
    await vi.waitFor(() => expect(stream.closed).toBe(true));
    expect(p.requests.has(id)).toBe(false);
  } finally {
    p.close();
  }
});

it.each([
  ["a quick", undefined],
  ["a slow", slowWrites],
])(
  "answers 413 before closing an oversized request stream on %s socket",
  async (_name, wrap) => {
    const p = await peer(
      () => {
        throw new Error("Unexpected call");
      },
      undefined,
      wrap,
    );
    try {
      const { stream, headers } = p.send();
      stream.resume();
      stream.end(Buffer.alloc(512 * 1024 + 1));
      const status = await Promise.race([
        headers.then((h) => h[":status"]),
        once(stream, "close").then(() => 0),
      ]);
      expect(status).toBe(413);
    } finally {
      p.close();
    }
  },
);

it("caps encoded activity at 8 KiB and reports the UTF-8 response length", async () => {
  const result = { text: "café 🎼" };
  const p = await peer(() => ({
    body: result,
    activity: {
      ...activity,
      sources: Array.from({ length: 750 }, (_, i) => "Source" + i),
    },
  }));
  try {
    const { stream, headers } = p.send();
    stream.end(body);
    const response = await headers;
    expect(response[":status"]).toBe(200);
    const field = String(response["x-vana-activity"]);
    expect(field.length).toBeLessThanOrEqual(8192);
    expect(JSON.parse(Buffer.from(field, "base64url").toString())).toEqual(
      activity,
    );
    expect(response["content-length"]).toBe(
      String(Buffer.byteLength(JSON.stringify(result))),
    );
    let text = "";
    stream.setEncoding("utf8");
    for await (const chunk of stream) text += chunk;
    expect(JSON.parse(text)).toEqual(result);
  } finally {
    p.close();
  }
});

it.each([
  ["cancel", http2.constants.NGHTTP2_CANCEL],
  ["internal error", http2.constants.NGHTTP2_INTERNAL_ERROR],
] as const)(
  "bounds queued answers at 32 MiB and releases capacity on %s",
  async (_, code) => {
    const size = 8 * 1024 * 1024;
    const result = "x".repeat(size - 2); // Include the JSON quotes.
    const p = await peer(() => ({ body: result, activity }), 0);
    const start = () => {
      const request = p.send();
      request.stream.end(body);
      return request;
    };
    try {
      const stalled = Array.from({ length: 4 }, start);
      for (const { headers } of stalled) {
        expect(await headers).toMatchObject({
          ":status": 200,
          "content-length": String(size),
        });
      }
      expect(await start().headers).toMatchObject({
        ":status": 503,
        "content-length": "0",
        "retry-after": "1",
      });
      const first = stalled[0]!;
      first.stream.close(code);
      await vi.waitFor(() => expect(p.requests.has(first.id)).toBe(false));
      expect((await start().headers)[":status"]).toBe(200);
    } finally {
      p.close();
    }
  },
);
