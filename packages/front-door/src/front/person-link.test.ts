import http2 from "node:http2";
import { connect } from "node:net";
import { once } from "node:events";
import { afterEach, expect, it, vi } from "vitest";
import type { PersonMcpRequest, Session } from "../contracts/index.js";
import {
  createFakeFrontKeeper,
  createFakeHost,
  type FakeHost,
} from "../testing/fake-host.js";
import { deferred, createFakeClock, settle } from "./clock.test-utils.js";
import {
  connectPerson,
  type PersonAnswer,
  type PersonLink,
} from "./person-link.js";
import {
  answerJson,
  personThat,
  type PersonCall,
} from "./person.test-utils.js";
import { SandboxLost } from "./pool.js";

const REQUEST_ID = "11111111-1111-4111-8111-111111111111";
const body = { message: { id: 1 } } as unknown as PersonMcpRequest;
let host: FakeHost;
const links: PersonLink[] = [];

afterEach(async () => {
  for (const link of links.splice(0)) link.close();
  for (const { slotId } of (await host.list()).slots) await host.stop(slotId);
});

async function open(
  answer: (call: PersonCall) => void | Promise<void>,
  options?: http2.SessionOptions,
) {
  host = createFakeHost({ person: personThat(answer, options) });
  const slot = await host.start();
  const session = await createFakeFrontKeeper({ host }).assign({
    slot,
    secret: { v: 1 } as never,
  });
  const clock = createFakeClock();
  const onCallback = vi.fn((_: unknown, response: http2.Http2ServerResponse) =>
    response.end("from front"),
  );
  const link = connectPerson({ session, clock, onCallback });
  links.push(link);
  const send = (signal = new AbortController().signal) =>
    link.send({ requestId: REQUEST_ID, deadlineMs: 1500.7, body, signal });
  return { link, send, clock, session, slotId: slot.slotId, onCallback };
}
const textOf = (answer: PersonAnswer) => new Response(answer.body).text();

it("sends a request with its ID and the time left, and hands back the answer", async () => {
  const { send, onCallback } = await open(async (call) =>
    answerJson(call, {
      got: [call.requestId, call.deadlineMs, call.body],
      callback: (await call.callback("POST", "/x", {})).body,
    }),
  );
  const answer = await send();
  expect(answer).toMatchObject({
    status: 200,
    contentType: "application/json",
  });
  expect(JSON.parse(await textOf(answer))).toEqual({
    got: [REQUEST_ID, 1500, body],
    callback: "from front",
  });
  expect(onCallback).toHaveBeenCalledOnce();
});

it("calls a sandbox lost when it ends before its first byte", async () => {
  const { send, slotId, link } = await open(() => undefined);
  const sent = expect(send()).rejects.toThrow(SandboxLost);
  await settle();
  await host.kill(slotId);
  await sent;
  await link.closed;
  await expect(send()).rejects.toThrow(SandboxLost);
});

it("does not pass a cut answer for a whole one", async () => {
  const { send } = await open(({ response }) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.write('{"half":');
    setTimeout(() => response.stream.close(http2.constants.NGHTTP2_CANCEL), 20);
  });
  const answer = await send();
  await expect(textOf(answer)).rejects.toThrow();
});

it("ends a frozen sandbox after two pings without an answer", async () => {
  const { send, slotId, clock, link } = await open(() => undefined);
  const closed = vi.fn();
  void link.closed.then(closed);
  await clock.advance(20_000);
  expect(closed).not.toHaveBeenCalled();
  const sent = expect(send()).rejects.toThrow(SandboxLost);
  host.freeze(slotId);
  await clock.advance(10_000);
  expect(closed).not.toHaveBeenCalled();
  await clock.advance(5_000);
  expect(closed).toHaveBeenCalled();
  await sent;
});

it("tells the sandbox when a request is given up", async () => {
  const seen = deferred<void>();
  const { send } = await open(async ({ cancelled }) => {
    await once(cancelled, "abort");
    seen.resolve();
  });
  const stop = new AbortController();
  const sent = expect(send(stop.signal)).rejects.toThrow("gave up");
  await settle();
  stop.abort(new Error("gave up"));
  await sent;
  await seen.promise;
});

it("closes both connections when either ends", async () => {
  const { link, session } = await open(() => undefined);
  link.close();
  await expect(session.closed).resolves.toEqual({ reason: "released" });
  await link.closed;
});

/** Attack row 18, on this side: a session's sockets are dialled once. */
it("refuses a second dial of the callbacks connection", async () => {
  const { session, send, onCallback } = await open((call) =>
    answerJson(call, "still here"),
  );
  await settle();
  for (const path of [session.callbacksSocket, session.requestsSocket]) {
    const second = connect(path);
    second.on("error", () => undefined);
    await once(second, "close");
  }
  expect(onCallback).not.toHaveBeenCalled();
  expect(await textOf(await send())).toBe('"still here"');
});

it("answers others while one large answer is not being read", async () => {
  const large = Buffer.alloc(16 * 1024 * 1024, "x");
  let calls = 0;
  const { send } = await open((call) => {
    if (calls++ > 0) return answerJson(call, "small");
    call.response.writeHead(200, {
      "content-type": "application/json",
      "content-length": large.length,
    });
    // Written at once, as a server that answers from memory does.
    call.response.end(large);
  });
  const slow = await send();
  await settle();
  const others = await Promise.all([send(), send(), send()]);
  expect(await Promise.all(others.map(textOf))).toEqual(
    Array(3).fill('"small"'),
  );
  expect((await textOf(slow)).length).toBe(large.length);
});

it("refuses a request over the person body limit without closing the other streams", async () => {
  const { link, session } = await open(async (call) =>
    answerJson(call, "done"),
  );
  void (session satisfies Session);
  const message = "x".repeat(512 * 1024);
  const large = link.send({
    requestId: REQUEST_ID,
    deadlineMs: 1,
    body: { message } as PersonMcpRequest,
    signal: new AbortController().signal,
  });
  await expect(large).rejects.toThrow("Person request too large");
  const small = link.send({
    requestId: REQUEST_ID,
    deadlineMs: 1,
    body,
    signal: new AbortController().signal,
  });
  expect(await textOf(await small)).toBe('"done"');
});

it("decodes bounded activity privately and rejects malformed activity per stream", async () => {
  const activity = {
    tool: "read_scope",
    sources: ["github"],
    outcome: "ok",
    count: 2,
  };
  const encode = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const invalid = [
    "*",
    "e30=",
    encode({ ...activity, count: -1 }),
    encode({ ...activity, unknown: true }),
    encode({ ...activity, outcome: "other" }),
    encode({ ...activity, sources: ["x".repeat(8192)] }),
  ];
  const values = [encode(activity), ...invalid, encode(activity)];
  const { send } = await open((call) => {
    call.response.setHeader("x-vana-activity", values.shift()!);
    answerJson(call, "ok");
  });
  const valid = await send();
  expect(valid.activity).toEqual(activity);
  await textOf(valid);
  for (const value of invalid)
    await expect(send(), value.slice(0, 20)).rejects.toThrow();
  expect(await textOf(await send())).toBe('"ok"');
});

it("refuses a truncated response even on RST_STREAM NO_ERROR", async () => {
  const { send } = await open(({ response }) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.write("half");
    setTimeout(
      () => response.stream.close(http2.constants.NGHTTP2_NO_ERROR),
      10,
    );
  });
  const answer = await send();
  await expect(textOf(answer)).rejects.toThrow();
});
it("accepts exactly 64 MiB and refuses one extra byte on that stream", async () => {
  const chunk = Buffer.alloc(1024 * 1024, 32);
  let calls = 0;
  const { send } = await open(async ({ response }) => {
    const extra = calls++;
    response.writeHead(200, { "content-length": 64 * 1024 * 1024 + extra });
    for (let i = 0; i < 64; i++)
      if (!response.write(chunk)) await once(response, "drain");
    response.end(extra ? "x" : "");
  });
  async function count() {
    const reader = (await send()).body!.getReader();
    let bytes = 0;
    for (;;) {
      const next = await reader.read();
      if (next.done) return bytes;
      bytes += next.value.length;
    }
  }
  expect(await count()).toBe(64 * 1024 * 1024);
  await expect(count()).rejects.toThrow();
});

it("rejects HTTP 200 headers reset before the JSON body without losing the session", async () => {
  let first = true;
  const { send } = await open((call) => {
    if (!first) return answerJson(call, "ok");
    first = false;
    call.response.writeHead(200, { "content-type": "application/json" });
    setTimeout(
      () => call.response.stream.close(http2.constants.NGHTTP2_NO_ERROR),
      10,
    );
  });
  await expect(send()).rejects.toThrow();
  expect(await textOf(await send())).toBe('"ok"');
});
