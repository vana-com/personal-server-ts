import { once } from "node:events";
import http2 from "node:http2";
import { connect } from "node:net";
import { afterEach, expect, it } from "vitest";
import type {
  HostEvent,
  OwnerHandoff,
  PersonKeeper,
  Session,
} from "../contracts/index.js";
import {
  createFakeHost,
  createFakeFrontKeeper,
  type FakeHost,
} from "./fake-host.js";

const secret: OwnerHandoff = {
  v: 1,
  owner: `0x${"11".repeat(20)}`,
  chainId: 14800,
  epoch: 1,
  serverAddress: `0x${"22".repeat(20)}`,
  serverPublicKey: "0x04",
  secretVersion: 1,
  secret: "0x01",
  positions: [],
};
let host: FakeHost;
const clients: http2.ClientHttp2Session[] = [];

afterEach(async () => {
  for (const client of clients.splice(0)) client.destroy();
  for (const { slotId } of (await host.list()).slots) await host.stop(slotId);
});

/** HTTP/2 over one Unix socket. The address is never dialled. */
function client(path: string) {
  const session = http2.connect("http://session", {
    createConnection: () => connect(path),
  });
  session.on("error", () => undefined);
  clients.push(session);
  return session;
}
function serve(path: string, answer: (body: string) => string) {
  const server = http2.createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8").on("data", (chunk: string) => (body += chunk));
    req.on("end", () => res.end(answer(body)));
  });
  server.on("sessionError", () => undefined);
  server.emit("connection", connect(path));
}
async function post(session: http2.ClientHttp2Session, body: string) {
  const stream = session.request({ ":method": "POST", ":path": "/" });
  stream.setEncoding("utf8").end(body);
  let text = "";
  for await (const chunk of stream) text += chunk;
  return text;
}
async function person(keeper: PersonKeeper) {
  const { session, secret } = await keeper.assignment();
  serve(session.requestsSocket, (body) => `${secret.owner} ${body}`);
  await keeper.ready(session.sessionId);
  await post(client(session.callbacksSocket), "from person").catch(() => "");
}
async function assigned(): Promise<{ slotId: string; session: Session }> {
  host = createFakeHost({ person });
  const slot = await host.start();
  const session = await createFakeFrontKeeper({ host }).assign({
    slot,
    secret,
  });
  return { slotId: slot.slotId, session };
}

it("carries HTTP/2 both ways between a front door and its person", async () => {
  const { session } = await assigned();
  const callback = new Promise<string>((resolve) =>
    serve(session.callbacksSocket, (body) => {
      resolve(body);
      return "";
    }),
  );
  const answer = await post(client(session.requestsSocket), "hello");
  expect(answer).toBe(`${secret.owner} hello`);
  await expect(callback).resolves.toBe("from person");
});

it("assigns a sandbox once", async () => {
  const { slotId } = await assigned();
  const slot = (await host.list()).slots.find((s) => s.slotId === slotId)!;
  await expect(
    createFakeFrontKeeper({ host }).assign({ slot, secret }),
  ).rejects.toMatchObject({ reason: "already-assigned" });
});

it("hands over the person's refusal, and ends a session on release", async () => {
  host = createFakeHost({
    person: async (keeper) => {
      const { session } = await keeper.assignment();
      await keeper.refuse(session.sessionId, "bad-secret");
    },
  });
  const slot = await host.start();
  await expect(
    createFakeFrontKeeper({ host }).assign({ slot, secret }),
  ).rejects.toMatchObject({ reason: "bad-secret" });
  await host.stop(slot.slotId);

  const { session } = await assigned();
  await createFakeFrontKeeper({ host }).release(session.sessionId);
  await expect(session.closed).resolves.toEqual({ reason: "released" });
});

it("refuses an assignment whose sandbox dies before it is ready", async () => {
  host = createFakeHost({ person: () => undefined });
  const slot = await host.start();
  const assign = createFakeFrontKeeper({ host }).assign({ slot, secret });
  await Promise.all([
    expect(assign).rejects.toMatchObject({ reason: "failed" }),
    host.kill(slot.slotId),
  ]);
});

it("ends the session and says so when a sandbox dies", async () => {
  const { slotId, session } = await assigned();
  const requests = client(session.requestsSocket);
  await post(requests, "hello");
  const stop = new AbortController();
  const events = host.events(stop.signal)[Symbol.asyncIterator]();
  const closed = once(requests, "close");
  await host.kill(slotId);
  await expect(session.closed).resolves.toEqual({ reason: "peer-closed" });
  await closed;
  const { value } = await events.next();
  expect(value).toEqual({ type: "dead", slotId } satisfies HostEvent);
  stop.abort();
  expect((await host.list()).slots).toEqual([]);
});

it("leaves a frozen sandbox connected and silent", async () => {
  const { slotId, session } = await assigned();
  const requests = client(session.requestsSocket);
  await post(requests, "hello");
  host.freeze(slotId);
  const pong = new Promise((resolve) => requests.ping(resolve));
  const silent = new Promise((resolve) => setTimeout(resolve, 100, "silent"));
  await expect(Promise.race([pong, silent])).resolves.toBe("silent");
  expect(requests.closed).toBe(false);
});

it("refuses to start beyond its places", async () => {
  host = createFakeHost({ capacity: 1 });
  await host.start();
  await expect(host.start()).rejects.toThrow("no free place");
});
