import { once } from "node:events";
import http2 from "node:http2";
import { connect } from "node:net";
import { afterEach, expect, it, vi } from "vitest";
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
  type FakeHostOptions,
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

/** One sandbox with `person`, and the front door's attempt to assign it. */
async function attempt(
  person: FakeHostOptions["person"],
  handoffTimeoutMs?: number,
) {
  host = createFakeHost({ person, handoffTimeoutMs });
  const slot = await host.start();
  return {
    slot,
    assign: createFakeFrontKeeper({ host }).assign({ slot, secret }),
  };
}
const failed = { reason: "failed" };

it("never delivers the secret to a sandbox that died first", async () => {
  let delivered: Promise<unknown> | undefined;
  const { slot, assign } = await attempt((keeper) => {
    delivered = keeper.assignment();
    delivered.catch(() => undefined);
  });
  const refused = expect(assign).rejects.toMatchObject(failed);
  await host.kill(slot.slotId);
  await refused;
  await expect(delivered).rejects.toMatchObject(failed);
});

it("refuses `ready` before there is an assignment", async () => {
  let keeper!: PersonKeeper;
  host = createFakeHost({ person: (k) => void (keeper = k) });
  const slot = await host.start();
  await expect(keeper.ready("any")).rejects.toMatchObject({
    reason: "not-waiting",
  });
  await expect(keeper.refuse("any", "failed")).rejects.toMatchObject({
    reason: "not-waiting",
  });
  // It did not count as an answer to the assignment that follows.
  const assign = createFakeFrontKeeper({ host }).assign({ slot, secret });
  const { session } = await keeper.assignment();
  await keeper.ready(session.sessionId);
  await expect(assign).resolves.toMatchObject({ sessionId: session.sessionId });
});

it.each(["ready", "refuse"] as const)(
  "ends the handoff when `%s` names another session",
  async (op) => {
    let answered: Promise<void> | undefined;
    let closed: Session["closed"] | undefined;
    const { assign } = await attempt(async (keeper) => {
      ({ closed } = (await keeper.assignment()).session);
      answered =
        op === "ready"
          ? keeper.ready("other")
          : keeper.refuse("other", "bad-secret");
      answered.catch(() => undefined);
    });
    await expect(assign).rejects.toMatchObject(failed);
    await expect(answered).rejects.toMatchObject(failed);
    await expect(closed).resolves.toEqual({ reason: "peer-closed" });
  },
);

it("gives up on a person that never answers", async () => {
  const { slot, assign } = await attempt(() => undefined, 20);
  await expect(assign).rejects.toMatchObject(failed);
  // One assignment per life, also after a failure.
  await expect(
    createFakeFrontKeeper({ host }).assign({ slot, secret }),
  ).rejects.toMatchObject({ reason: "already-assigned" });
});

it.each([
  [
    "throws",
    () => {
      throw new Error("crash");
    },
  ],
  ["rejects", () => Promise.reject(new Error("crash"))],
])("treats a person that %s as a dead sandbox", async (_name, crash) => {
  host = createFakeHost({
    person: async (keeper) => {
      await keeper.assignment();
      return crash();
    },
  });
  const stop = new AbortController();
  const events = host.events(stop.signal)[Symbol.asyncIterator]();
  const slot = await host.start();
  await expect(
    createFakeFrontKeeper({ host }).assign({ slot, secret }),
  ).rejects.toMatchObject(failed);
  await events.next(); // ready
  expect((await events.next()).value).toEqual({
    type: "dead",
    slotId: slot.slotId,
  });
  stop.abort();

  // Also when it throws at once, before it returns a promise.
  host = createFakeHost({
    person: () => {
      throw new Error("crash");
    },
  });
  await host.start();
  await vi.waitFor(async () => expect((await host.list()).slots).toEqual([]));
});

it("waits for concurrent kill and stop to free the same assigned place", async () => {
  host = createFakeHost({ capacity: 1 });
  const slot = await host.start();
  await host.assign({ slot, secret });
  const killed = host.kill(slot.slotId);
  await host.stop(slot.slotId);
  expect((await host.start()).address).toBe(slot.address);
  await killed;
});

it("removes an unfinished launch when the connection closes", async () => {
  host = createFakeHost();
  host.startDelayMs = 50;
  const controller = new AbortController();
  const launch = host.start(controller.signal);
  controller.abort();
  await expect(launch).rejects.toThrow();
  expect((await host.list()).slots).toHaveLength(0);
});

it("refuses drain acknowledgement while the front still holds a sandbox", async () => {
  host = createFakeHost();
  const slot = await host.start();
  host.drain(1000);
  await expect(host.drained()).rejects.toThrow();
  await host.stop(slot.slotId);
  await host.drained();
  expect(host.drainAcknowledgements).toEqual([0]);
});

it("rejects starts during drain", async () => {
  host = createFakeHost();
  host.drain(1000);
  await expect(host.start()).rejects.toMatchObject({ code: "draining" });
});

it("rejects acknowledgements outside a drain", async () => {
  host = createFakeHost();
  await expect(host.drained()).rejects.toThrow();
  host.drain(0);
  await expect(host.drained()).rejects.toThrow();
  expect(host.drainAcknowledgements).toEqual([]);
});

it("keeps a failed launch full until cleanup completes", async () => {
  let release!: () => void;
  const cleanup = new Promise<void>((resolve) => (release = resolve));
  host = createFakeHost({ capacity: 1, cleanup: () => cleanup });
  host.startDelayMs = 5;
  const failed = host.start();
  const [slot] = (await host.list()).slots;
  const stopped = host.kill(slot!.slotId);
  try {
    await expect(failed).rejects.toMatchObject({ code: "launch-failed" });
    await expect(host.start()).rejects.toMatchObject({ code: "full" });
    expect((await host.list()).slots[0]?.state).toBe("dead");
  } finally {
    release();
    await stopped;
  }
  expect((await host.start()).state).toBe("ready");
});
