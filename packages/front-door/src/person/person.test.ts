import { createStoredPositions } from "../state/positions.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { CODEC, KEYS } from "../state/sign-in.test-utils.js";
import { serveOldFile } from "./old-file.test-utils.js";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import { createHostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import {
  createHostedAccount,
  GATEWAY,
  STORAGE,
} from "../../../server/src/localdb/hosted-account.test-utils.js";
import {
  CHAIN_ID,
  gatewayConfig,
  signedBuilder,
  signedGrant,
} from "../../../server/src/mcp/signed-grants.test-utils.js";
import { createFakeHost } from "../testing/index.js";
import {
  ACTIVITY_HEADER,
  DEADLINE_HEADER,
  REQUEST_ID_HEADER,
  PERSON_MCP_PATH,
  type KeeperRequest,
  type OwnerHandoff,
  type ActivityResult,
} from "../contracts/index.js";

const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const server = privateKeyToAccount(`0x${"32".repeat(32)}`);
const app = privateKeyToAccount(`0x${"33".repeat(32)}`);
const builder = await signedBuilder(app);
const secret: OwnerHandoff = {
  v: 1,
  chainId: CHAIN_ID,
  epoch: 1,
  owner: owner.address,
  serverAddress: server.address,
  serverPublicKey: server.publicKey,
  secretVersion: 1,
  secret: await signOwnerMasterKey(owner),
  positions: [],
};
const entry = fileURLToPath(
  new URL("../../dist/person-bundle/person.mjs", import.meta.url),
);
const CHAT = "pdpp.chatgpt.conversations";
const MUSIC = "pdpp.spotify.saved_tracks";
const DATA = "privategarden";
const QUERY = "privatequery";
const TOKEN = "privatetoken";
const cleanup: (() => unknown)[] = [];
afterEach(async () => {
  for (const close of cleanup.splice(0).reverse()) await close();
});

async function hostedAccount() {
  const account = await createHostedAccount({
    owner,
    masterSignature: secret.secret,
    drk: `0x${"0d".repeat(32)}`,
    streamRoot: "legacy-v1",
    chainId: CHAIN_ID,
    dataRegistry: gatewayConfig.contracts.dataRegistry as `0x${string}`,
  });
  cleanup.push(() => account.close());
  account.remote.receipt = await account.switchReceipt();
  const grants = await Promise.all(
    [CHAT, MUSIC].map((s, i) => signedGrant(i + 1, owner, builder, [s])),
  );
  return { account, grants };
}

async function sandbox(
  shared?: Awaited<ReturnType<typeof hostedAccount>>,
  store?: ReturnType<typeof createStoredPositions>,
) {
  const root = await mkdtemp(join(tmpdir(), "person-"));
  cleanup.push(() => rm(root, { recursive: true, force: true }));
  const { account, grants } = shared ?? (await hostedAccount());
  const state = {
    savedPosition: null as Record<string, unknown> | null,
    refusePosition: false,
    refuseLoad: false,
    refuseChatLoad: false,
    fullChat: false,
    holdLoad: false,
    holdPosition: false,
    down: false,
    remainingGrantLookups: Infinity,
    refuse: false,
    holdStorage: false,
    storageClosed: 0,
    tooLarge: false,
    holdSigning: false,
  };
  const tokens: string[] = [];
  async function endpoint(origin: string) {
    const remote = http.createServer((req, res) => {
      void (async () => {
        const url = new URL(req.url!, origin);
        if (origin === GATEWAY && url.pathname.startsWith("/v1/builders/"))
          return Response.json(
            { data: builder },
            { status: state.down ? 503 : 200 },
          );
        if (origin === GATEWAY && url.pathname.startsWith("/v1/grants/")) {
          if (state.remainingGrantLookups-- <= 0)
            return new Response(null, { status: 503 });
          return Response.json({
            data: grants.find((g) => url.pathname.endsWith(g.id)),
          });
        }
        if (origin === STORAGE) {
          tokens.push(req.headers.authorization ?? "");
          if (state.holdStorage) {
            res.once("close", () => state.storageClosed++);
            return;
          }
          if (state.tooLarge)
            return new Response("x", {
              headers: { "content-length": "10000001" },
            });
        }
        return account.fetch(url, {
          method: req.method,
          headers: req.headers as Record<string, string>,
        });
      })()
        .then(async (answer) => {
          if (!answer) return;
          res.writeHead(answer.status, Object.fromEntries(answer.headers));
          res.end(Buffer.from(await answer.arrayBuffer()));
        })
        .catch(() => {
          res.writeHead(500);
          res.end();
        });
    });
    remote.listen(0, "127.0.0.1");
    await once(remote, "listening");
    cleanup.push(() => {
      remote.closeAllConnections();
      remote.close();
    });
    return `http://127.0.0.1:${(remote.address() as net.AddressInfo).port}`;
  }
  const settings = join(root, "settings.json");
  await writeFile(
    settings,
    JSON.stringify({
      gateway: { ...gatewayConfig, url: await endpoint(GATEWAY) },
      storageUrl: await endpoint(STORAGE),
    }),
  );
  const path = join(root, "keeper");
  let output = "";
  const operations: string[] = [];
  let exited: Promise<number | null>;
  const host = createFakeHost({
    person: async (keeper) => {
      const listener = net.createServer((socket) => {
        socket.on("error", () => undefined);
        const send = (value: unknown) =>
          socket.write(JSON.stringify(value) + "\n");
        const lines = createInterface({ input: socket });
        // readline also emits socket errors if the child exits during teardown.
        lines.on("error", () => lines.close());
        lines.on("line", async (line) => {
          const { id, op, args } = JSON.parse(line) as KeeperRequest;
          operations.push(op);
          if (op === "assignment") {
            const { session, secret } = await keeper.assignment();
            send({ id, ok: { session, secret } });
            void session.closed.then(({ reason }) =>
              send({
                event: "session-end",
                sessionId: session.sessionId,
                reason,
              }),
            );
          } else if (op === "ready") {
            await keeper.ready(args.sessionId);
            send({ id, ok: null });
          } else if (op === "refuse") {
            await keeper.refuse(args.sessionId, args.reason);
            send({ id, ok: null });
          }
        });
      });
      listener.listen(path);
      await once(listener, "listening");
      cleanup.push(() => {
        listener.close();
      });
      const child = spawn(
        process.execPath,
        ["--max-old-space-size=160", entry, settings],
        {
          env: { KEEPER_SOCKET: path },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      exited = once(child, "exit").then(([code]) => code);
      cleanup.push(async () => {
        if (child.exitCode === null) child.kill();
        await exited;
      });
      child.stderr.on("data", (chunk) => (output += chunk));
      child.stdout.on("data", (chunk) => (output += chunk));
    },
  });
  const slot = await host.start();
  cleanup.push(() => host.stop(slot.slotId));
  await vi.waitFor(
    () => {
      expect(output.slice(0, 500)).toContain('"event":"ready"');
      expect(operations[0]).toBe("assignment");
    },
    { timeout: 6000 },
  );
  const callbacks: {
    id: string;
    path: string;
    body: Record<string, unknown>;
    method: string;
  }[] = [];
  const active = new Map<string, ReturnType<typeof createHostedReadAccess>>();
  const late: string[] = [];
  const held: http2.ServerHttp2Stream[] = [];
  async function assign() {
    const session = await host.assign({ slot, secret });
    const requests = http2.connect("http://person", {
      createConnection: () => net.connect(session.requestsSocket),
    });
    requests.on("error", () => undefined);
    const responses = http2.createServer();
    responses.on("stream", (stream: http2.ServerHttp2Stream, headers) => {
      stream.on("error", () => undefined);
      let text = "";
      stream.on("data", (chunk) => (text += chunk));
      stream.on("end", async () => {
        const id = String(headers[REQUEST_ID_HEADER]);
        const path = String(headers[":path"]);
        const body = JSON.parse(text);
        callbacks.push({ id, path, body, method: String(headers[":method"]) });
        const allowed = active.get(id);
        if (!allowed) late.push(id);
        if (
          state.fullChat &&
          path === "/v1/positions" &&
          body.connector === "chatgpt"
        ) {
          stream.respond({ ":status": 409 });
          stream.end();
          return;
        }
        const storage = path === "/v1/storage-reads/sign";
        if (
          (state.refuseChatLoad &&
            body.connector === "chatgpt" &&
            path === "/v1/positions/load") ||
          (state.refuseLoad && path === "/v1/positions/load") ||
          (state.refusePosition && path === "/v1/positions") ||
          !allowed ||
          (storage && (state.refuse || !allowed.mayReadPath(body.uri)))
        ) {
          stream.respond({ ":status": 403 });
          stream.end();
          return;
        }
        if (
          (storage && state.holdSigning) ||
          (state.holdLoad && path === "/v1/positions/load") ||
          (state.holdPosition && path === "/v1/positions")
        ) {
          held.push(stream);
          return;
        }
        if (store && path === "/v1/positions") {
          const result = await store.save("owner:1", body);
          stream.respond({
            ":status":
              result.status === "conflict"
                ? 412
                : result.status === "ok"
                  ? 204
                  : 200,
          });
          stream.end(
            result.status === "behind"
              ? JSON.stringify(result.position)
              : undefined,
          );
          return;
        }
        stream.respond({ ":status": 200 });
        stream.end(
          path === "/v1/positions/list"
            ? JSON.stringify({ sources: [], next: null })
            : path === "/v1/positions/load"
              ? JSON.stringify(
                  store
                    ? await store.load("owner:1", body)
                    : state.savedPosition,
                )
              : path === "/v1/positions"
                ? undefined
                : JSON.stringify({ authorization: "Web3Signed " + TOKEN }),
        );
      });
    });
    const socket = net.connect(session.callbacksSocket);
    responses.emit("connection", socket);
    cleanup.push(async () => {
      await host.release(session.sessionId);
      requests.destroy();
      socket.destroy();
      responses.close();
    });
    let sequence = 0;
    function call(
      index = 0,
      message: unknown = tool("read_scope", {
        scope: grants[index]!.scopes[0],
      }),
      deadline = 12000,
      both = false,
    ) {
      const id = "request-" + ++sequence;
      const grant = grants[index]!;
      const connection = {
        id: TOKEN,
        granteeAddress: app.address,
        granteePublicKey: app.publicKey,
        grants: (both ? grants : [grant]).map((g) => ({
          grantId: g.id,
          scopes: g.scopes,
        })),
      };
      active.set(
        id,
        createHostedReadAccess({ ...secret, grants: connection.grants }),
      );
      const stream = requests.request({
        ":method": "POST",
        ":path": PERSON_MCP_PATH,
        [REQUEST_ID_HEADER]: id,
        [DEADLINE_HEADER]: String(deadline),
      });
      stream.on("error", () => undefined);
      let status = 0;
      let retryAfter: string | undefined;
      let activity: ActivityResult | undefined;
      let body = "";
      stream.on("response", (h) => {
        status = Number(h[":status"]);
        retryAfter = h["retry-after"];
        if (h[ACTIVITY_HEADER])
          activity = JSON.parse(
            Buffer.from(String(h[ACTIVITY_HEADER]), "base64url").toString(),
          );
      });
      stream.on("data", (chunk) => (body += chunk));
      const answer = new Promise<{
        status: number;
        retryAfter?: string;
        body: string;
        activity?: ActivityResult;
      }>((resolve) => {
        stream.on("close", () => {
          active.delete(id);
          resolve({ body, status, activity, retryAfter });
        });
      });
      stream.end(JSON.stringify({ message, connection }));
      return {
        answer,
        id,
        cancel: () => stream.close(http2.constants.NGHTTP2_CANCEL),
      };
    }
    return { call, session };
  }
  return {
    account,
    operations,
    callbacks,
    active,
    late,
    tokens,
    held,
    state,
    grants,
    assign,
    host,
    slot,
    output: () => output,
    exited: () => exited,
  };
}
const tool = (name: string, args: unknown) => ({
  jsonrpc: "2.0",
  id: 1,
  method: "tools/call",
  params: { name, arguments: args },
});

it("alternates two sandboxes on a single published chain through position nine", async () => {
  const shared = await hostedAccount();
  const table = createMemoryStateTable();
  const store = () => createStoredPositions(table, CODEC, KEYS.lookup);
  const hosts = await Promise.all([
    sandbox(shared, store()),
    sandbox(shared, store()),
  ]);
  const readers = await Promise.all(hosts.map((host) => host.assign()));
  for (let height = 1; height <= 9; height++) {
    const title = DATA + height;
    await shared.account.collect("chatgpt", {
      conversations: [{ id: "1", title }],
    });
    for (const reader of height === 1 ? readers : [readers[height % 2]!])
      expect((await reader.call().answer).body).toContain(title);
    expect(
      await store().load("owner:1", { connector: "chatgpt", namespace: "" }),
    ).toMatchObject({ logPosition: height });
  }
}, 20000);

it("waits for its owner, serves a signed read and saves its position on the callbacks socket", async () => {
  const s = await sandbox();
  expect(s.operations).toEqual(["assignment"]);
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  const { call, session } = await s.assign();
  const { answer, id } = call();
  const reply = await answer;
  expect(
    reply.body,
    JSON.stringify([s.output(), s.callbacks, s.account.remote.requests]),
  ).toContain(DATA);
  expect(reply.activity).toMatchObject({
    tool: "read_scope",
    outcome: "ok",
    sources: ["ChatGPT"],
  });
  expect(s.callbacks.every((c) => c.id === id)).toBe(true);
  expect(s.callbacks.map((c) => c.path)).toEqual(
    expect.arrayContaining([
      "/v1/storage-reads/sign",
      "/v1/cutover-reads/sign",
      "/v1/positions/load",
      "/v1/positions",
    ]),
  );
  expect(new Set(s.tokens)).toEqual(new Set(["Web3Signed " + TOKEN]));
  expect(s.account.remote.writes).toEqual([]);
  await s.host.release(session.sessionId);
  expect(await s.exited()).toBe(0);
  expect(s.operations).toEqual(["assignment", "ready"]);
});

it("stops a callback that outlives the MCP answer, even on normal completion", async () => {
  const { createLiveRequests } = await import("./live-requests.js");
  const requests = createLiveRequests();
  const signal = await requests.run(
    { id: "request-1", signal: new AbortController().signal },
    async (live) => live.signal,
  );
  expect(signal.aborted).toBe(true);
  expect(requests.current()).toBeUndefined();
});

it("names the source and the size limit without blocking other sources", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t1", name: "Blue in Green" }],
  });
  const { call } = await s.assign();
  s.state.tooLarge = true;
  const answer = await call().answer;
  expect(answer.activity, answer.body).toMatchObject({
    outcome: "failed",
    reason: "source_too_large",
  });
  expect(answer.body).toContain("ChatGPT");
  expect(answer.body).toContain("10 MB");
  s.state.tooLarge = false;
  expect((await call(1).answer).body).toContain("Blue in Green");
});

it("keeps concurrent grants separate and logs no marker from a token, query, or result", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA + " " + QUERY }],
  });
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t1", name: "Blue in Green" }],
  });
  const { call, session } = await s.assign();
  const chat = call(0, tool("search_personal_context", { query: QUERY }));
  const music = call(1);
  const [a, b] = await Promise.all([chat.answer, music.answer]);
  expect(a.body).toContain(DATA);
  expect(a.body).not.toContain("Blue in Green");
  expect(b.body).toContain("Blue in Green");
  expect(b.body).not.toContain(DATA);
  expect(a.activity).toMatchObject({ outcome: "ok", sources: ["ChatGPT"] });
  expect(b.activity).toMatchObject({ outcome: "ok", sources: ["Spotify"] });
  for (const { id, body } of s.callbacks) {
    if (body.uri)
      expect(body.uri).toContain(id === chat.id ? "chatgpt" : "spotify");
    if (body.connector)
      expect(body.connector).toBe(id === chat.id ? "chatgpt" : "spotify");
  }
  const denied = await call(0, tool("read_scope", { scope: MUSIC })).answer;
  expect(denied.activity).toMatchObject({
    outcome: "refused",
    reason: "not_granted",
  });
  expect(denied.body).not.toContain("Blue in Green");
  await s.host.release(session.sessionId);
  expect(await s.exited()).toBe(0);
  for (const marker of [
    DATA,
    TOKEN,
    QUERY,
    owner.address,
    CHAT,
    MUSIC,
    secret.secret,
  ])
    expect(s.output()).not.toContain(marker);
  for (const line of s.output().trim().split("\n")) {
    const { event, ...numbers } = JSON.parse(line);
    expect(["ready", "assigned", "request", "session-ended"]).toContain(event);
    expect(Object.values(numbers).every(Number.isFinite)).toBe(true);
  }
  expect(s.late).toEqual([]);
});

it("cannot borrow another live request ID for a callback after the original request ends", async () => {
  const { createLiveRequests } = await import("./live-requests.js");
  const requests = createLiveRequests();
  let release!: () => void;
  const delayed = new Promise<void>((resolve) => {
    release = resolve;
  });
  let callback: Promise<string | undefined>;
  const run = (id: string, fn: () => Promise<void>) =>
    requests.run({ id, signal: new AbortController().signal }, fn);
  await run("request-1", async () => {
    callback = delayed.then(() => requests.current()?.id);
  });
  await run("request-2", async () => {
    release();
    expect(await callback).toBeUndefined();
  });
});

it.each(["reset", "deadline", "session"])(
  "ends an in-flight storage read on %s",
  async (reason) => {
    const s = await sandbox();
    await s.account.collect("chatgpt", {
      conversations: [{ id: "1", title: DATA }],
    });
    const { call, session } = await s.assign();
    s.state.holdStorage = true;
    const request = call(0, undefined, reason === "deadline" ? 5000 : 10000);
    await vi.waitFor(() => expect(s.tokens.length).toBeGreaterThan(0), {
      timeout: 4000,
    });
    if (reason === "reset") request.cancel();
    if (reason === "session") await s.host.release(session.sessionId);
    const answer = await request.answer;
    expect(answer.status).toBe(reason === "deadline" ? 504 : 0);
    await vi.waitFor(
      () => expect(s.state.storageClosed).toBe(s.tokens.length),
      { timeout: 3000 },
    );
    if (reason === "session") expect(await s.exited()).toBe(0);
    expect(s.late).toEqual([]);
  },
);

it("reports a source that is still loading as retryable and closes its unfinished read", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  s.state.holdStorage = true;
  const { call } = await s.assign();
  const result = await call(0, undefined, 35000).answer;
  expect(result.status).toBe(200);
  expect(result.body).toContain("still loading");
  expect(result.activity).toMatchObject({
    reason: "source_loading",
    outcome: "failed",
  });
  await vi.waitFor(() => expect(s.state.storageClosed).toBeGreaterThan(0));
}, 45000);

it("opens a signed old file, then switches to the encrypted log and seals the file", async () => {
  const s = await sandbox();
  const old = "chatgpt.conversations";
  const receipt = s.account.remote.receipt;
  s.account.remote.receipt = null;
  s.grants[0] = await signedGrant(1, owner, builder, [old, CHAT]);
  await serveOldFile(s.account, owner, secret.secret, old);
  const { call } = await s.assign();
  const before = await call().answer;
  expect(
    before.body,
    JSON.stringify([s.output(), s.account.remote.requests]),
  ).toContain("oldgarden");
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  s.account.remote.receipt = receipt;
  expect(
    (await call(0, tool("read_scope", { scope: CHAT })).answer).body,
  ).toContain(DATA);
  expect((await call().answer).body).not.toContain("oldgarden");
});

it("checks the live builder and grant even for a forwarded handshake, with no write tool", async () => {
  const s = await sandbox();
  const { call } = await s.assign();
  const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };
  const tools = await call(0, list).answer;
  expect(tools.body).toContain("read_scope");
  expect(tools.body).not.toMatch(/"name":"(?:remember|forget)"/);
  expect(
    (await call(0, tool("remember", { text: DATA })).answer).body,
  ).toContain("not found");
  s.grants[0] = { ...s.grants[0]!, revokedAt: "2026-01-01T00:00:00.000Z" };
  expect((await call(0, list).answer).activity?.outcome).toBe("refused");
  expect(s.callbacks).toEqual([]);
});

it("refuses a signature from a different owner and never accepts a second assignment", async () => {
  const s = await sandbox();
  await expect(
    s.host.assign({
      slot: s.slot,
      secret: { ...secret, secret: await signOwnerMasterKey(app) },
    }),
  ).rejects.toMatchObject({ reason: "bad-secret" });
  expect(await s.exited()).toBe(0);
  expect(s.operations).toEqual(["assignment", "refuse"]);
  expect(s.output()).not.toContain(owner.address);
  await expect(s.assign()).rejects.toMatchObject({
    reason: "already-assigned",
  });
});

it("checks each new request against the live grant and refuses outages even after a good read", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  const { call } = await s.assign();
  expect((await call().answer).body).toContain(DATA);
  const count = s.callbacks.length;
  s.state.down = true;
  const unavailable = await call().answer;
  expect(unavailable.activity).toMatchObject({
    outcome: "failed",
    reason: "gateway_down",
  });
  expect(unavailable.body).toContain("Try again shortly");
  s.state.down = false;
  const good = s.grants[0]!;
  for (const grant of [
    { ...good, signature: "0x" + "11".repeat(65) },
    { ...good, revokedAt: "2026-01-01T00:00:00.000Z" },
    await signedGrant(1, owner, builder, [CHAT], 1n),
    await signedGrant(1, owner, await signedBuilder(server), [CHAT]),
  ]) {
    s.grants[0] = grant as typeof good;
    const answer = await call().answer;
    expect(answer.activity).toMatchObject({
      outcome: "refused",
      reason: "not_granted",
    });
    expect(answer.body).not.toContain(DATA);
  }
  expect(s.callbacks.length).toBe(count);
});

it("reports Gateway loss during the grant recheck before releasing data", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  const { call } = await s.assign();
  s.state.remainingGrantLookups = 1;
  const reply = await call().answer;
  expect(reply.body).not.toContain(DATA);
  expect(reply.body).toContain("Try again shortly");
  expect(reply.activity).toMatchObject({
    outcome: "failed",
    reason: "gateway_down",
  });
});

it("never reads unsigned and recovers when storage signing resumes", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  const { call } = await s.assign();
  s.state.refuse = true;
  const reply = await call().answer;
  expect(
    reply.body,
    JSON.stringify([reply.status, s.output(), s.callbacks.map((c) => c.path)]),
  ).toContain("Try again shortly");
  expect(s.callbacks.some((c) => c.path === "/v1/storage-reads/sign")).toBe(
    true,
  );
  expect(s.tokens).toEqual([]);
  s.state.refuse = false;
  expect((await call().answer).body).toContain(DATA);
});

it("resets outstanding callbacks and ignores a signature after cancellation", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  s.state.holdSigning = true;
  const { call } = await s.assign();
  const request = call();
  await vi.waitFor(() => expect(s.held.length).toBeGreaterThan(0), {
    timeout: 4000,
  });
  request.cancel();
  await request.answer;
  await vi.waitFor(() =>
    expect(s.held.every((stream) => stream.closed)).toBe(true),
  );
  expect(s.tokens).toEqual([]);
  expect(s.late).toEqual([]);
});

async function pendingPosition() {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  s.state.holdPosition = true;
  const { call } = await s.assign();
  const request = call();
  await vi.waitFor(() => expect(s.held.length).toBeGreaterThan(0), {
    timeout: 4000,
  });
  s.state.holdPosition = false;
  const revoke = () => {
    s.grants[0] = { ...s.grants[0]!, revokedAt: "2026-01-01T00:00:00.000Z" };
  };
  const release = (status: number, body?: unknown) => {
    for (const stream of s.held) {
      if (stream.closed || stream.headersSent) continue;
      stream.respond({ ":status": status });
      stream.end(JSON.stringify(body));
    }
  };
  return { s, call, request, revoke, release };
}

it("refuses a fork and checks the winning hash before reading a longer log", async () => {
  const { s, call, request, release } = await pendingPosition();
  const first = s.callbacks.find((c) => c.path === "/v1/positions")!.body;
  s.state.savedPosition = { ...first, logHash: "0x" + "a".repeat(64) };
  release(412);
  expect((await request.answer).body).not.toContain(DATA);
  await s.account.collect("chatgpt", {
    conversations: [{ id: "2", title: DATA + " next" }],
  });
  expect((await call().answer).body).not.toContain(DATA);
  expect(
    s.callbacks.filter((c) => c.path === "/v1/positions/load"),
  ).toHaveLength(2);
  expect(s.callbacks.filter((c) => c.path === "/v1/positions")).toHaveLength(1);
});

it("never retries a failed advance on a fork rejected by a late conflict", async () => {
  const { s, call, request, release } = await pendingPosition();
  for (const id of ["2", "3"])
    await s.account.collect("chatgpt", {
      conversations: [{ id, title: DATA + id }],
    });
  s.state.holdPosition = true;
  const next = call();
  await vi.waitFor(() => expect(s.held).toHaveLength(2));
  s.state.holdPosition = false;
  s.held[1]!.respond({ ":status": 503 });
  s.held[1]!.end();
  expect((await next.answer).body).not.toContain(DATA);
  const first = s.callbacks.find((c) => c.path === "/v1/positions")!.body;
  s.state.savedPosition = { ...first, logHash: "0x" + "a".repeat(64) };
  release(412);
  expect((await request.answer).body).not.toContain(DATA);

  s.state.savedPosition = null;
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t", name: "Blue in Green" }],
  });
  const music = call(1, tool("read_scope", { scope: MUSIC }), 12000, true);
  expect((await music.answer).body).toContain("Blue in Green");
  expect(
    s.callbacks
      .filter(
        (c) => c.path === "/v1/positions" && c.body.connector === "chatgpt",
      )
      .map((c) => c.body.logPosition),
  ).toEqual([1, 3]);
});

it("releases a behind answer and reloads before the next read", async () => {
  const { s, call, request, release } = await pendingPosition();
  const first = s.callbacks.find((c) => c.path === "/v1/positions")!.body;
  s.state.savedPosition = {
    ...first,
    logPosition: 2,
    logHash: "0x" + "a".repeat(64),
  };
  release(200, s.state.savedPosition);
  expect((await request.answer).body).toContain(DATA);
  expect((await call().answer).body).not.toContain(DATA);
  expect(
    s.callbacks.filter((c) => c.path === "/v1/positions/load"),
  ).toHaveLength(2);
});

it("withholds the answer and reports a full position store", async () => {
  const { request, release } = await pendingPosition();
  release(409);
  const reply = await request.answer;
  expect(reply.body).not.toContain(DATA);
  expect(reply.body).toContain("Source position limit");
});

it("withholds the answer when a grant ends during a position save", async () => {
  const { request, revoke, release } = await pendingPosition();
  revoke();
  release(204);
  const reply = await request.answer;
  expect(reply.body).not.toContain(DATA);
  expect(reply.activity?.outcome).toBe("refused");
});

it.each(["success", "failure"])(
  "starts the last grant lookup after local save cancellation and late %s",
  async (result) => {
    const { createPersonServer } = await import("./person-server.js");
    const { createCountingLogger } = await import("./log.js");
    const { createLiveRequests } = await import("./live-requests.js");
    const { account, grants } = await hostedAccount();
    await account.collect("chatgpt", {
      conversations: [{ id: "1", title: DATA }],
    });
    const requests = createLiveRequests();
    const grant = grants[0]!;
    const events: string[] = [];
    const sign = async () => ({ authorization: "Web3Signed " + TOKEN });
    const server = createPersonServer({
      settings: {
        gateway: { ...gatewayConfig, url: GATEWAY },
        storageUrl: STORAGE,
      },
      secret,
      requests,
      logger: createCountingLogger(),
      fetch: async (input, init) => {
        const url = new URL(String(input));
        if (url.pathname.startsWith("/v1/builders/"))
          return Response.json({ data: builder });
        if (url.pathname.startsWith("/v1/grants/")) {
          events.push("lookup");
          return Response.json({ data: grant });
        }
        return account.fetch(input, init);
      },
      callbacks: {
        signCutoverRead: sign,
        signStorageRead: sign,
        listPositions: async () => ({ sources: [], next: null }),
        loadPosition: async () => null,
        async savePosition(_, signal) {
          events.push("save");
          await once(signal, "abort");
          events.push("cancel");
          // Completion need not be synchronous with abort.
          await new Promise<void>((resolve) => setImmediate(resolve));
          events.push("settled");
          if (result === "failure") throw new Error("late refusal");
        },
      },
    });
    cleanup.push(() => server.close());
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const answer = requests.run(
        { id: "request-1", signal: new AbortController().signal },
        (live) =>
          server.answer(
            {
              connection: {
                id: TOKEN,
                granteeAddress: app.address,
                granteePublicKey: app.publicKey,
                grants: [{ grantId: grant.id, scopes: grant.scopes }],
              },
              message: tool("read_scope", { scope: CHAT }),
            },
            live,
          ),
      );
      await vi.waitFor(() => expect(events).toContain("save"), {
        timeout: 4000,
      });
      await vi.advanceTimersByTimeAsync(2000);
      const text = JSON.stringify((await answer).body);
      if (result === "failure") expect(text).not.toContain(DATA);
      else expect(text).toContain(DATA);
      expect(events.slice(events.indexOf("save"))).toEqual([
        "save",
        "cancel",
        "settled",
        "lookup",
      ]);
    } finally {
      vi.useRealTimers();
      requests.close();
    }
  },
);

it("drops data deleted by another request during a position save", async () => {
  const { s, call, request, release } = await pendingPosition();
  await new Promise((resolve) => setTimeout(resolve, 200));
  await s.account.deleteSource("chatgpt");
  const newer = await call().answer;
  expect(newer.status).toBe(200);
  expect(newer.body).not.toContain(DATA);
  expect(s.held[0]!.closed).toBe(false);
  release(204);
  expect((await request.answer).body).not.toContain(DATA);
});

it.each(["refuseLoad", "holdLoad"] as const)(
  "refuses a failed position lookup before storage and retries on a later request (%s)",
  async (mode) => {
    const s = await sandbox();
    await s.account.collect("chatgpt", {
      conversations: [{ id: "1", title: DATA }],
    });
    const { call } = await s.assign();
    s.state[mode] = true;
    const refused = await call().answer;
    expect(refused.body).not.toContain(DATA);
    expect(refused.activity).toMatchObject({
      outcome: "failed",
      reason: "gateway_down",
    });
    expect(s.account.remote.gets).toEqual([]);
    s.state[mode] = false;
    expect((await call().answer).body).toContain(DATA);
    const count = () =>
      s.callbacks.filter((c) => c.path === "/v1/positions/load").length;
    const before = count();
    expect((await call().answer).body).toContain(DATA);
    expect(count()).toBe(before);
  },
  20_000,
);

it("refuses the whole search when one position lookup failed", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: QUERY }],
  });
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t", name: QUERY + " " + DATA }],
  });
  const { call } = await s.assign();
  s.state.refuseChatLoad = true;
  const search = () =>
    call(0, tool("search_personal_context", { query: QUERY }), 12000, true)
      .answer;
  const reply = await search();
  expect(reply.activity?.outcome).toBe("failed");
  expect(reply.body).not.toContain(DATA);
  s.state.refuseChatLoad = false;
  expect((await search()).body).toContain(DATA);
});

it("isolates a full source from unrelated reads on the same connection", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: QUERY }],
  });
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t", name: DATA }],
  });
  const { call } = await s.assign();
  s.state.fullChat = true;
  const read = (scope: string) =>
    call(0, tool("read_scope", { scope }), 12000, true);
  expect((await read(CHAT).answer).body).toContain("position_limit");
  const music = read(MUSIC);
  expect((await music.answer).body).toContain(DATA);
  expect(
    s.callbacks.some(
      (c) =>
        c.id === music.id &&
        c.path === "/v1/positions" &&
        c.body.connector === "chatgpt",
    ),
  ).toBe(true);
  expect((await read(CHAT).answer).body).toContain("position_limit");
});

it("retries an unsaved position only on a request granted that source", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t1", name: "Blue in Green" }],
  });
  const { call } = await s.assign();
  s.state.refusePosition = true;
  expect((await call().answer).body).not.toContain(DATA);
  s.state.refusePosition = false;
  const music = call(1);
  expect((await music.answer).body).toContain("Blue in Green");
  const retry = call();
  expect((await retry.answer).body).toContain(DATA);
  const saved = s.callbacks.filter((c) => c.body.connector === "chatgpt");
  expect(saved.some((c) => c.id === music.id)).toBe(false);
  expect(saved.some((c) => c.id === retry.id)).toBe(true);
});

const position = {
  connector: "chatgpt",
  namespace: "",
  controlVersion: 1,
  logPosition: 0,
};
it.each([
  { positions: [null] },
  { positions: [{ ...position, connector: "bad.name" }] },
  { positions: [{ ...position, connector: "bad~name" }] },
  { positions: [{ ...position, namespace: "bad" }] },
  { positions: [{ ...position, controlVersion: -1 }] },
  { positions: [{ ...position, logPosition: 1.5 }] },
  { positions: [{ ...position, logHash: "bad" }] },
  { positions: [{ ...position, extra: 1 }] },
  { epoch: 0 },
  { epoch: 1000000000 },
  { epoch: 1.5 },
  { serverPublicKey: app.publicKey },
  { unexpected: true },
])("refuses a malformed handoff before ready (case %#)", async (bad) => {
  const s = await sandbox();
  await expect(
    s.host.assign({
      slot: s.slot,
      secret: { ...secret, ...bad } as OwnerHandoff,
    }),
  ).rejects.toMatchObject({ reason: "bad-secret" });
  expect(await s.exited()).toBe(0);
  expect(s.operations).toEqual(["assignment", "refuse"]);
});

it("rejects a JSON-RPC batch before either tool reads", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  const { call } = await s.assign();
  const read = tool("read_scope", { scope: CHAT });
  const reply = await call(0, [read, { ...read, id: 2 }]).answer;
  expect(JSON.parse(reply.body)).toMatchObject({
    jsonrpc: "2.0",
    id: null,
    error: { code: -32600, message: expect.stringMatching(/batch/i) },
  });
  expect(s.callbacks).toEqual([]);
});

it.each(["reset", "deadline", "refusal"])(
  "shares a load failure only while its starter is live (%s)",
  async (end) => {
    const s = await sandbox();
    await s.account.collect("chatgpt", {
      conversations: [{ id: "1", title: DATA }],
    });
    const { call } = await s.assign();
    s.state.holdSigning = true;
    const first = call(0, undefined, end === "deadline" ? 1500 : 10000);
    await vi.waitFor(() => expect(s.held.length).toBeGreaterThan(0), {
      timeout: 4000,
    });
    const count = s.account.remote.requests.length;
    const other = call();
    await vi.waitFor(() =>
      expect(s.account.remote.requests.length).toBeGreaterThan(count),
    );
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(
      s.callbacks.some(
        (c) => c.id === other.id && c.path === "/v1/storage-reads/sign",
      ),
    ).toBe(false);
    s.state.holdSigning = false;
    if (end === "reset") first.cancel();
    if (end === "refusal")
      for (const stream of s.held) {
        stream.respond({ ":status": 403 });
        stream.end();
      }
    const [a, b] = await Promise.all([first.answer, other.answer]);
    expect(a.body).not.toContain(DATA);
    if (end === "deadline") expect(a.status).toBe(504);
    if (end === "refusal") {
      expect(b.body).not.toContain(DATA);
      expect(
        s.callbacks.some(
          (c) => c.id === other.id && c.path === "/v1/storage-reads/sign",
        ),
      ).toBe(false);
    } else {
      expect(b.body).toContain(DATA);
      expect(
        s.callbacks.some(
          (c) => c.id === other.id && c.path === "/v1/storage-reads/sign",
        ),
      ).toBe(true);
    }
  },
);

it("bounds person loads and bodies and times out a queued read", async () => {
  const s = await sandbox();
  await s.account.collect("chatgpt", {
    conversations: [{ id: "1", title: DATA }],
  });
  await s.account.collect("spotify", {
    saved_tracks: [{ id: "t1", name: "song" }],
  });
  s.state.holdSigning = true;
  const { call } = await s.assign();
  const first = call();
  await vi.waitFor(() => expect(s.held.length).toBeGreaterThan(0), {
    timeout: 4000,
  });
  const queued = call(1, undefined, 500);
  expect(await queued.answer).toMatchObject({ status: 504, retryAfter: "1" });
  expect(
    s.callbacks.some(
      (c) => c.id === queued.id && c.path === "/v1/storage-reads/sign",
    ),
  ).toBe(false);
  first.cancel();
  await first.answer;
  s.state.holdSigning = false;
  expect((await call(1).answer).body).toContain("song");
  const { PERSON_READ_CONCURRENCY } = await import("./settings.js");
  expect(PERSON_READ_CONCURRENCY).toEqual({
    maxConcurrentLoads: 1,
    maxConcurrentBodies: 1,
  });
});
