import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import http2 from "node:http2";
import { createConnection, createServer, type AddressInfo } from "node:net";
import { parseWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { createHostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import { createVersionInventoryClient } from "@opendatalabs/personal-server-ts-core/additions";
import { createGatewayCutoverReads } from "@opendatalabs/personal-server-ts-core/localdb";
import type { RequestSigner } from "@opendatalabs/personal-server-ts-core/signing";
import { createStorageLifetimeCustody } from "@opendatalabs/personal-server-ts-core/stream-sync";
import { recoverMessageAddress } from "viem";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ReplicationRead } from "../contracts/replication-read.js";
import { deriveEnclaveIdentity, userPsId } from "../keys/index.js";
import { createFakeKeyDeriver, FAKE_CHAIN_ID } from "../testing/fake-keys.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { createStoredPositions } from "../state/positions.js";
import { CODEC, KEYS } from "../state/sign-in.test-utils.js";
import { deferred } from "./clock.test-utils.js";
import { createDynamoStateTable } from "../state/dynamo.js";
import { createCallbacks, type CallbacksOptions } from "./callbacks.js";

const OWNER = `0x${"a1".repeat(20)}` as const;
const OTHER = `0x${"b2".repeat(20)}` as const;
const REQUEST = "11111111-1111-4111-8111-111111111111";
const OTHERS_REQUEST = "22222222-2222-4222-8222-222222222222";
const person = { owner: OWNER, chainId: FAKE_CHAIN_ID, epoch: 3 };
const SEGMENT = `s-${"1".repeat(64)}`;
const position = {
  connector: "github",
  namespace: "",
  controlVersion: 1,
  logPosition: 2,
};
const path = (owner: string, scope: string, name: string) =>
  `/v1/chains/${FAKE_CHAIN_ID}/blobs/${owner}/${encodeURIComponent(scope)}/${name}`;
const CONTROL = path(OWNER, "pdpp.github~", `h-${"1".repeat(64)}`);

const keys = createFakeKeyDeriver();
let deriving: (() => Promise<void>) | undefined;
const slowKeys = {
  ...keys,
  deriveKey: async (...args: Parameters<typeof keys.deriveKey>) => {
    await deriving?.();
    return keys.deriveKey(...args);
  },
};
const savePosition = vi.fn<CallbacksOptions["savePosition"]>(() => ({
  status: "ok",
}));
const loadPosition = vi.fn<CallbacksOptions["loadPosition"]>(
  async () => position,
);
const listPositions = vi.fn<CallbacksOptions["listPositions"]>();
const report = Object.assign(vi.fn(), { takeCounts: () => ({}) });
let callbacks: ReturnType<typeof createCallbacks>;
let client: http2.ClientHttp2Session;
let server: http2.Http2Server;
let close: () => void;

beforeEach(async () => {
  deriving = undefined;
  savePosition.mockClear();
  loadPosition.mockClear();
  listPositions.mockImplementation(async () => ({
    sources: ["github", "spotify", "vana-system-x"].map((connector) => ({
      connector,
      namespace: "",
    })),
    next: null,
  }));
  report.mockClear();
  callbacks = createCallbacks({
    keys: slowKeys,
    storageUrl: "https://storage.example",
    gatewayUrl: "https://gateway.example",
    person,
    savePosition,
    listPositions,
    loadPosition,
    report,
  });
  server = http2.createServer(callbacks.handle);
  const tcp = createServer((socket) => server.emit("connection", socket));
  await new Promise<void>((resolve) => tcp.listen(0, "127.0.0.1", resolve));
  const { port } = tcp.address() as AddressInfo;
  client = http2.connect("http://front", {
    createConnection: () => createConnection(port, "127.0.0.1"),
  });
  close = () => {
    client.destroy();
    tcp.close();
  };
});
afterEach(() => close());

const access = (...scopes: string[]) =>
  createHostedReadAccess({
    owner: OWNER,
    chainId: FAKE_CHAIN_ID,
    grants: [{ scopes }],
  });

async function call(
  method: string,
  uri: string,
  body?: unknown,
  requestId: string | undefined = REQUEST,
) {
  const stream = client.request({
    ":method": method,
    ":path": uri,
    [method === "PUT" ? "x-vana-position-permit" : "x-vana-request-id"]:
      requestId,
  });
  let status = 0;
  stream.on("response", (headers) => (status = headers[":status"]!));
  stream.end(typeof body === "string" ? body : JSON.stringify(body));
  let text = "";
  for await (const chunk of stream.setEncoding("utf8")) text += chunk;
  return { status, text };
}
const signRead = (uri: string, requestId = REQUEST, method = "GET") =>
  call("POST", "/v1/storage-reads/sign", { method, uri }, requestId);

it("signs a read of a granted source with this person's server key", async () => {
  callbacks.begin(REQUEST, access("github.profile"));
  const { status, text } = await signRead(CONTROL);
  expect(status).toBe(200);
  const { authorization } = JSON.parse(text);
  const { payloadBase64, payload, signature } =
    await parseWeb3SignedHeader(authorization);
  const server = await deriveEnclaveIdentity(
    keys,
    userPsId(FAKE_CHAIN_ID, OWNER),
    person.epoch,
  );
  const signer = await recoverMessageAddress({
    message: payloadBase64,
    signature,
  });
  expect(signer).toBe(server.address);
  expect(payload).toMatchObject({
    aud: "https://storage.example",
    method: "GET",
    uri: CONTROL,
  });
  expect(report).not.toHaveBeenCalled();
});

it("signs the switch status, which names only this owner", async () => {
  callbacks.begin(REQUEST, access("github.profile"));
  const { text } = await call("POST", "/v1/cutover-reads/sign", {
    uri: "/v1/anything",
  });
  const { payload } = await parseWeb3SignedHeader(
    JSON.parse(text).authorization,
  );
  expect(payload).toMatchObject({
    aud: "https://gateway.example",
    uri: `/v1/data/stream-cutover/status?ownerAddress=${OWNER}`,
  });
});

const LOG = "pdpp.github~.~log";
const HASH = `0x${"ab".repeat(32)}`;
const signReplication = (body: unknown) =>
  call("POST", "/v1/replication-reads/sign", body);

/** What a device asks for, so the signed text is the text it sends. */
async function deviceRequest(
  origin: string,
  ask: (io: {
    requestSigner: RequestSigner;
    fetch: typeof fetch;
  }) => Promise<unknown>,
) {
  const signRequest = vi.fn<RequestSigner["signRequest"]>(async () => "x");
  const fetch = vi.fn(async () => new Response("{}", { status: 500 }));
  await expect(
    ask({ requestSigner: { signRequest }, fetch }),
  ).rejects.toThrow();
  const [{ aud, method, uri }] = signRequest.mock.calls[0]!;
  expect(fetch.mock.calls).toHaveLength(1);
  expect(aud).toBe(origin);
  return { aud, method: method ?? "GET", uri };
}
const inventory = (io: { requestSigner: RequestSigner; fetch: typeof fetch }) =>
  createVersionInventoryClient({
    gatewayUrl: "https://gateway.example",
    ownerAddress: OWNER,
    ownerSigner: io.requestSigner,
    fetch: io.fetch,
  });

it.each([
  [
    { kind: "successor", scope: "pdpp.github~" },
    "https://gateway.example",
    (io) =>
      createGatewayCutoverReads({
        origin: "https://gateway.example",
        ownerAddress: OWNER,
        verifySuccessor: async () => null as never,
        ...io,
      }).successor("pdpp.github~"),
  ],
  [
    { kind: "head", scope: LOG },
    "https://gateway.example",
    (io) => inventory(io).signedHead(LOG),
  ],
  [
    { kind: "versions", scope: LOG, after: "100", limit: 100 },
    "https://gateway.example",
    (io) => inventory(io).page(LOG, { after: "100", limit: 100 }),
  ],
  [
    { kind: "object", lifetime: "pdpp.github~", cipherSha256: HASH },
    "https://storage.example",
    (io) =>
      createStorageLifetimeCustody({
        endpoint: "https://storage.example",
        chainId: FAKE_CHAIN_ID,
        ownerAddress: OWNER,
        lifetime: "pdpp.github~",
        ...io,
      }).get({ cipherSha256: HASH as `0x${string}`, sizeBytes: 1 }),
  ],
] satisfies [ReplicationRead, string, Parameters<typeof deviceRequest>[1]][])(
  "signs exactly the read a device sends: %o",
  async (read, origin, ask) => {
    callbacks.begin(REQUEST, access("github.profile"));
    const { status, text } = await signReplication(read);
    expect(status).toBe(200);
    const { payload } = await parseWeb3SignedHeader(
      JSON.parse(text).authorization,
    );
    expect(payload).toMatchObject(await deviceRequest(origin, ask));
  },
);

it.each([
  ["a source without a grant", { kind: "head", scope: "pdpp.spotify~.~log" }],
  [
    "an object of a source without a grant",
    { kind: "object", lifetime: "pdpp.spotify~", cipherSha256: HASH },
  ],
  [
    "this server's own records",
    { kind: "successor", scope: "pdpp.vana-system-x~" },
  ],
  ["another stream", { kind: "head", scope: "pdpp.github~.profile" }],
  ["a log as a connection", { kind: "successor", scope: LOG }],
  ["a connection as a log", { kind: "head", scope: "pdpp.github~" }],
  ["an unknown kind", { kind: "erase", scope: LOG }],
  ["an owner", { kind: "head", scope: LOG, owner: OTHER }],
  ["a uri", { kind: "head", scope: LOG, uri: CONTROL }],
  ["a larger page", { kind: "versions", scope: LOG, after: "0", limit: 101 }],
  [
    "a position that is not a number",
    { kind: "versions", scope: LOG, after: "0&user=x", limit: 1 },
  ],
  [
    "an object that is not a hash",
    { kind: "object", lifetime: "pdpp.github~", cipherSha256: "0x../.." },
  ],
  ["nothing", null],
])("signs no replication read that names %s", async (_, read) => {
  callbacks.begin(REQUEST, access("github.profile"));
  deriving = vi.fn(async () => undefined);
  expect(await signReplication(read)).toEqual({ status: 403, text: "" });
  expect(deriving).not.toHaveBeenCalled();
});

it("keeps a replication signature back when its request ends", async () => {
  const read = { kind: "head", scope: LOG };
  expect((await signReplication(read)).status).toBe(403);
  const end = callbacks.begin(REQUEST, access("github.profile"));
  deriving = async () => end();
  expect(await signReplication(read)).toEqual({ status: 403, text: "" });
});

// Attack row 19.
it.each([
  ["another owner's path", path(OTHER, "pdpp.github~", SEGMENT)],
  ["a source without a grant", path(OWNER, "pdpp.spotify~", SEGMENT)],
  ["an old file without a grant", path(OWNER, "spotify.profile", "1")],
  ["this server's own records", path(OWNER, "vana-system-x", "1")],
  ["an encoded way up", `${CONTROL}/..%2f..`],
  ["a query", `${CONTROL}?x=1`],
  ["another origin", `https://other.example${CONTROL}`],
])("refuses %s, with no signature and no text", async (_, uri) => {
  callbacks.begin(REQUEST, access("github.profile"));
  deriving = vi.fn(async () => undefined);
  expect(await signRead(uri)).toEqual({ status: 403, text: "" });
  expect(deriving).not.toHaveBeenCalled();
  expect(report).toHaveBeenCalledExactlyOnceWith("callback-refused", {
    status: 403,
  });
});

it("refuses a write, and a request that is not under way here", async () => {
  callbacks.begin(REQUEST, access("github.profile"));
  expect((await signRead(CONTROL, REQUEST, "PUT")).status).toBe(403);
  expect((await signRead(CONTROL, OTHERS_REQUEST)).status).toBe(403);
  expect((await signRead(CONTROL, "")).status).toBe(403);
  const cutover = "/v1/cutover-reads/sign";
  expect((await call("POST", cutover, {}, OTHERS_REQUEST)).status).toBe(403);
});

it("gives each request only its own grants", async () => {
  callbacks.begin(REQUEST, access("spotify.profile"));
  callbacks.begin(OTHERS_REQUEST, access("github.profile"));
  expect((await signRead(CONTROL, REQUEST)).status).toBe(403);
  expect((await signRead(CONTROL, OTHERS_REQUEST)).status).toBe(200);
});

it("keeps a signature back when the request ends while it is made", async () => {
  const end = callbacks.begin(REQUEST, access("github.profile"));
  deriving = async () => end();
  expect(await signRead(CONTROL)).toEqual({ status: 403, text: "" });
});

it("loads a position only for a live grant, including at delivery", async () => {
  const end = callbacks.begin(REQUEST, access("github.profile"));
  const load = (connector: string) =>
    call("POST", "/v1/positions/load", { connector, namespace: "" });
  expect((await load("spotify")).status).toBe(403);
  expect((await load("")).status).toBe(400);
  expect(loadPosition).not.toHaveBeenCalled();
  expect(JSON.parse((await load("github")).text).position).toEqual(position);
  loadPosition.mockImplementationOnce(async () => {
    end();
    return position;
  });
  expect(await load("github")).toEqual({ status: 403, text: "" });
});

it.each(["load", "list"])(
  "cancels every DynamoDB request for a position %s",
  async (operation) => {
    const client = new DynamoDBClient({ region: "local" });
    const send = vi.spyOn(client, "send");
    const store = createStoredPositions(
      createDynamoStateTable(client, "test"),
      CODEC,
      KEYS.lookup,
    );
    const end = callbacks.begin(REQUEST, access("github.profile"));
    if (operation === "list") {
      send.mockResolvedValueOnce({
        LastEvaluatedKey: { pk: { S: "p" }, sk: { S: "s" } },
      });
      listPositions.mockImplementationOnce((cursor, signal) =>
        store.list("owner:3", cursor, signal),
      );
    } else {
      loadPosition.mockImplementationOnce(async (source, signal) =>
        store.load("owner:3", source, signal),
      );
    }
    send.mockImplementationOnce(async () => {
      end();
      return {};
    });
    const body =
      operation === "load"
        ? { connector: "github", namespace: "" }
        : { cursor: null };
    const result = await call("POST", "/v1/positions/" + operation, body);
    expect(result.status).toBe(403);
    expect(send).toHaveBeenCalledTimes(operation === "list" ? 2 : 1);
    for (const [, options] of send.mock.calls)
      expect(options).toMatchObject({ abortSignal: { aborted: true } });
    client.destroy();
  },
);

it("remembers a position of a granted source only", async () => {
  const end = callbacks.begin(REQUEST, access("github.profile"));
  const { permit } = JSON.parse(
    (
      await call("POST", "/v1/positions/load", {
        connector: "github",
        namespace: "",
      })
    ).text,
  );
  end();
  const save = (value: unknown, id = permit) =>
    call("PUT", "/v1/positions", value, id);
  expect(await save(position)).toEqual({
    status: 200,
    text: JSON.stringify("ok"),
  });
  expect(savePosition).toHaveBeenCalledExactlyOnceWith(
    position,
    expect.any(Object),
  );
  expect((await save({ ...position, connector: "spotify" })).status).toBe(403);
  expect((await save({ ...position, extra: 1 })).status).toBe(400);
  expect((await save(position, OTHERS_REQUEST)).status).toBe(403);
  expect(savePosition).toHaveBeenCalledOnce();
});

it("refuses a large body, a broken one and an unknown route", async () => {
  callbacks.begin(REQUEST, access("github.profile"));
  const sign = "/v1/storage-reads/sign";
  expect((await call("POST", sign, "x".repeat(17 * 1024))).status).toBe(400);
  expect((await call("POST", sign, "{")).status).toBe(400);
  expect((await call("GET", sign)).status).toBe(404);
});

it("lists only source IDs of the live grant", async () => {
  const end = callbacks.begin(REQUEST, access("github.profile"));
  const list = () => call("POST", "/v1/positions/list", { cursor: null });
  expect(JSON.parse((await list()).text)).toEqual({
    sources: [{ connector: "github", namespace: "" }],
    next: null,
  });
  end();
  expect((await list()).status).toBe(403);
  callbacks.begin(REQUEST, access("*"));
  expect((await list()).text).not.toContain("vana-system-x");
});

it("excludes reserved sources from wildcard position callbacks", async () => {
  callbacks.begin(REQUEST, access("*"));
  const source = { connector: "vana-system-x", namespace: "" };
  expect
    .soft((await call("POST", "/v1/positions/load", source)).status)
    .toBe(403);
  expect(
    (await call("PUT", "/v1/positions", { ...position, ...source })).status,
  ).toBe(403);
});

it("cancels background saves when the callback channel closes", async () => {
  const table = createMemoryStateTable();
  const writes = vi.spyOn(table, "write");
  const reading = deferred<void>();
  const release = deferred<void>();
  const finished = deferred<void>();
  vi.spyOn(table, "get").mockImplementationOnce(async () => {
    reading.resolve();
    await release.promise;
    return null;
  });
  const positions = createStoredPositions(table, CODEC, KEYS.lookup);
  savePosition.mockImplementationOnce(async (value, options) => {
    try {
      return await positions.save("owner:3", value, options);
    } finally {
      finished.resolve();
    }
  });
  const end = callbacks.begin(REQUEST, access("github.profile"));
  const { permit } = JSON.parse(
    (
      await call("POST", "/v1/positions/load", {
        connector: "github",
        namespace: "",
      })
    ).text,
  );
  end();
  const closed = deferred<void>();
  server.once("stream", (stream) =>
    stream.once("close", () => closed.resolve()),
  );
  const result = call("PUT", "/v1/positions", position, permit).catch(
    () => null,
  );
  await reading.promise;
  client.destroy();
  await closed.promise;
  release.resolve();
  await finished.promise;
  await result;
  expect(writes).not.toHaveBeenCalled();
});
