// The hosted reader of a source that moved to record replication: the Gateway
// lists the old connection beside the new one, and only the new one may answer.
import {
  isStreamAead,
  openBytes,
} from "../../../core/src/stream-sync/stream-aead.js";
import { afterEach, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import {
  createHostedStreamReader,
  HostedReadError,
  type HostedGrant,
  type HostedSourcePosition,
  type HostedStreamReader,
  type HostedStreamReaderOptions,
} from "../../../core/src/localdb/hosted-reader.js";
import {
  reconnectScope,
  verifiedReconnect,
} from "../../../core/src/localdb/log-reconnect-evidence.js";
import {
  BlobOverLimitError,
  RegistryReadRefusedError,
  RegistryUnavailableError,
  createGatewayStreamSyncRegistry,
  type DownloadRoom,
} from "../../../core/src/stream-sync/index.js";
import {
  createGatewayHostedMoves,
  type HostedReplicationReadRequest,
} from "../../../core/src/localdb/hosted-moves-gateway.js";
import { CHAIN_ID, gatewayConfig } from "../mcp/signed-grants.test-utils.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import { createSignedMoves } from "./signed-moves.test-utils.js";
import {
  closeWorldDrivers,
  CONNECTOR,
  CONTROL,
  LOG,
  OWNER,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;
type Moves = NonNullable<HostedStreamReaderOptions["moves"]>;

const readers: HostedStreamReader[] = [];
afterEach(async () => {
  await Promise.all(readers.splice(0).map((reader) => reader.close()));
  await closeWorldDrivers();
});

const S = "s0";
const grant = (...connectors: string[]): HostedGrant => ({ connectors });
const link = (instance: string) => ({ connector: instance, namespace: "" });
const ask = {
  scope: `pdpp.${CONNECTOR}.${S}`,
  connection: null,
  cursor: null,
  legacyFile: false,
  isOwnerView: false,
};

const GATEWAY = "https://gateway.test";
const STORAGE = "https://storage.test";

/**
 * What a hosted server knows of moves: it signs each read, and checks the
 * Gateway's signature on each answer.
 */
function overTheWire(fx: Fixture) {
  const signer = privateKeyToAccount(`0x${"91".repeat(32)}`);
  const signed = createSignedMoves({
    moves: fx,
    cutover: fx.writer.deps.cutover!,
    gateway: fx.w.gateway,
    signer,
    owner: OWNER,
    origin: () => GATEWAY,
    chainId: CHAIN_ID,
    registry: gatewayConfig.contracts.dataRegistry as `0x${string}`,
  });
  const sent: HostedReplicationReadRequest["read"][] = [];
  const moves = createGatewayHostedMoves({
    gateway: { ...gatewayConfig, url: GATEWAY },
    gatewayReceiptSigner: signer.address,
    storage: { url: STORAGE },
    owner: OWNER,
    gatewayClient: { getServer: async () => null },
    async authorize({ read, aud, uri }) {
      sent.push(read);
      return `signed ${aud}${uri}`;
    },
    fetch: (async (input: URL | string, init?: RequestInit) => {
      const url = new URL(input);
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("Authorization")).toBe(
        `signed ${url.href}`,
      );
      return (await signed.answer(url)) ?? new Response(null, { status: 404 });
    }) as typeof fetch,
  });
  return { moves, sent };
}

async function hosted(
  fx: Fixture,
  options: Partial<HostedStreamReaderOptions> & {
    successor?: Moves["successor"];
  } = {},
) {
  const { successor, ...overrides } = options;
  const { moves, sent } = overTheWire(fx);
  const asked: string[] = [];
  const fetched: string[] = [];
  const positions: HostedSourcePosition[] = [];
  const reader = await createHostedStreamReader({
    driver: openBetterSqlite3(":memory:"),
    owner: OWNER,
    network: "test",
    registry: createGatewayStreamSyncRegistry({
      gatewayUrl: "https://gateway.test",
      ownerAddress: OWNER,
      fetch: fx.w.gateway.fetch,
    }),
    blobs: {
      governor: fx.w.innerBlobs.governor,
      async getBounded(key: string, room: DownloadRoom) {
        fetched.push(key);
        const bytes = await fx.w.innerBlobs.get(key);
        if (bytes && bytes.length > room.limit())
          throw new BlobOverLimitError(bytes.length);
        if (bytes) room.took(bytes.length);
        return bytes;
      },
    },
    keys: {
      namespaceHmac: async () => new Uint8Array(32),
      decrypt: async (_scope, bytes) =>
        isStreamAead(bytes) ? openBytes(new Uint8Array(32), bytes) : bytes,
    },
    logger: { info: () => {}, warn: () => {} },
    onPosition: (position) => positions.push(position),
    moves: {
      async successor(scope, signal) {
        asked.push(scope);
        return (successor ?? moves.successor)(scope, signal);
      },
      evidence: {
        ...moves.evidence,
        custody: (lifetime) => {
          const custody = moves.evidence.custody!(lifetime);
          return {
            create: () => Promise.reject(new Error("the reader wrote")),
            get(ref, signal) {
              fetched.push(`${lifetime}/${ref.cipherSha256}`);
              return custody.get(ref, signal);
            },
          };
        },
      },
    },
    ...overrides,
  });
  readers.push(reader);
  return { reader, asked, fetched, positions, sent };
}

const sourcesOf = (reader: HostedStreamReader, given = grant(CONNECTOR)) =>
  reader.forGrant(given).sources();

async function keysOf(reader: HostedStreamReader, given = grant(CONNECTOR)) {
  const page = await reader
    .forGrant(given)
    .recordsFor(link)
    .listRecords({ connectionId: CONNECTOR, stream: S, limit: 100 });
  return page.records.map(({ recordKey }) => recordKey);
}

async function refused(read: Promise<unknown>): Promise<HostedReadError> {
  const error = await read.then(
    (value) => {
      throw new Error(`the read answered ${JSON.stringify(value)}`);
    },
    (cause: unknown) => cause,
  );
  expect(error).toBeInstanceOf(HostedReadError);
  return error as HostedReadError;
}

async function bodyOf(decision: {
  kind: string;
  body?: ReadableStream<Uint8Array>;
}): Promise<unknown> {
  expect(decision.kind).toBe("view");
  return JSON.parse(await new Response(decision.body).text());
}

/** `before` in the old connection, which has not moved yet. */
async function legacy(before: readonly string[] = ["gone", "kept"]) {
  const fx = await cutoverFixture();
  for (const id of before) {
    await fx.writer.run(`run-${id}`, [{ stream: S, id, v: 1 }], {
      full: false,
    });
    await fx.writer.cycle();
  }
  return fx;
}

async function move(fx: Fixture): Promise<string> {
  const result = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (result.kind !== "activated") throw new Error(`no move: ${result.kind}`);
  await fx.writer.sync.apply();
  return result.lifetime;
}

/** One edit, one delete and one new record in the new connection. */
async function change(fx: Fixture): Promise<void> {
  await fx.writer.run(
    "after",
    [
      { stream: S, id: "kept", v: 2 },
      { stream: S, id: "gone", remove: true },
      { stream: S, id: "new", pad: 9000 },
    ],
    { full: false },
  );
  await fx.writer.cycle();
}

const namespaceOf = (lifetime: string) => lifetime.split("~").at(-1)!;

it("answers from the new connection what a device answers", async () => {
  const fx = await legacy();
  const lifetime = await move(fx);
  await change(fx);
  const device = await fx.peer({ dbFile: tempDbFile() });
  await device.sync.cycle();
  await device.sync.apply();
  const { reader, asked } = await hosted(fx);
  const reads = reader.forGrant(grant(CONNECTOR));

  const query = { connectionId: CONNECTOR, stream: S, withTotal: true };
  const mine = await reads.recordsFor(link).listRecords(query);
  expect(mine.records.map(({ recordKey }) => recordKey)).toEqual([
    "kept",
    "new",
  ]);
  expect(mine).toEqual(await device.sync.recordsFor(link).listRecords(query));
  const body = await bodyOf(await reads.resolve(ask));
  expect(body).toEqual(await bodyOf(await device.sync.resolver.resolve(ask)));
  expect(JSON.stringify(body)).not.toContain("gone");
  expect(await reads.listScopes({ canRead: () => true })).toEqual(
    await device.sync.listing.listScopes({ canRead: () => true }),
  );
  const versions = { scope: ask.scope, limit: 10, offset: 0 };
  expect(await reads.history.versions(versions)).toEqual(
    await device.sync.history.versions(versions),
  );
  const changes = {
    purpose: "listing" as const,
    instanceIds: [CONNECTOR],
    limit: 10,
  };
  expect((await reads.changesFor(link)(S, changes)).data).toEqual(
    (await device.sync.changesFor(link)(S, changes)).data,
  );
  const streamed: string[] = [];
  for await (const row of reads.recordsFor(link).streamRecords(CONNECTOR, S))
    streamed.push(row.recordKey);
  expect(streamed.sort()).toEqual(["kept", "new"]);

  expect(await sourcesOf(reader)).toMatchObject([
    {
      connector: CONNECTOR,
      namespace: namespaceOf(lifetime),
      state: "ready",
      position: {
        logPosition: fx.w.gateway.rowsOf(`${lifetime}.~log`),
      },
    },
  ]);
  // The first read asked about both rows. The move is final, so no later one did.
  expect(asked.sort()).toEqual([CONTROL, lifetime].sort());
});

it("serves accepted records and keeps only the last final position", async () => {
  const fx = await legacy();
  fx.awaitingFinality.add(1);
  const lifetime = await move(fx);
  const { reader, positions, asked } = await hosted(fx);
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
  expect(positions).toEqual([]);
  expect(await sourcesOf(reader)).toMatchObject([
    {
      state: "ready",
      position: { logPosition: 0 },
      accepted: { logPosition: 1 },
    },
  ]);
  // It can still be taken back, so each read asks again.
  expect(asked.filter((id) => id === CONTROL)).toHaveLength(2);

  // Finality alone changes no row of the listing.
  fx.awaitingFinality.delete(1);
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
  const first = { namespace: namespaceOf(lifetime), logPosition: 1 };
  expect(positions).toMatchObject([first]);
  asked.length = 0;

  await fx.writer.sync.apply();
  fx.awaitingFinality.add(2);
  await change(fx);
  expect(await keysOf(reader)).toEqual(["kept", "new"]);
  expect(await sourcesOf(reader)).toMatchObject([
    { position: first, accepted: { logPosition: 2 } },
  ]);
  expect(positions).toHaveLength(1);
  expect(asked).toEqual([]);
});

it("serves the old connection again when the move is taken back", async () => {
  const fx = await legacy();
  fx.awaitingFinality.add(1);
  await move(fx);
  const { reader } = await hosted(fx);
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
  fx.successors.delete(CONTROL);
  fx.lose(fx.attempts[0]!);
  expect(await sourcesOf(reader)).toMatchObject([
    { namespace: "", state: "ready", position: { logPosition: 2 } },
  ]);
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
});

it("does not take a withdrawn entry for a rollback", async () => {
  const fx = await legacy();
  const lifetime = await move(fx);
  fx.awaitingFinality.add(2);
  await change(fx);
  const { reader } = await hosted(fx);
  expect(await keysOf(reader)).toEqual(["kept", "new"]);
  const { scope, position } = fx.attempts.at(-1)!;
  expect([scope, position]).toEqual([`${lifetime}.~log`, 2]);
  fx.conflicted.add(fx.slotKey(scope, position));
  fx.w.gateway.versions.get(scope)!.pop();
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
});

it("asks and fetches nothing of a moved source for a grant of another", async () => {
  const fx = await legacy();
  await fx.writer.run("other", [{ stream: S, id: "theirs" }], {
    connector: "other",
  });
  await fx.writer.cycle();
  await move(fx);
  const { reader, asked, fetched } = await hosted(fx);
  expect(await sourcesOf(reader, grant("other"))).toMatchObject([
    { connector: "other", state: "ready" },
  ]);
  expect(asked).toEqual([]);
  expect(fetched.length).toBeGreaterThan(0);
  expect(fetched.every((name) => name.startsWith("pdpp.other~"))).toBe(true);
});

it("asks no successor of a source with one connection", async () => {
  const fx = await legacy();
  const { reader, asked } = await hosted(fx);
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
  expect(asked).toEqual([]);
});

it("drops its copy of the old connection when the source moves", async () => {
  const fx = await legacy();
  const driver = openBetterSqlite3(":memory:");
  const { reader } = await hosted(fx, { driver });
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);
  const streaming = reader
    .forGrant(grant(CONNECTOR))
    .recordsFor(link)
    .streamRecords(CONNECTOR, S);
  expect((await streaming.next()).value).toMatchObject({ recordKey: "gone" });

  const lifetime = await move(fx);
  await change(fx);
  expect(await keysOf(reader)).toEqual(["kept", "new"]);
  expect(
    await driver.query("SELECT 1 FROM records WHERE connection_id=?", [
      CONTROL,
    ]),
  ).toEqual([]);
  // A stream of the old copy must not end as if that were all of it.
  await expect(
    (async () => {
      for await (const row of streaming) expect(row).toBeUndefined();
    })(),
  ).rejects.toMatchObject({ errorCode: "READ_CHANGED" });
  expect(
    reader.isNewest([
      {
        connector: CONNECTOR,
        namespace: namespaceOf(lifetime),
        state: "ready",
        position: {
          connector: CONNECTOR,
          namespace: namespaceOf(lifetime),
          controlVersion: 1,
          logPosition: 2,
          logHash: fx.w.gateway.versions
            .get(`${lifetime}.~log`)!
            .at(-1)!
            .dataHash.toLowerCase(),
        },
      },
    ]),
  ).toBe(true);
});

/** The owner deletes the moved source, and its objects are confirmed gone. */
async function erase(fx: Fixture, lifetime: string): Promise<void> {
  await fx.writer.sync.deleter.requestConnectionDelete(CONNECTOR);
  await fx.writer.sync.deleter.resumeDeletes();
  await fx.writer.db.batch([
    {
      sql: "UPDATE log_cutovers SET erased_at_version=? WHERE lifetime=?",
      params: [fx.w.gateway.rowsOf(lifetime), lifetime],
    },
  ]);
}

it("says deleted after an erase, and then serves only what was connected again", async () => {
  const fx = await legacy();
  const lifetime = await move(fx);
  const { reader } = await hosted(fx);
  expect(await keysOf(reader)).toEqual(["gone", "kept"]);

  await erase(fx, lifetime);
  expect(await sourcesOf(reader)).toMatchObject([
    { namespace: namespaceOf(lifetime), state: "deleted" },
  ]);
  expect((await refused(keysOf(reader))).errorCode).toBe("SOURCE_DELETED");
  expect(
    await reader.forGrant(grant(CONNECTOR)).resolve(ask),
  ).not.toMatchObject({ kind: "view" });

  await fx.writer.run("again", [{ stream: S, id: "fresh" }], {
    connect: true,
  });
  await fx.writer.cycle();
  const again = reconnectScope(
    CONNECTOR,
    lifetime,
    fx.w.gateway.rowsOf(lifetime),
  );
  expect(await keysOf(reader)).toEqual(["fresh"]);
  expect(await sourcesOf(reader)).toMatchObject([
    { namespace: again.ns, state: "ready" },
  ]);
  // A reader that saw none of it before reaches the same source.
  const { reader: later } = await hosted(fx);
  expect(await keysOf(later)).toEqual(["fresh"]);
});

it("finds a reconnected source whose writer was removed after it was final", async () => {
  const fx = await legacy();
  const lifetime = await move(fx);
  await erase(fx, lifetime);
  await fx.writer.run("again", [{ stream: S, id: "fresh" }], {
    connect: true,
  });
  await fx.writer.cycle();
  const { replication } = fx.writer.deps.cutover!;
  const next = reconnectScope(
    CONNECTOR,
    lifetime,
    fx.w.gateway.rowsOf(lifetime),
  );
  const slot = { owner: OWNER, scope: next.log, position: 1, generation: 1 };
  const verify = async () =>
    verifiedReconnect(
      replication,
      slot,
      next.lifetime,
      await replication.readSlot(slot),
    );
  fx.authority.revoked = true;
  expect(await verify()).toMatchObject({ scope: next.log, position: 1 });
  fx.awaitingFinality.add(1);
  expect(await verify()).toBeNull();
});

it.each([
  [
    "unverified",
    new Error("Unverified replication successor"),
    { reason: "invalid_data", retryable: false },
  ],
  [
    "refused",
    new RegistryReadRefusedError("no", 403),
    { reason: "gateway_refused", retryable: false },
  ],
  [
    "unreachable",
    new RegistryUnavailableError("down"),
    { reason: "gateway_unavailable", retryable: true },
  ],
])(
  "fails the read when the answer about a move is %s",
  async (_name, error, status) => {
    const fx = await legacy();
    await move(fx);
    let isBroken = true;
    const { reads } = fx.writer.deps.cutover!;
    const { reader, fetched } = await hosted(fx, {
      successor: (scope) =>
        isBroken ? Promise.reject(error) : reads.successor(scope),
    });
    for (const source of await sourcesOf(reader))
      expect(source).toMatchObject({ state: "failed", ...status });
    await refused(keysOf(reader));
    await refused(reader.forGrant(grant(CONNECTOR)).resolve(ask));
    expect(fetched).toEqual([]);
    isBroken = false;
    expect(await keysOf(reader)).toEqual(["gone", "kept"]);
  },
);

const oldHead = (
  fx: Fixture,
  logPosition: number,
  logHash?: string,
): HostedSourcePosition => ({
  connector: CONNECTOR,
  namespace: "",
  controlVersion: 1,
  logPosition,
  logHash:
    logHash ??
    fx.w.gateway.versions.get(LOG)?.[logPosition - 1]?.dataHash.toLowerCase(),
});

it("holds a floor on the old connection against where it ended", async () => {
  const fx = await legacy();
  await move(fx);
  const { reader } = await hosted(fx);
  const at = (floor: HostedSourcePosition) =>
    sourcesOf(reader, { ...grant(CONNECTOR), floors: [floor] });
  expect(await at(oldHead(fx, 2))).toMatchObject([{ state: "ready" }]);
  expect(await at(oldHead(fx, 1))).toMatchObject([{ state: "ready" }]);
  for (const lost of [oldHead(fx, 3), oldHead(fx, 2, `0x${"ab".repeat(32)}`)])
    expect(await at(lost)).toMatchObject([
      { state: "failed", reason: "behind_floor" },
    ]);
});

it("holds a saved position of the old connection against where it ended", async () => {
  const fx = await legacy();
  await move(fx);
  const run = async (saved: HostedSourcePosition) => {
    const loads: string[] = [];
    const released: string[] = [];
    const { reader } = await hosted(fx, {
      async loadPosition({ namespace }) {
        loads.push(namespace);
        return namespace === "" ? saved : null;
      },
      onPositionForgotten: ({ namespace }) => released.push(namespace),
    });
    return { reader, loads, released };
  };
  const good = await run(oldHead(fx, 2));
  expect(await keysOf(good.reader)).toEqual(["gone", "kept"]);
  expect(await keysOf(good.reader)).toEqual(["gone", "kept"]);
  expect(good.loads.filter((namespace) => namespace === "")).toHaveLength(1);
  expect(good.released).toContain("");
  const bad = await run(oldHead(fx, 3));
  const error = await refused(keysOf(bad.reader));
  expect(error.sources).toMatchObject([
    { state: "failed", reason: "rolled_back" },
  ]);
});

it("refuses a position the reader itself read past the end of the move", async () => {
  const fx = await legacy();
  await move(fx);
  const { reader } = await hosted(fx, { knownPositions: [oldHead(fx, 3)] });
  expect(await sourcesOf(reader)).toMatchObject([
    { state: "failed", reason: "rolled_back" },
  ]);
});

it("refuses an object above the limits before it asks for it", async () => {
  const fx = await legacy();
  await move(fx);
  await fx.writer.run("big", [{ stream: S, id: "big", pad: 60_000 }], {
    full: false,
  });
  await fx.writer.cycle();
  const { reader, fetched } = await hosted(fx, { maxSourceBytes: 20_000 });
  expect(await sourcesOf(reader)).toMatchObject([{ state: "too_large" }]);
  const big = Math.max(...[...fx.objects.values()].map(({ length }) => length));
  expect(big).toBeGreaterThan(20_000);
  for (const name of fetched)
    expect(fx.objects.get(name)?.length ?? 0).toBeLessThan(20_000);
});

it("counts each object of a moved source once", async () => {
  const fx = await legacy();
  await move(fx);
  await change(fx);
  const total = [...fx.objects.values()].reduce(
    (sum, { length }) => sum + length,
    0,
  );
  const { reader } = await hosted(fx, {
    maxSourceBytes: total,
    maxTotalBytes: total,
  });
  expect(await keysOf(reader)).toEqual(["kept", "new"]);
  expect(await keysOf(reader)).toEqual(["kept", "new"]);
});
