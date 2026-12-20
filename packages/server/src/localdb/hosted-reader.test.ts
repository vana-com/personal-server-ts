// The read-only reader of a server that holds nothing between runs, against
// logs that real devices published. The gateway and the storage it is given
// record every request, and every write on them throws.
import { createKeyring } from "@opendatalabs/vana-sdk/browser";
import {
  controlScope,
  logScope,
  streamScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { afterEach, describe, expect, it } from "vitest";
import {
  createHostedStreamReader,
  HostedReadError,
  type HostedGrant,
  type HostedSourcePosition,
  type HostedSourceStatus,
  type HostedStreamReader,
  type HostedStreamReaderOptions,
} from "../../../core/src/localdb/hosted-reader.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/index.js";
import { createStreamSyncKeyPorts } from "../../../core/src/stream-sync/crypto.js";
import {
  BlobOverLimitError,
  createGatewayStreamSyncRegistry,
  type DownloadRoom,
} from "../../../core/src/stream-sync/index.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  LOG,
  OWNER,
  sName,
  world,
} from "./log-world.test-utils.js";

type World = Awaited<ReturnType<typeof world>>;
type ListRows = HostedStreamReaderOptions["registry"]["listOwnerRows"];
type Device = Awaited<ReturnType<World["device"]>>;

const OTHER = "other";
const s = sName(0);
const scopeOf = (stream: string, connector = CONNECTOR) =>
  streamScope(connector, "", stream);
const grant = (...connectors: string[]): HostedGrant => ({ connectors });
const ask = (stream = s, connector = CONNECTOR) => ({
  scope: scopeOf(stream, connector),
  connection: null,
  cursor: null,
  legacyFile: false,
  isOwnerView: false,
});
const link = (instance: string) => ({ connector: instance, namespace: "" });
const canRead = () => true;

const CHUNK = 500;

const readers: HostedStreamReader[] = [];
afterEach(async () => {
  await Promise.all(readers.splice(0).map((reader) => reader.close()));
  await closeWorldDrivers();
});

/** A reader of the world's owner, and what it asked the gateway and storage. */
async function hosted(
  w: World,
  options: Partial<HostedStreamReaderOptions> & {
    onList?: () => Promise<void> | void;
    wrapList?: (list: ListRows) => ListRows;
    onGet?: (key: string) => Promise<Uint8Array | null | undefined>;
    /** Storage does not say how long an object is. */
    undeclared?: boolean;
  } = {},
) {
  const { onList, wrapList, onGet, undeclared, ...overrides } = options;
  /** The bytes that arrived of each object. */
  const received = new Map<string, number>();
  const requests: string[] = [];
  const gets: string[] = [];
  const writes: string[] = [];
  const refuse = (what: string) => async (): Promise<never> => {
    writes.push(what);
    throw new Error(`the reader tried to ${what}`);
  };
  const gateway = createGatewayStreamSyncRegistry({
    gatewayUrl: "https://gateway.test",
    ownerAddress: OWNER,
    fetch: (async (input: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      if (method !== "GET") return refuse(method)();
      requests.push(new URL(input).pathname);
      await onList?.();
      return w.gateway.fetch(input, init);
    }) as typeof fetch,
  });
  const reader = await createHostedStreamReader({
    driver: openBetterSqlite3(":memory:"),
    owner: OWNER,
    network: "test",
    // The whole ports, as a careless host would pass them.
    registry: wrapList
      ? { ...gateway, listOwnerRows: wrapList(gateway.listOwnerRows) }
      : gateway,
    blobs: {
      governor: w.innerBlobs.governor,
      async getBounded(key: string, room: DownloadRoom, signal?: AbortSignal) {
        gets.push(key);
        const given = await onGet?.(key);
        const bytes = given === undefined ? await w.innerBlobs.get(key) : given;
        if (bytes === null) return null;
        if (!undeclared && bytes.length > room.limit())
          throw new BlobOverLimitError(bytes.length);
        for (let at = 0; at < bytes.length;) {
          await Promise.resolve();
          signal?.throwIfAborted();
          const next = Math.min(at + CHUNK, bytes.length);
          received.set(key, (received.get(key) ?? 0) + next - at);
          if (next > room.limit()) throw new BlobOverLimitError(next);
          room.took((at = next));
        }
        return bytes;
      },
      put: refuse("put"),
      exists: refuse("exists"),
    } as HostedStreamReaderOptions["blobs"],
    keys: {
      namespaceHmac: async () => new Uint8Array(32),
      decrypt: async (_scope: string, bytes: Uint8Array) => bytes,
      encrypt: refuse("encrypt"),
      encryptPart: refuse("encrypt"),
    } as HostedStreamReaderOptions["keys"],
    logger: { info: () => {}, warn: () => {} },
    ...overrides,
  });
  readers.push(reader);
  const arrived = (prefix = "") =>
    [...received]
      .filter(([key]) => key.startsWith(prefix))
      .reduce((sum, [, bytes]) => sum + bytes, 0);
  return { reader, requests, gets, writes, arrived };
}

/** Everything the gateway and the storage hold. */
async function remote(w: World): Promise<string> {
  const blobs: [string, string][] = [];
  for (const key of [...w.innerBlobs.keys()].sort())
    blobs.push([
      key,
      Buffer.from((await w.innerBlobs.get(key))!).toString("hex"),
    ]);
  return JSON.stringify([[...w.gateway.versions], blobs]);
}

const bodyOf = async (decision: {
  kind: string;
  body?: ReadableStream<Uint8Array>;
}): Promise<string> => {
  expect(decision.kind).toBe("view");
  return new Response(decision.body).text();
};

async function keysOf(
  reader: HostedStreamReader,
  stream = s,
  connector = CONNECTOR,
): Promise<string[]> {
  const page = await reader
    .forGrant(grant(connector))
    .recordsFor(link)
    .listRecords({ connectionId: connector, stream, limit: 100 });
  return page.records.map((record) => record.recordKey);
}

const refused = async (read: Promise<unknown>): Promise<HostedReadError> => {
  const error = await read.then(
    (value) => {
      throw new Error(`the read answered ${JSON.stringify(value)}`);
    },
    (cause: unknown) => cause,
  );
  expect(error).toBeInstanceOf(HostedReadError);
  return error as HostedReadError;
};

const stateOf = async (
  reader: HostedStreamReader,
  given = grant(CONNECTOR),
): Promise<HostedSourceStatus> => (await reader.forGrant(given).sources())[0]!;

/** A source with one published record per id, in one segment each. */
async function published(ids: readonly string[], streams = 1) {
  const w = await world({ streams });
  const a = await w.device("a");
  for (const id of ids) {
    await a.run(`run-${id}`, [{ stream: s, id, v: 1 }], { full: false });
    await a.cycle();
  }
  return { w, a };
}

/** A storage or a gateway that holds its answers until it is told to go on. */
function gate() {
  let open = () => {};
  const opened = new Promise<void>((resolve) => (open = resolve));
  return { open, wait: () => opened };
}

const soon = (ms = 50) => new Promise((resolve) => setTimeout(resolve, ms));

/** A database that fails as a full disk does, while `full()` says so. */
function fullWhen(full: (sql: string) => boolean) {
  const driver = openBetterSqlite3(":memory:");
  return {
    ...driver,
    batch: async (statements: Parameters<typeof driver.batch>[0]) => {
      if (statements.some(({ sql }) => full(sql)))
        throw new Error("database or disk is full");
      return driver.batch(statements);
    },
  };
}

async function deleteSource(a: Device) {
  await a.sync.deleter.requestConnectionDelete(CONNECTOR);
  expect(await a.sync.deleter.resumeDeletes()).toEqual([]);
}

describe("hosted reader: the same data as Desktop", () => {
  it("serves what a Desktop serves from the same log: a snapshot, large records and deletes", async () => {
    const w = await world({ streams: 2, partTargetBytes: 4096 });
    const a = await w.device("a");
    await a.run("run-1", [
      { stream: s, id: "gone" },
      { stream: s, id: "large", pad: 20_000, padWith: "€" },
      { stream: sName(1), id: 7, v: 1 },
      { stream: sName(1), id: "back", v: 1 },
    ]);
    await a.cycle();
    await a.run(
      "run-2",
      [
        { stream: s, id: "gone", remove: true },
        { stream: sName(1), id: "back", remove: true },
      ],
      { full: false },
    );
    await a.cycle();
    await a.run("run-3", [{ stream: sName(1), id: "back", v: 2 }], {
      full: false,
      covered: [sName(1)],
    });
    await a.cycle();
    const snapshotted = async () => {
      const segments = await w.segments();
      return segments.get(Math.max(...segments.keys()))!.snapshot !== null;
    };
    for (let i = 0; !(await snapshotted()); i++) {
      await a.run(`grow-${i}`, [{ stream: s, id: "x", v: i }], {
        full: false,
        covered: [s],
      });
      await a.cycle();
    }
    // A tail on top of the snapshot, with another large body and a delete.
    await a.run(
      "run-tail",
      [
        { stream: s, id: "tail", pad: 9000 },
        { stream: s, id: "x", remove: true },
      ],
      { full: false, covered: [s] },
    );
    await a.cycle();
    expect([...w.innerBlobs.keys()].some((key) => key.includes("/v-"))).toBe(
      true,
    );

    const desktop = await w.device("desktop");
    await desktop.cycle();
    const { reader, writes } = await hosted(w);
    const reads = reader.forGrant(grant(CONNECTOR));

    for (const stream of [s, sName(1)]) {
      const query = { connectionId: CONNECTOR, stream, withTotal: true };
      const mine = await reads.recordsFor(link).listRecords(query);
      expect(mine.records.length).toBeGreaterThan(0);
      expect(mine).toEqual(
        await desktop.sync.recordsFor(link).listRecords(query),
      );
      expect(await bodyOf(await reads.resolve(ask(stream)))).toBe(
        await bodyOf(await desktop.sync.resolver.resolve(ask(stream))),
      );
      const streamed: unknown[] = [];
      for await (const row of reads
        .recordsFor(link)
        .streamRecords(CONNECTOR, stream))
        streamed.push(row);
      const desk: unknown[] = [];
      for await (const row of desktop.sync
        .recordsFor(link)
        .streamRecords(CONNECTOR, stream))
        desk.push(row);
      expect(streamed).toEqual(desk);
      expect(
        await reads.history.versions({
          scope: scopeOf(stream),
          limit: 10,
          offset: 0,
        }),
      ).toEqual(
        await desktop.sync.history.versions({
          scope: scopeOf(stream),
          limit: 10,
          offset: 0,
        }),
      );
    }
    expect(await reads.listScopes({ canRead })).toEqual(
      await desktop.sync.listing.listScopes({ canRead }),
    );
    expect(await keysOf(reader)).toEqual(["large", "tail"]);
    expect(writes).toEqual([]);
  });

  it("answers a paid read from the accepted log", async () => {
    const { w } = await published(["x"]);
    const { reader, writes } = await hosted(w);
    const paid = await reader
      .forGrant(grant(CONNECTOR))
      .resolve({ ...ask(), requireRegistered: true });
    expect(paid).toMatchObject({
      kind: "view",
      served: { scope: LOG, version: 1 },
    });
    expect(await bodyOf(paid)).toContain('"x"');
    expect(writes).toEqual([]);
  });

  it("says a source is empty only when it loaded and is", async () => {
    const { w, a } = await published(["x"]);
    await a.run("run-remove", [{ stream: s, id: "x", remove: true }], {
      full: false,
    });
    await a.cycle();
    const { reader } = await hosted(w);
    expect(await keysOf(reader)).toEqual([]);
    expect(await stateOf(reader)).toEqual({
      connector: CONNECTOR,
      namespace: "",
      state: "ready",
      position: {
        connector: CONNECTOR,
        namespace: "",
        controlVersion: 1,
        logPosition: 2,
        logHash: w.gateway.versions.get(LOG)![1]!.dataHash.toLowerCase(),
      },
    });
  });
});

describe("hosted reader: it writes nothing", () => {
  it("only reads through load, refresh, rollback, delete, a failed load and close", async () => {
    const { w, a } = await published(["x", "y"]);
    let broken = false;
    const { reader, writes } = await hosted(w, {
      onGet: async () => (broken ? null : undefined),
    });
    const unchanged = async (read: () => Promise<unknown>) => {
      const before = await remote(w);
      await read();
      expect(await remote(w)).toBe(before);
    };
    await unchanged(() => keysOf(reader));
    await unchanged(() => keysOf(reader));
    await unchanged(() =>
      reader
        .forGrant(grant(CONNECTOR))
        .resolve({ ...ask(), requireRegistered: true }),
    );
    // A device puts a position back that the gateway lost. This does not.
    w.gateway.versions.get(LOG)!.splice(-1);
    await unchanged(() => refused(keysOf(reader)));
    await a.cycle();
    broken = true;
    await unchanged(() => refused(keysOf(reader)));
    broken = false;
    await unchanged(() => keysOf(reader));
    await deleteSource(a);
    await unchanged(() => refused(keysOf(reader)));
    await unchanged(() => reader.close());
    expect(writes).toEqual([]);
  });
});

describe("hosted reader: fresh on every read", () => {
  it("costs one request when nothing is new", async () => {
    const { w } = await published(["x"]);
    const { reader, requests, gets } = await hosted(w);
    await keysOf(reader);
    expect(requests).toEqual(["/v1/data"]);
    const fetched = gets.length;
    expect(await keysOf(reader)).toEqual(["x"]);
    expect(requests).toEqual(["/v1/data", "/v1/data"]);
    expect(gets.length).toBe(fetched);
  });

  it("shows a save and a delete made between two reads", async () => {
    const { w, a } = await published(["x", "y"]);
    const { reader, gets } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["x", "y"]);
    const fetched = gets.length;
    await a.run(
      "run-change",
      [
        { stream: s, id: "x", remove: true },
        { stream: s, id: "z" },
      ],
      { full: false },
    );
    await a.cycle();
    expect(await keysOf(reader)).toEqual(["y", "z"]);
    // Only the new segment.
    expect(gets.length).toBe(fetched + 1);
  });

  it("refuses a warm copy when the gateway does not answer", async () => {
    const { w } = await published(["x"]);
    let down = false;
    const { reader } = await hosted(w, {
      onList: () => {
        if (down) throw new TypeError("fetch failed");
      },
    });
    await keysOf(reader);
    down = true;
    const reads = reader.forGrant(grant(CONNECTOR));
    for (const read of [
      keysOf(reader),
      reads.resolve(ask()),
      reads.listScopes({ canRead }),
      reads.list({ canRead }),
      reads.sources(),
    ])
      expect(await refused(read)).toMatchObject({
        errorCode: "GATEWAY_UNAVAILABLE",
        retryable: true,
      });
    down = false;
    expect(await keysOf(reader)).toEqual(["x"]);
  });

  it("does not wait for a gateway that never answers", async () => {
    const { w } = await published(["x"]);
    const { reader } = await hosted(w, {
      waitMs: 20,
      onList: () => new Promise<void>(() => {}),
    });
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "GATEWAY_UNAVAILABLE",
      retryable: true,
    });
  });
});

describe("hosted reader: deleted sources", () => {
  it("refuses a source deleted between two reads, and removes its rows", async () => {
    const { w, a } = await published(["x"]);
    const driver = openBetterSqlite3(":memory:");
    const { reader } = await hosted(w, { driver });
    expect(await keysOf(reader)).toEqual(["x"]);
    await deleteSource(a);
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_DELETED",
    });
    const reads = reader.forGrant(grant(CONNECTOR));
    expect(await reads.resolve(ask())).toEqual({
      kind: "unavailable",
      reason: "deleted",
    });
    expect(await reads.listScopes({ canRead })).toEqual([]);
    expect(await stateOf(reader)).toMatchObject({ state: "deleted" });
    for (const table of ["records", "record_changes", "log_state"])
      expect(await driver.query(`SELECT 1 FROM ${table}`)).toEqual([]);
  });

  it("removes a deleted source when another grant reads", async () => {
    const { w, a } = await published(["x"]);
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    const driver = openBetterSqlite3(":memory:");
    const { reader } = await hosted(w, { driver });
    expect(await keysOf(reader)).toEqual(["x"]);
    await deleteSource(a);
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    expect(
      await driver.query("SELECT DISTINCT connection_id AS id FROM records"),
    ).toEqual([{ id: controlScope(OTHER, "") }]);
  });

  it("shows only the new data after a delete and a reconnect", async () => {
    const { w, a } = await published(["old"]);
    const { reader } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["old"]);
    await deleteSource(a);
    await a.run("run-new", [{ stream: s, id: "new" }], { connect: true });
    await a.cycle();
    expect(await keysOf(reader)).toEqual(["new"]);
    const cold = await hosted(w);
    expect(await keysOf(cold.reader)).toEqual(["new"]);
  });
});

describe("hosted reader: what a grant covers", () => {
  async function twoSources() {
    const { w, a } = await published(["x"]);
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    return { w, a, ...(await hosted(w)) };
  }

  it("fetches nothing of a source outside the grant", async () => {
    const { reader, gets } = await twoSources();
    expect(await keysOf(reader)).toEqual(["x"]);
    const reads = reader.forGrant(grant(CONNECTOR));
    const listed = await reads.list({ canRead });
    expect(listed.scopes.map((entry) => entry.connector)).toEqual([CONNECTOR]);
    expect(await refused(reads.resolve(ask(s, OTHER)))).toMatchObject({
      errorCode: "SOURCE_NOT_GRANTED",
    });
    expect(
      await refused(
        reads.recordsFor(link).listRecords({ connectionId: OTHER, stream: s }),
      ),
    ).toMatchObject({ errorCode: "SOURCE_NOT_GRANTED" });
    expect(await reads.sources([CONNECTOR, OTHER])).toMatchObject([
      { connector: CONNECTOR, state: "ready" },
      { connector: OTHER, state: "not_granted" },
    ]);
    expect(gets.length).toBeGreaterThan(0);
    expect(gets.every((key) => key.startsWith(`${LOG}/`))).toBe(true);
  });

  it("does not show a warm source to a grant without it", async () => {
    const { reader } = await twoSources();
    const both = reader.forGrant(grant(CONNECTOR, OTHER));
    expect((await both.listScopes({ canRead })).length).toBe(2);
    const one = reader.forGrant(grant(OTHER));
    expect(
      (await one.listScopes({ canRead })).map((entry) => entry.connector),
    ).toEqual([OTHER]);
    expect(await refused(one.resolve(ask()))).toMatchObject({
      errorCode: "SOURCE_NOT_GRANTED",
    });
    expect(
      await refused(
        one.history.versions({ scope: scopeOf(s), limit: 10, offset: 0 }),
      ),
    ).toMatchObject({ errorCode: "SOURCE_NOT_GRANTED" });
    const none = reader.forGrant(grant());
    expect(await refused(none.resolve(ask()))).toMatchObject({
      errorCode: "SOURCE_NOT_GRANTED",
    });
  });

  it("reads a scope two sources share from the granted one alone", async () => {
    const { w, a } = await published(["x"]);
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    let broken = false;
    const fresh = () =>
      hosted(w, {
        streamScopeDeclarations: [CONNECTOR, OTHER].map((connector) => ({
          connector,
          sourceId: "https://registry.pdpp.dev/sources/shared",
          streams: [s],
        })),
        onGet: async (key) =>
          broken && key.startsWith(logScope(OTHER, "")) ? null : undefined,
      });
    const { reader } = await fresh();
    const shared = { ...ask(), scope: `pdpp.shared.${s}` };
    for (const [connector, id] of [
      [CONNECTOR, "x"],
      [OTHER, "o"],
      // Now both are loaded.
      [CONNECTOR, "x"],
    ] as const) {
      const reads = reader.forGrant(grant(connector));
      const decision = await reads.resolve(shared);
      expect(decision).toMatchObject({ kind: "view", connector });
      expect(await bodyOf(decision)).toContain(`"${id}"`);
      const listed = await reads.listScopes({ canRead });
      expect(listed.map((entry) => entry.connector)).toEqual(
        listed.map(() => connector),
      );
      expect(listed.map((entry) => entry.scope)).toContain(shared.scope);
    }
    // Which of two granted sources answers is unknown while one is.
    await a.run("run-o2", [{ stream: s, id: "o2" }], { connector: OTHER });
    await a.cycle();
    broken = true;
    const both = reader.forGrant(grant(CONNECTOR, OTHER));
    expect(await refused(both.resolve(shared))).toMatchObject({
      errorCode: "SOURCE_FAILED",
    });
    for (const given of [
      both,
      (await fresh()).reader.forGrant(grant(CONNECTOR, OTHER)),
    ]) {
      const { scopes } = await given.list({ canRead });
      expect(scopes.length).toBeGreaterThan(0);
      expect(scopes.map((entry) => entry.scope)).not.toContain(shared.scope);
    }
  });

  it("tells a source the owner never had from one that is empty", async () => {
    const { reader } = await twoSources();
    const reads = reader.forGrant(grant("unknown"));
    expect(await reads.sources()).toEqual([
      { connector: "unknown", namespace: "", state: "absent" },
    ]);
    expect(await reads.resolve(ask(s, "unknown"))).toEqual({
      kind: "unavailable",
      reason: "connection_not_found",
    });
    expect(await refused(keysOf(reader, s, "unknown"))).toMatchObject({
      errorCode: "SOURCE_NOT_FOUND",
    });
  });

  it("does not call a source absent when the gateway shows part of it", async () => {
    const { w } = await published(["x"]);
    w.gateway.versions.delete(CONNECTION_ID);
    const { reader, gets } = await hosted(w);
    const reads = reader.forGrant(grant(CONNECTOR));
    expect(await stateOf(reader)).toMatchObject({
      state: "failed",
      reason: "no_control",
      retryable: true,
    });
    for (const read of [reads.resolve(ask()), reads.listScopes({ canRead })])
      expect(await refused(read)).toMatchObject({ errorCode: "SOURCE_FAILED" });
    expect(gets).toEqual([]);
  });
});

describe("hosted reader: a load that fails is an error, never no data", () => {
  it.each([
    ["missing", async () => null, "object_missing", true],
    ["corrupt", async () => new Uint8Array([1, 2, 3]), "invalid_data", false],
    [
      "unreachable",
      async () => {
        throw new Error("storage unreachable");
      },
      "storage_unavailable",
      true,
    ],
  ] as const)(
    "a %s segment, and the next read loads again",
    async (_name, answer, reason, retryable) => {
      const { w } = await published(["x", "y", "z"]);
      const first = (await w.segmentKeys()).get(1)!;
      let broken = true;
      const { reader } = await hosted(w, {
        onGet: async (key) => (broken && key === first ? answer() : undefined),
      });
      const reads = reader.forGrant(grant(CONNECTOR));
      expect(await stateOf(reader)).toMatchObject({
        state: "failed",
        reason,
        retryable,
      });
      for (const read of [
        keysOf(reader),
        reads.resolve(ask()),
        reads.listScopes({ canRead }),
        reads.changesFor(link)(s, {
          instanceIds: [CONNECTOR],
          purpose: "listing",
        } as never),
      ])
        expect(await refused(read)).toMatchObject({
          errorCode: "SOURCE_FAILED",
          retryable,
        });
      expect((await reads.list({ canRead })).scopes).toEqual([]);
      broken = false;
      expect(await keysOf(reader)).toEqual(["x", "y", "z"]);
    },
  );

  it("a damaged new segment refuses the warm copy too", async () => {
    const { w, a } = await published(["x"]);
    let broken = false;
    const { reader } = await hosted(w, {
      onGet: async () => (broken ? new Uint8Array([1]) : undefined),
    });
    expect(await keysOf(reader)).toEqual(["x"]);
    await a.run("run-y", [{ stream: s, id: "y" }], { full: false });
    await a.cycle();
    broken = true;
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_FAILED",
    });
    broken = false;
    expect(await keysOf(reader)).toEqual(["x", "y"]);
  });

  it("a layout a later build wrote needs an update, and fetches nothing", async () => {
    const { w } = await published(["x"]);
    w.gateway.write(streamScope(CONNECTOR, "", "~future"), {
      dataHash: `0x${"ab".repeat(32)}`,
      metadataHash: `0x${"cd".repeat(32)}`,
    });
    const { reader } = await hosted(w);
    expect(await stateOf(reader)).toMatchObject({ state: "update_required" });
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_UPDATE_REQUIRED",
      retryable: false,
    });
  });

  it("streams without a log are not an empty source", async () => {
    const { w } = await published(["x"]);
    w.gateway.versions.delete(LOG);
    w.gateway.write(scopeOf(s), {
      dataHash: `0x${"ab".repeat(32)}`,
      metadataHash: `0x${"cd".repeat(32)}`,
    });
    const { reader } = await hosted(w);
    expect(await stateOf(reader)).toMatchObject({
      state: "failed",
      reason: "no_log",
    });
  });
});

describe("hosted reader: the owner's key root", () => {
  const SIGNATURE =
    "0x1f5c9b3bafc291e8ea7aa4e0c5700a109e68aa2431fdbea08b49f9bf91b5c7db2aaa192de5cdf866e5f9f5f39502a66bd696a1399a537eac8ffb826c00e4e1d51b";
  const DRK = Uint8Array.from({ length: 32 }, (_, i) => i);
  const roots = {
    "legacy-v1": () =>
      createStreamSyncKeyPorts(
        createKeyring({ legacyMasterSig: SIGNATURE, streamRoot: "legacy-v1" }),
      ),
    // A migrated account: the keyring holds both, the stream root is named.
    drk: () =>
      createStreamSyncKeyPorts(
        createKeyring({
          drk: DRK,
          legacyMasterSig: SIGNATURE,
          streamRoot: "drk",
        }),
      ),
  };

  async function publishedUnder(root: keyof typeof roots) {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    const keys = roots[root]();
    Object.assign(a.deps as { -readonly [K in keyof LocalSyncDeps]: unknown }, {
      keys,
    });
    await a.run("run-1", [{ stream: s, id: "x" }]);
    await a.cycle();
    return w;
  }

  it.each(["legacy-v1", "drk"] as const)(
    "reads an account stored under %s",
    async (root) => {
      const w = await publishedUnder(root);
      const { reader } = await hosted(w, { keys: roots[root]() });
      expect(await keysOf(reader)).toEqual(["x"]);
    },
  );

  it.each([
    ["legacy-v1", "drk"],
    ["drk", "legacy-v1"],
  ] as const)(
    "stops when the data is under %s and the key is %s",
    async (stored, delivered) => {
      const w = await publishedUnder(stored);
      const { reader, gets } = await hosted(w, { keys: roots[delivered]() });
      expect(await stateOf(reader)).toMatchObject({
        state: "failed",
        reason: "key_mismatch",
        retryable: false,
      });
      expect(await refused(keysOf(reader))).toMatchObject({
        errorCode: "SOURCE_FAILED",
      });
      expect(gets).toEqual([]);
    },
  );

  it("an object the key does not open is an error", async () => {
    const w = await publishedUnder("drk");
    const keys = roots.drk();
    const { reader } = await hosted(w, {
      keys: {
        namespaceHmac: keys.namespaceHmac,
        decrypt: roots["legacy-v1"]().decrypt,
      },
    });
    expect(await stateOf(reader)).toMatchObject({
      state: "failed",
      reason: "unreadable",
    });
  });
});

describe("hosted reader: a gateway that went back", () => {
  const rolledBack = {
    errorCode: "SOURCE_FAILED",
    retryable: true,
    sources: [{ reason: "rolled_back" }],
  };
  /** A source whose newest segment deletes "gone", and one beside it. */
  async function withDelete() {
    const { w, a } = await published(["gone", "kept"]);
    await a.run("run-delete", [{ stream: s, id: "gone", remove: true }], {
      full: false,
    });
    await a.cycle();
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    return { w, a, log: w.gateway.versions.get(LOG)! };
  }

  it("never serves an older log than it read, and recovers by itself", async () => {
    const { w, a, log } = await withDelete();
    const { reader, gets } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["kept"]);
    const fetched = gets.length;
    const lost = log.splice(-1);
    for (const read of [
      keysOf(reader),
      reader.forGrant(grant(CONNECTOR, OTHER)).resolve(ask()),
      reader.forGrant(grant(CONNECTOR)).listScopes({ canRead }),
    ])
      expect(await refused(read)).toMatchObject(rolledBack);
    // Another source of the same owner is not refused.
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    log.push(...lost);
    expect(await keysOf(reader)).toEqual(["kept"]);
    // Its rows were kept, so only the newest segment is read again.
    expect(gets.filter((key) => key.startsWith(`${LOG}/`)).length).toBe(
      fetched + 1,
    );
    await a.run("run-more", [{ stream: s, id: "more" }], { full: false });
    await a.cycle();
    expect(await keysOf(reader)).toEqual(["kept", "more"]);
  });

  it("remembers what it read after the rows were removed to make room", async () => {
    const { w, log } = await withDelete();
    const driver = openBetterSqlite3(":memory:");
    const all = await hosted(w);
    await keysOf(all.reader);
    const bytes = all.arrived();
    const { reader } = await hosted(w, {
      driver,
      maxSourceBytes: bytes,
      maxTotalBytes: bytes,
    });
    expect(await keysOf(reader)).toEqual(["kept"]);
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    expect(
      await driver.query("SELECT DISTINCT connection_id AS id FROM records"),
    ).toEqual([{ id: controlScope(OTHER, "") }]);
    const lost = log.splice(-1);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    log.push(...lost);
    expect(await keysOf(reader)).toEqual(["kept"]);
  });

  it("remembers a log whose load failed", async () => {
    const { w, log } = await withDelete();
    const first = (await w.segmentKeys()).get(1)!;
    let broken = true;
    const { reader } = await hosted(w, {
      onGet: async (key) => {
        if (broken && key === first) throw new Error("storage unreachable");
        return undefined;
      },
    });
    expect(await stateOf(reader)).toMatchObject({
      reason: "storage_unavailable",
    });
    broken = false;
    const lost = log.splice(-1);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    log.push(...lost);
    expect(await keysOf(reader)).toEqual(["kept"]);
  });

  it("remembers what a read of another source listed", async () => {
    const { w, log } = await withDelete();
    const lost = log.splice(-1);
    const { reader, gets } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["gone", "kept"]);
    log.push(...lost);
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    log.splice(-1);
    const fetched = gets.length;
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    expect(gets.length).toBe(fetched);
    // A source that was listed and never loaded.
    const cold = await hosted(w);
    expect(await keysOf(cold.reader, s, OTHER)).toEqual(["o"]);
    const rows = w.gateway.versions.get(CONNECTION_ID)!;
    w.gateway.versions.delete(CONNECTION_ID);
    w.gateway.versions.delete(LOG);
    expect(await refused(keysOf(cold.reader))).toMatchObject(rolledBack);
    w.gateway.versions.set(CONNECTION_ID, rows);
    w.gateway.versions.set(LOG, log);
    expect(await keysOf(cold.reader)).toEqual(["gone", "kept"]);
  });

  it.each([
    ["held", false],
    ["removed", true],
  ])(
    "refuses another history at a position it read, its rows %s",
    async (_name, removed) => {
      const { w, a } = await published(["x"]);
      const b = await w.device("b");
      await b.cycle();
      await a.run("run-y", [{ stream: s, id: "y" }], { full: false });
      await a.cycle();
      await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
      await a.cycle();
      const all = await hosted(w);
      await keysOf(all.reader);
      const most = all.arrived();
      const limit = Math.floor(4.5 * most);
      const { reader } = await hosted(
        w,
        removed ? { maxSourceBytes: limit, maxTotalBytes: limit } : {},
      );
      expect(await keysOf(reader)).toEqual(["x", "y"]);
      if (removed) {
        await a.run("run-o2", [{ stream: s, id: "o2", pad: 3 * most }], {
          connector: OTHER,
          full: false,
        });
        await a.cycle();
        expect(await keysOf(reader, s, OTHER)).toEqual(["o", "o2"]);
      }
      const log = w.gateway.versions.get(LOG)!;
      const lost = log.splice(-1);
      // The same position, and then one after it.
      for (const id of ["p", "q"]) {
        await b.run(`run-${id}`, [{ stream: s, id }], { full: false });
        await b.cycle();
        for (let i = 0; i < 2; i++)
          expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
        // A read of another source lists that history too.
        expect(await keysOf(reader, s, OTHER)).toContain("o");
      }
      // Restoring the original history must also reach the highest listing.
      log.splice(1, log.length, ...lost);
      expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
      await a.run("z", [{ stream: s, id: "z" }], { full: false });
      await a.cycle();
      expect(await keysOf(reader)).toEqual(["x", "y", "z"]);
    },
  );

  it("holds a longer log to the row a listing showed and nothing loaded", async () => {
    const { w, a } = await published(["secret"]);
    const b = await w.device("b");
    await b.cycle();
    await a.run("d", [{ stream: s, id: "secret", remove: true }], {
      full: false,
    });
    await a.cycle();
    const { reader } = await hosted(w);
    // Lists position 2, the delete, for a grant that loads none of it.
    await stateOf(reader, grant(OTHER));
    const real = [...w.gateway.versions.get(LOG)!];

    w.gateway.versions.get(LOG)!.splice(-1);
    await b.run("q", [{ stream: s, id: "q" }], { full: false });
    await b.cycle();
    const another = await stateOf(reader);
    expect(another).toMatchObject({ state: "failed", reason: "rolled_back" });
    // Longer than the one listed, and still not a continuation of it.
    await b.run("r", [{ stream: s, id: "r" }], { full: false });
    await b.cycle();
    expect(await stateOf(reader)).toMatchObject({
      state: "failed",
      reason: "rolled_back",
    });

    w.gateway.versions.set(LOG, real);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    await a.run("fresh", [{ stream: s, id: "fresh" }], { full: false });
    await a.cycle();
    expect(await keysOf(reader)).toEqual(["fresh"]);
  });

  /**
   * The owner deletes "secret" at position 2, and the Gateway also shows
   * another history of three positions that has it. `rows` has both.
   */
  async function twoHistories(partTargetBytes?: number) {
    const w = await world({
      streams: 1,
      ...(partTargetBytes && { partTargetBytes }),
    });
    const a = await w.device("a");
    await a.run("secret", [{ stream: s, id: "secret" }], { full: false });
    await a.cycle();
    const b = await w.device("b");
    await b.cycle();
    await a.run("d", [{ stream: s, id: "secret", remove: true }], {
      full: false,
    });
    await a.cycle();
    const real = [...w.gateway.versions.get(LOG)!];
    w.gateway.versions.get(LOG)!.splice(-1);
    for (const id of ["q", "r"]) {
      await b.run(id, [{ stream: s, id }], { full: false });
      await b.cycle();
    }
    const another = [...w.gateway.versions.get(LOG)!];
    expect(another).toHaveLength(3);
    const show = (log: typeof real) => w.gateway.versions.set(LOG, [...log]);
    return { w, b, real, another, show };
  }

  it.each([
    ["before the longer history loaded", 3, false],
    ["after the longer history loaded", 3, true],
    ["before one of the same length loaded", 2, false],
    ["after one of the same length loaded", 2, true],
    ["after loading with a hashless checkpoint", 3, true, true],
  ])(
    "holds a log to a listing that came late, %s",
    async (_name, position, loaded, hashless) => {
      const { w, real, another, show } = await twoHistories();
      const { open, wait } = gate();
      let lists = 0;
      const { reader } = await hosted(w, {
        knownPositions: hashless
          ? [
              {
                connector: CONNECTOR,
                namespace: "",
                controlVersion: 1,
                logPosition: 2,
              },
            ]
          : [],
        wrapList: (list) => async () => {
          const call = ++lists;
          const rows = await list();
          if (call === 1) await wait();
          return rows;
        },
      });
      show(real);
      const late = stateOf(reader, grant(OTHER));
      await soon();
      show(another.slice(0, position));
      if (loaded) expect(await keysOf(reader)).toContain("secret");
      else await stateOf(reader, grant(OTHER));
      const held: HostedSourceStatus[] = [];
      if (loaded) held.push(await stateOf(reader));
      expect(reader.isNewest(held)).toBe(true);
      open();
      await late;
      expect(reader.isNewest(held)).toBe(!loaded);
      for (let i = 0; i < 2; i++)
        expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    },
  );

  it("is not troubled by a late listing of the same history", async () => {
    const { w, log } = await withDelete();
    const { open, wait } = gate();
    let lists = 0;
    const { reader, gets } = await hosted(w, {
      wrapList: (list) => async () => {
        const call = ++lists;
        const rows = await list();
        if (call === 1) await wait();
        return rows;
      },
    });
    const newest = log.splice(-1);
    const late = stateOf(reader, grant(OTHER));
    await soon();
    log.push(...newest);
    const held = await stateOf(reader);
    const fetched = () => gets.filter((key) => key.startsWith(`${LOG}/`));
    const before = fetched();
    open();
    await late;
    expect(reader.isNewest([held])).toBe(true);
    expect(await keysOf(reader)).toEqual(["kept"]);
    expect(fetched()).toEqual(before);
  });

  it("advances a verified log through snapshots when 4096 sources fill the history budget", async () => {
    const { w, a } = await published(["first"]);
    const others = Array.from({ length: 4095 }, (_, i) =>
      logScope("other-" + i, ""),
    );
    const { reader } = await hosted(w, {
      wrapList: (list) => async () => {
        const rows = await list();
        const log = rows.find((row) => row.scope === LOG)!;
        return [...rows, ...others.map((scope) => ({ scope, read: log.read }))];
      },
      loadPosition: async () => null,
    });
    const snapshots: number[] = [];
    for (let height = 1; height <= 56; height++) {
      if (height > 1) {
        await a.run("grow-" + height, [{ stream: s, id: "more", v: height }], {
          full: false,
        });
        await a.cycle();
      }
      if ([1, 16, 17, 28, 56].includes(height)) {
        expect(await stateOf(reader), "height " + height).toMatchObject({
          state: "ready",
          position: { logPosition: height },
        });
        if (height > 17) snapshots.push((await w.segments()).get(height)!.base);
      } else await stateOf(reader, grant(OTHER));
    }
    expect(snapshots).toEqual([27, 54]);
  });

  it("forgets none of many saves that it listed and did not load", async () => {
    // Such small parts that no snapshot takes the place of the segments.
    const { w, b, real, another, show } = await twoHistories(1_000);
    const { reader } = await hosted(w);
    show(real);
    await stateOf(reader, grant(OTHER));
    show(another);
    for (let i = 0; i < 110; i++) {
      await b.run(`n${i}`, [{ stream: s, id: `n${i}` }], { full: false });
      await b.cycle();
      await stateOf(reader, grant(OTHER));
    }
    expect(w.gateway.versions.get(LOG)!).toHaveLength(113);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
  });

  it("does not answer with rows older than a listing that came meanwhile", async () => {
    const { w, a } = await published(["secret"]);
    const { reader } = await hosted(w);
    let once = true;
    const listed = await reader.forGrant(grant(CONNECTOR)).list({
      canRead: async () => {
        if (once) {
          once = false;
          await a.run("d", [{ stream: s, id: "secret", remove: true }], {
            full: false,
          });
          await a.cycle();
          await stateOf(reader, grant(OTHER));
        }
        return true;
      },
    } as unknown as Parameters<
      ReturnType<HostedStreamReader["forGrant"]>["list"]
    >[0]);
    expect(listed.sources).toMatchObject([
      { state: "ready", position: { logPosition: 2 } },
    ]);
    expect(listed.scopes).toEqual(
      (await reader.forGrant(grant(CONNECTOR)).list({ canRead })).scopes,
    );
  });

  it("leaves the server's own records out of every source, and reads them by name", async () => {
    const SYSTEM = "vana-system-access-v1";
    const { w, a } = await published(["secret"]);
    // What its own device would have published, under the reserved name.
    const own = [...w.gateway.versions.keys()];
    await a.run("o", [{ stream: s, id: "y" }], { connector: OTHER });
    await a.cycle();
    for (const [scope, versions] of [...w.gateway.versions])
      if (!own.includes(scope)) {
        w.gateway.versions.delete(scope);
        w.gateway.versions.set(scope.replace(OTHER, SYSTEM), versions);
      }
    const { reader, gets } = await hosted(w);
    const sources = await reader.forGrant({ connectors: "all" }).sources();
    expect(sources).toMatchObject([{ connector: CONNECTOR, state: "ready" }]);
    expect(gets.join()).not.toContain(SYSTEM);
    // An answer about every source does not wait for one that was left out.
    expect(reader.isNewest(sources, "all")).toBe(true);
    // Nor does a grant of every source hold them when they are named.
    const before = gets.length;
    expect(
      await reader.forGrant({ connectors: "all" }).sources([SYSTEM]),
    ).toEqual([{ connector: SYSTEM, namespace: "", state: "not_granted" }]);
    expect(gets).toHaveLength(before);
    const [named] = await reader.forGrant(grant(SYSTEM)).sources();
    expect(named!.state).not.toBe("not_granted");
    expect(gets.join()).toContain(SYSTEM);
  });

  it("reads every source of one listing, and every one it has seen", async () => {
    const { w, a } = await published(["secret"]);
    await a.run("o", [{ stream: s, id: "y" }], { connector: OTHER });
    await a.cycle();
    const { reader, requests } = await hosted(w);
    const all: HostedGrant = { connectors: "all" };
    const states = async () =>
      Object.fromEntries(
        (await reader.forGrant(all).sources()).map((source) => [
          source.connector,
          source.state === "failed" ? source.reason : source.state,
        ]),
      );
    expect(await states()).toEqual({ [CONNECTOR]: "ready", [OTHER]: "ready" });
    expect(requests).toHaveLength(1);
    for (const scope of [...w.gateway.versions.keys()])
      if (scope.includes(OTHER)) w.gateway.versions.delete(scope);
    expect(await states()).toEqual({
      [CONNECTOR]: "ready",
      [OTHER]: "rolled_back",
    });
  });

  it("says when an answer is older than what it has seen since", async () => {
    const { w, a } = await published(["secret"]);
    const { reader } = await hosted(w);
    const read: HostedSourceStatus[] = [];
    const onSources = (sources: readonly HostedSourceStatus[]) =>
      void read.push(...sources);
    await reader
      .forGrant({ connectors: [CONNECTOR, "nothing"], onSources })
      .sources();
    expect(read.map(({ state }) => state)).toEqual(["ready", "absent"]);
    expect(reader.isNewest(read)).toBe(true);
    await a.run("d", [{ stream: s, id: "secret", remove: true }], {
      full: false,
    });
    await a.cycle();
    await stateOf(reader, grant(OTHER));
    expect(reader.isNewest(read)).toBe(false);
  });

  it("does not take a late answer for one when another read saw the save", async () => {
    const { w, a, log } = await withDelete();
    const { open, wait } = gate();
    let lists = 0;
    const { reader } = await hosted(w, {
      // The second listing is taken before the save and arrives after the
      // third, which shows it.
      wrapList: (list) => async () => {
        const call = ++lists;
        const rows = await list();
        if (call === 2) await wait();
        return rows;
      },
    });
    await keysOf(reader);
    const late = keysOf(reader);
    await soon();
    await a.run("run-more", [{ stream: s, id: "more" }], { full: false });
    await a.cycle();
    expect(log.length).toBe(4);
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    open();
    expect(await late).toEqual(["kept", "more"]);
  });

  it("never lowers a hashless checkpoint after finding a fork below it", async () => {
    const { w, real, another, show } = await twoHistories();
    const { reader } = await hosted(w, {
      knownPositions: [
        {
          connector: CONNECTOR,
          namespace: "",
          controlVersion: 1,
          logPosition: 3,
        },
      ],
    });
    show(real);
    await stateOf(reader, grant(OTHER));
    show(another);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    show(real);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
  });

  it("does not publish an in-flight fork after a late behind reply", async () => {
    const { w, real, another, show } = await twoHistories();
    const fetching = gate(),
      resume = gate();
    let hold = false;
    const reports: HostedSourcePosition[] = [];
    let saved: HostedSourcePosition | null = null;
    const { reader } = await hosted(w, {
      loadPosition: async () => saved,
      onPosition: (p) => {
        reports.push(p);
      },
      async onGet() {
        if (hold) {
          fetching.open();
          await resume.wait();
        }
        return undefined;
      },
    });
    show(real.slice(0, 1));
    expect(await keysOf(reader)).toEqual(["secret"]);
    const first = reports[0]!;
    saved = { ...first, logPosition: 2, logHash: real[1]!.dataHash };
    show(another);
    hold = true;
    const reading = keysOf(reader);
    await fetching.wait();
    reader.invalidatePosition(first, "behind");
    resume.open();
    expect(await reading).toContain("secret");
    expect(reports).toEqual([first]);
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    expect(reports).toEqual([first]);
  });

  it.each([2, 3])(
    "refuses a reloaded checkpoint that contradicts the warm log at %i",
    async (logPosition) => {
      const { w, a } = await published(["first"]);
      let saved: HostedSourcePosition | null = null;
      const reported: HostedSourcePosition[] = [];
      const { reader } = await hosted(w, {
        loadPosition: async () => saved,
        onPosition: (position) => void reported.push(position),
      });
      expect(await keysOf(reader)).toEqual(["first"]);
      for (const id of ["second", "third"]) {
        await a.run(id, [{ stream: s, id }], { full: false });
        await a.cycle();
      }
      expect(await keysOf(reader)).toEqual(["first", "second", "third"]);
      const first = reported[0]!;
      saved = { ...first, logPosition, logHash: "0x" + "a".repeat(64) };
      reader.invalidatePosition(first, "behind");
      expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
      expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
      expect(reported.map((p) => p.logPosition)).toEqual([1, 3]);
    },
  );

  it("reports the checked warm head again after a matching reload", async () => {
    const { w } = await published(["first", "second", "third"]);
    let saved: HostedSourcePosition | null = null;
    const reported: HostedSourcePosition[] = [];
    const { reader } = await hosted(w, {
      loadPosition: async () => saved,
      onPosition: (position) => void reported.push(position),
    });
    expect(await keysOf(reader)).toHaveLength(3);
    const head = reported[0]!;
    saved = {
      ...head,
      logPosition: 2,
      logHash: w.gateway.versions.get(LOG)![1]!.dataHash,
    };
    reader.invalidatePosition(head, "behind");
    expect(await keysOf(reader)).toHaveLength(3);
    expect(reported).toEqual([head, head]);
  });

  it("releases idle permits and bounds rollback evidence after 42 failed batches of listed sources", async () => {
    const { w } = await published(["first"]);
    const permits = new Set<string>();
    let names: string[] = [];
    const { reader } = await hosted(w, {
      wrapList: (list) => async () => {
        const control = (await list()).find(
          (row) => row.scope === CONNECTION_ID,
        )!;
        return names.map((name) => ({
          ...control,
          scope: controlScope(name, ""),
        }));
      },
      async loadPosition({ connector }) {
        permits.add(connector);
        if (connector.endsWith("-99")) throw new Error("lookup failed");
        return null;
      },
      onPositionForgotten({ connector }) {
        permits.delete(connector);
      },
    });
    const errors = [];
    for (let i = 0; i < 42; i++) {
      names = Array.from({ length: 100 }, (_, j) => `listed-${i}-${j}`);
      const error = await refused(reader.forGrant(grant(...names)).sources());
      errors.push(error.errorCode);
    }
    names = [];
    await reader.forGrant(grant("absent")).sources();
    expect(permits.size).toBe(0);
    expect(errors.slice(0, 40)).toEqual(Array(40).fill("GATEWAY_UNAVAILABLE"));
    expect(errors.slice(40)).toEqual([
      "REQUEST_TOO_LARGE",
      "REQUEST_TOO_LARGE",
    ]);
  });

  it("releases lookup state for 4200 distinct absent sources", async () => {
    const w = await world({ streams: 1 });
    const held = new Set<string>();
    const { reader } = await hosted(w, {
      async loadPosition({ connector }) {
        held.add(connector);
        return null;
      },
      onPositionForgotten({ connector }) {
        held.delete(connector);
      },
    });
    for (let i = 0; i < 42; i++) {
      const names = Array.from({ length: 100 }, (_, j) => `missing-${i}-${j}`);
      const result = await reader.forGrant(grant(...names)).sources();
      expect(result).toHaveLength(100);
      expect(result.every((source) => source.state === "absent")).toBe(true);
      expect(held.size).toBe(0);
    }
  });

  it("shares a cold checkpoint lookup and ignores its stale rejection after invalidation", async () => {
    const { w } = await published(["first"]);
    const started = gate(),
      held = gate(),
      joined = gate();
    let loads = 0,
      lists = 0;
    const { reader } = await hosted(w, {
      async listPositionSources() {
        if (++lists === 2) joined.open();
        return [];
      },
      async loadPosition() {
        if (++loads === 1) {
          started.open();
          await held.wait();
          throw new Error("obsolete lookup");
        }
        return null;
      },
    });
    const first = keysOf(reader);
    await started.wait();
    const other = keysOf(reader);
    await joined.wait();
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(loads).toBe(1);
    reader.invalidatePosition(
      { connector: CONNECTOR, namespace: "" },
      "behind",
    );
    const replacement = keysOf(reader);
    held.open();
    expect(await replacement).toEqual(["first"]);
    expect(await Promise.all([first, other])).toEqual([["first"], ["first"]]);
    expect(loads).toBe(2);
  });

  it.each(["behind", "conflict"] as const)(
    "serializes a replacement lookup after a second %s invalidation",
    async (reason) => {
      const { w } = await published(["first"]);
      const started = gate(),
        held = gate(),
        listed = gate();
      let active = 0,
        peak = 0,
        loads = 0,
        lists = 0;
      const { reader } = await hosted(w, {
        async listPositionSources() {
          if (++lists === 3) listed.open();
          return [];
        },
        async loadPosition() {
          peak = Math.max(peak, ++active);
          try {
            if (++loads === 2) {
              started.open();
              await held.wait();
              throw new Error("stale");
            }
            return null;
          } finally {
            active--;
          }
        },
      });
      expect(await keysOf(reader)).toEqual(["first"]);
      const source = { connector: CONNECTOR, namespace: "" };
      reader.invalidatePosition(source, "behind");
      const initial = keysOf(reader).catch(() => null);
      await started.wait();
      reader.invalidatePosition(source, reason);
      const next = keysOf(reader);
      await listed.wait();
      await new Promise<void>((resolve) => setImmediate(resolve));
      held.open();
      await initial;
      expect(await next).toEqual(["first"]);
      expect(loads).toBe(3);
      expect(peak).toBe(1);
    },
  );

  it("advances warm and fresh checkpoints across a published snapshot", async () => {
    const { w, a } = await published(["first"]);
    const saved: HostedSourcePosition[] = [];
    const options: Partial<HostedStreamReaderOptions> = {
      loadPosition: async () => saved[0] ?? null,
      onPosition(position) {
        saved.push(position);
      },
    };
    const warm = await hosted(w, options);
    expect(await keysOf(warm.reader)).toEqual(["first"]);
    expect(saved[0]?.logPosition).toBe(1);

    let height = 1;
    do {
      height++;
      expect(height).toBeLessThan(100);
      await a.run(`grow-${height}`, [{ stream: s, id: "more", v: height }], {
        full: false,
      });
      await a.cycle();
    } while (!(await w.segments()).get(height)!.snapshot);
    const base = (await w.segments()).get(height)!.base;
    expect(base).toBeGreaterThan(1);

    const fresh = await hosted(w, options);
    for (const { reader } of [warm, fresh]) {
      expect(await keysOf(reader)).toEqual(["first", "more"]);
      expect(saved.at(-1)?.logPosition).toBe(height);
    }
    expect(saved).toHaveLength(3);
    expect(saved[1]).toEqual(saved[2]);
    // Even a warm reload has no proof for a position before the snapshot.
    saved[0] = { ...saved[0]!, logHash: "0x" + "a".repeat(64) };
    warm.reader.invalidatePosition(saved[0], "behind");
    expect(await keysOf(warm.reader)).toEqual(["first", "more"]);
    expect(saved.at(-1)).toEqual(saved[1]);
    await a.run("tail", [{ stream: s, id: "tail" }], { full: false });
    await a.cycle();
    expect(await keysOf(warm.reader)).toEqual(["first", "more", "tail"]);
    expect(saved.at(-1)?.logPosition).toBe(height + 1);
  });

  it("checks the first listing against a lazily fetched hash at the same height", async () => {
    const { w, log } = await withDelete();
    const original = log[2]!;
    log[2] = { ...original, dataHash: "0x" + "0".repeat(64) };
    const seen: string[] = [];
    const { reader, gets } = await hosted(w, {
      loadPosition: async (source) => {
        seen.push(source.connector);
        return {
          ...source,
          controlVersion: 1,
          logPosition: 3,
          logHash: original.dataHash,
        };
      },
    });
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    expect(gets).toEqual([]);
    log[2] = original;
    expect(await keysOf(reader)).toEqual(["kept"]);
    expect(seen).toEqual([CONNECTOR]);
  });

  it.each([false, true])(
    "keeps a checked hash authoritative after a late conflicting listing (advance=%s)",
    async (advance) => {
      const { w, a, log } = await withDelete();
      const original = log[2]!;
      const held = gate(),
        listed = gate();
      let first = true;
      const { reader } = await hosted(w, {
        wrapList: (list) => async () => {
          const rows = await list();
          if (first) {
            first = false;
            listed.open();
            await held.wait();
          }
          return rows;
        },
        loadPosition: async (source) => ({
          ...source,
          controlVersion: 1,
          logPosition: 3,
          logHash: original.dataHash,
        }),
      });
      log[2] = { ...original, dataHash: "0x" + "0".repeat(64) };
      const late = keysOf(reader).catch(() => null);
      await listed.wait();
      log[2] = original;
      expect(await keysOf(reader)).toEqual(["kept"]);
      const expected = ["kept"];
      if (advance) {
        await a.run("run-more", [{ stream: s, id: "more" }], { full: false });
        await a.cycle();
        expected.push("more");
        expect(await keysOf(reader)).toEqual(expected);
      }
      held.open();
      await late;
      for (let i = 0; i < 3; i++)
        expect(await keysOf(reader)).toEqual(expected);
    },
  );

  it.each([false, true])(
    "refuses a saved source omitted from a cold listing (wildcard=%s)",
    async (wildcard) => {
      const { w } = await withDelete();
      const missing = wildcard
        ? { connector: "missing", namespace: "" }
        : { connector: CONNECTOR, namespace: "0123456789abcdef" };
      const { reader, gets } = await hosted(w, {
        listPositionSources: async () => [missing],
        loadPosition: async (source) =>
          source.connector === missing.connector &&
          source.namespace === missing.namespace
            ? { ...source, controlVersion: 1, logPosition: 3 }
            : null,
      });
      const access = reader.forGrant(
        wildcard ? { connectors: "all" } : grant(CONNECTOR),
      );
      expect(await refused(access.list({ canRead }))).toMatchObject(rolledBack);
      expect(gets).toEqual([]);
      expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    },
  );

  it("holds a new process to the positions it is given", async () => {
    const { w, a, log } = await withDelete();
    const seen: HostedSourcePosition[] = [];
    const warm = await hosted(w, { onPosition: (p) => void seen.push(p) });
    await keysOf(warm.reader);
    await keysOf(warm.reader);
    expect(seen).toEqual([
      {
        connector: CONNECTOR,
        namespace: "",
        controlVersion: 1,
        logPosition: 3,
        logHash: log[2]!.dataHash.toLowerCase(),
      },
    ]);
    const fresh = () => hosted(w, { knownPositions: seen });
    expect(await keysOf((await fresh()).reader)).toEqual(["kept"]);
    const lost = log.splice(-1);
    const { reader, gets } = await fresh();
    expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
    expect(gets).toEqual([]);
    // Another history at the known position.
    const b = await w.device("b");
    await b.cycle();
    for (const id of ["p", "q"]) {
      await b.run(`run-${id}`, [{ stream: s, id }], { full: false });
      await b.cycle();
      expect(await refused(keysOf((await fresh()).reader))).toMatchObject(
        rolledBack,
      );
    }
    log.splice(2, log.length, ...lost);
    expect(await keysOf(reader)).toEqual(["kept"]);
    // A source no listing shows is not absent, and a delete is reported.
    const gone = { ...seen[0]!, connector: "lost" };
    const { reader: other } = await hosted(w, { knownPositions: [gone] });
    expect(await stateOf(other, grant("lost"))).toMatchObject({
      reason: "rolled_back",
    });
    await deleteSource(a);
    await refused(keysOf(warm.reader));
    expect(seen.at(-1)).toMatchObject({ controlVersion: 2, logPosition: 0 });
  });

  it("refuses a log or a control row that is gone, and serves it when it is back", async () => {
    for (const scope of [LOG, CONNECTION_ID]) {
      const { w } = await published(["x"]);
      const { reader } = await hosted(w);
      expect(await keysOf(reader)).toEqual(["x"]);
      const rows = w.gateway.versions.get(scope)!;
      w.gateway.versions.delete(scope);
      for (let i = 0; i < 2; i++)
        expect(await refused(keysOf(reader))).toMatchObject({
          errorCode: "SOURCE_FAILED",
          sources: [{ reason: "rolled_back" }],
        });
      w.gateway.versions.set(scope, rows);
      expect(await keysOf(reader)).toEqual(["x"]);
    }
  });

  it.each([false, true])(
    "refuses a tombstone below a saved log in the same control lifetime (cached=%s)",
    async (cached) => {
      const { w, a } = await published(["one", "two"]);
      const saved = {
        connector: CONNECTOR,
        namespace: "",
        controlVersion: 1,
        logPosition: 2,
        logHash: w.gateway.versions.get(LOG)![1]!.dataHash,
      };
      await deleteSource(a);
      const controls = w.gateway.versions.get(CONNECTION_ID)!;
      const active = controls.shift()!;
      let checkpoint = cached ? null : saved;
      const { reader } = await hosted(w, {
        loadPosition: async () => checkpoint,
      });
      if (cached) {
        expect(await stateOf(reader)).toMatchObject({
          state: "deleted",
          position: { controlVersion: 1, logPosition: 0 },
        });
        checkpoint = saved;
        reader.invalidatePosition(saved, "behind");
      }
      expect(await refused(stateOf(reader))).toMatchObject(rolledBack);
      controls.unshift(active);
      expect(await stateOf(reader)).toMatchObject({
        state: "deleted",
        position: { controlVersion: 2, logPosition: 0 },
      });
    },
  );

  it("does not bring back a deleted source", async () => {
    const { w, a } = await published(["x"]);
    const { reader } = await hosted(w);
    await keysOf(reader);
    await deleteSource(a);
    await refused(keysOf(reader));
    w.gateway.versions.get(CONNECTION_ID)!.splice(-1);
    w.gateway.versions.get(LOG)!.splice(1);
    expect(await refused(keysOf(reader))).toMatchObject({
      sources: [{ reason: "rolled_back" }],
    });
  });

  it("a fresh reader refuses a log older than the caller's floor", async () => {
    const { w, a } = await published(["x", "y"]);
    const warm = await hosted(w);
    const ready = await stateOf(warm.reader);
    if (ready.state !== "ready") throw new Error("the source is not ready");
    const floors = [ready.position];
    const removed = w.gateway.versions.get(LOG)!.splice(-1);

    const cold = await hosted(w);
    const given = { connectors: [CONNECTOR], floors };
    expect(await stateOf(cold.reader, given)).toMatchObject({
      state: "failed",
      reason: "behind_floor",
      retryable: true,
    });
    expect(
      await refused(cold.reader.forGrant(given).resolve(ask())),
    ).toMatchObject({ errorCode: "SOURCE_FAILED" });
    expect(cold.gets).toEqual([]);

    w.gateway.versions.get(LOG)!.push(...removed);
    expect(await stateOf(cold.reader, given)).toEqual(ready);
    // The floor of an ended lifetime does not refuse the one after it.
    await deleteSource(a);
    expect(await stateOf(cold.reader, given)).toMatchObject({
      state: "deleted",
    });
    await a.run("run-new", [{ stream: s, id: "new" }], { connect: true });
    await a.cycle();
    expect(await stateOf(cold.reader, given)).toMatchObject({ state: "ready" });
    expect(await keysOf(cold.reader)).toEqual(["new"]);
  });

  const floorOf = (logPosition: number, namespace = ""): HostedGrant => ({
    connectors: [CONNECTOR],
    floors: [
      { connector: CONNECTOR, namespace, controlVersion: 1, logPosition },
    ],
  });
  const belowFloor = { state: "failed", reason: "behind_floor" };

  it("refuses a load that listed again and got less than the floor", async () => {
    const { w } = await published(["x", "y", "z"]);
    let lists = 0;
    const { reader } = await hosted(w, {
      wrapList: (list) => async () => {
        if (++lists === 3) w.gateway.versions.get(LOG)!.splice(-1);
        return list();
      },
    });
    expect(await keysOf(reader)).toEqual(["x", "y", "z"]);
    w.gateway.versions.get(LOG)!.splice(-1);
    // Its own listing shows 2, a later one 1, and this reader knows 3.
    for (const floor of [2, 1])
      expect(await stateOf(reader, floorOf(floor))).toMatchObject({
        state: "failed",
        reason: "rolled_back",
      });
  });

  it("refuses a copy below its floor that another call loaded", async () => {
    const { w } = await published(["x", "y", "z"]);
    const { open, wait } = gate();
    let lists = 0;
    const { reader } = await hosted(w, {
      wrapList: (list) => async () => {
        const first = ++lists === 1;
        const rows = await list();
        if (first) await wait();
        return rows;
      },
    });
    const floored = stateOf(reader, floorOf(3));
    await soon();
    w.gateway.versions.get(LOG)!.splice(-2);
    expect(await keysOf(reader)).toEqual(["x"]);
    open();
    // The late listing shows 3, so from now on nobody is served 1.
    expect(await floored).toMatchObject(belowFloor);
    expect(await stateOf(reader)).toMatchObject({
      state: "failed",
      reason: "rolled_back",
    });
  });

  it("refuses when the source goes below the floor during the read", async () => {
    const { w } = await published(["x", "y", "z"]);
    const { reader } = await hosted(w);
    let went = false;
    const listed = reader.forGrant(floorOf(3)).listScopes({
      canRead: async () => {
        if (!went) {
          went = true;
          w.gateway.versions.get(LOG)!.splice(-2);
          expect(await refused(keysOf(reader))).toMatchObject(rolledBack);
        }
        return true;
      },
    });
    expect(await refused(listed)).toMatchObject({
      errorCode: "SOURCE_FAILED",
      sources: [{ reason: "behind_floor" }],
    });
  });

  it("does not call a source absent that a floor names and no listing does", async () => {
    const namespace = "00112233445566aa";
    const { w } = await published(["x"]);
    const { reader } = await hosted(w);
    // The connector has another source, or none at all.
    for (const connector of [CONNECTOR, "lost"]) {
      const reads = reader.forGrant({
        connectors: [connector],
        floors: [{ connector, namespace, controlVersion: 1, logPosition: 3 }],
      });
      expect(await reads.sources()).toContainEqual(
        expect.objectContaining({ connector, namespace, ...belowFloor }),
      );
      expect(await refused(reads.listScopes({ canRead }))).toMatchObject({
        errorCode: "SOURCE_FAILED",
      });
      expect(
        await refused(
          reads
            .recordsFor(() => ({ connector, namespace }))
            .listRecords({ connectionId: "i", stream: s }),
        ),
      ).toMatchObject({ errorCode: "SOURCE_FAILED" });
    }
  });

  it("holds a source to every floor the caller names for it", async () => {
    const { w } = await published(["x"]);
    const { reader } = await hosted(w);
    const floors = [1, 2].flatMap((position) => floorOf(position).floors!);
    expect(
      await stateOf(reader, { connectors: [CONNECTOR], floors }),
    ).toMatchObject(belowFloor);
  });
});

describe("hosted reader: calls at the same time", () => {
  it("share one cold load", async () => {
    const { w } = await published(["x", "y", "z"]);
    const alone = await hosted(w);
    await keysOf(alone.reader);
    const { open, wait } = gate();
    const { reader, gets } = await hosted(w, {
      onGet: async () => void (await wait()),
    });
    const reads = Array.from({ length: 6 }, () => keysOf(reader));
    open();
    for (const keys of await Promise.all(reads))
      expect(keys).toEqual(["x", "y", "z"]);
    expect(gets.sort()).toEqual(alone.gets.sort());
  });

  it("share one load that fails, and the next read tries again", async () => {
    const { w } = await published(["x", "y"]);
    const head = (await w.segmentKeys()).get(2)!;
    const { open, wait } = gate();
    let broken = true;
    const { reader, gets } = await hosted(w, {
      onGet: async () => {
        await wait();
        return broken ? new Uint8Array([1]) : undefined;
      },
    });
    const reads = Array.from({ length: 5 }, () => refused(keysOf(reader)));
    // Every call has listed and waits for the one load.
    await new Promise((resolve) => setTimeout(resolve, 200));
    open();
    await Promise.all(reads);
    expect(gets).toEqual([head]);
    broken = false;
    expect(await keysOf(reader)).toEqual(["x", "y"]);
  });

  it("say the source is loading, and the load goes on", async () => {
    const { w } = await published(["x"]);
    const { open, wait } = gate();
    const { reader } = await hosted(w, {
      waitMs: 30,
      onGet: async () => void (await wait()),
    });
    expect(await stateOf(reader)).toMatchObject({ state: "loading" });
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_LOADING",
      retryable: true,
    });
    open();
    const given = { ...grant(CONNECTOR), waitMs: 10_000 };
    expect(await stateOf(reader, given)).toMatchObject({ state: "ready" });
  });

  it("a source that is loading does not hold up another", async () => {
    const { w, a } = await published(["x"]);
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    const { open, wait } = gate();
    const { reader } = await hosted(w, {
      onGet: async (key) =>
        key.startsWith(logScope(OTHER, "")) ? void (await wait()) : undefined,
    });
    const slow = keysOf(reader, s, OTHER);
    expect(await keysOf(reader)).toEqual(["x"]);
    const both = await reader
      .forGrant({ connectors: [CONNECTOR, OTHER], waitMs: 30 })
      .list({ canRead });
    expect(both.scopes.map((entry) => entry.connector)).toEqual([CONNECTOR]);
    expect(both.sources.map((source) => source.state)).toEqual([
      "ready",
      "loading",
    ]);
    open();
    expect(await slow).toEqual(["o"]);
  });

  it("a load nobody waits for any more does not start", async () => {
    const { w, a } = await published(["x"]);
    const names = ["active", "left", "left2", "shared", "live"];
    for (const connector of names)
      await a.run(`run-${connector}`, [{ stream: s, id: connector }], {
        connector,
      });
    await a.cycle();
    const { open, wait } = gate();
    const { reader, gets } = await hosted(w, {
      maxConcurrentLoads: 1,
      onGet: async () => void (await wait()),
    });
    const brief = (connector: string) =>
      stateOf(reader, { ...grant(connector), waitMs: 100 });
    const leaving = [brief("active")];
    await soon(30);
    leaving.push(brief("left"), brief("left2"), brief("shared"));
    await soon(30);
    const staying = keysOf(reader, s, "shared");
    const live = keysOf(reader, s, "live");
    for (const state of await Promise.all(leaving))
      expect(state).toMatchObject({ state: "loading" });
    open();
    expect(await staying).toEqual(["shared"]);
    expect(await live).toEqual(["live"]);
    await soon();
    const loaded = names.filter((name) =>
      gets.some((key) => key.startsWith(logScope(name, ""))),
    );
    expect(loaded).toEqual(["active", "shared", "live"]);
    // The active load went on, and one that was given up begins when asked.
    const fetched = gets.length;
    expect(await keysOf(reader, s, "active")).toEqual(["active"]);
    expect(gets.length).toBe(fetched);
    expect(await keysOf(reader, s, "left")).toEqual(["left"]);
  });

  it("does not take an answer that came late for a gateway that went back", async () => {
    const { w, a } = await published(["x"]);
    const asked = gate();
    const answered = gate();
    let lists = 0;
    const { reader, gets } = await hosted(w, {
      // The third listing is taken before the save and arrives after it; the
      // second is taken after the save.
      wrapList: (list) => async () => {
        const call = ++lists;
        if (call === 2) await asked.wait();
        const rows = await list();
        if (call === 3) await answered.wait();
        return rows;
      },
    });
    await keysOf(reader);
    const first = keysOf(reader);
    const second = keysOf(reader);
    await new Promise((resolve) => setTimeout(resolve, 100));
    await a.run("run-y", [{ stream: s, id: "y" }], { full: false });
    await a.cycle();
    asked.open();
    expect(await first).toEqual(["x", "y"]);
    const fetched = gets.length;
    answered.open();
    expect(await second).toEqual(["x", "y"]);
    expect(gets.length).toBe(fetched);
  });

  it("asks again when a source changed during the read", async () => {
    const { w, a } = await published(["x"]);
    const { reader } = await hosted(w);
    let deleted = false;
    const listed = await reader.forGrant(grant(CONNECTOR)).listScopes({
      canRead: async () => {
        if (!deleted) {
          deleted = true;
          await deleteSource(a);
          await refused(keysOf(reader));
        }
        return true;
      },
    });
    expect(listed).toEqual([]);
  });

  it("ends a long read of rows that were dropped under it", async () => {
    const { w, a } = await published(["x", "y"]);
    const { reader } = await hosted(w);
    const rows = reader
      .forGrant(grant(CONNECTOR))
      .recordsFor(link)
      .streamRecords(CONNECTOR, s)
      [Symbol.asyncIterator]();
    expect((await rows.next()).done).toBe(false);
    await deleteSource(a);
    await refused(keysOf(reader));
    expect(await refused(rows.next())).toMatchObject({
      errorCode: "READ_CHANGED",
      retryable: true,
    });
  });
});

describe("hosted reader: the size of a source", () => {
  const large = async () => {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    for (const id of ["p", "q", "r"]) {
      await a.run(`run-${id}`, [{ stream: s, id, pad: 5000 }], { full: false });
      await a.cycle();
    }
    return { w, a };
  };

  it("refuses a source by what its newest segment lists, after one object", async () => {
    const { w, a } = await large();
    const { reader, gets } = await hosted(w, { maxSourceBytes: 10_000 });
    const state = await stateOf(reader);
    expect(state).toMatchObject({ state: "too_large", maxBytes: 10_000 });
    expect(state.state === "too_large" && state.bytes).toBeGreaterThan(15_000);
    expect(gets).toEqual([(await w.segmentKeys()).get(3)]);
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_TOO_LARGE",
      retryable: false,
    });
    expect(gets.length).toBe(1);
    // Another source of the same reader still loads.
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
  });

  it("loads at most so many sources at once", async () => {
    const { w, a } = await published(["x"]);
    const connectors = [CONNECTOR, OTHER, "third"];
    for (const connector of connectors.slice(1))
      await a.run(`run-${connector}`, [{ stream: s, id: "o" }], { connector });
    await a.cycle();
    const positions: string[] = [];
    let now = 0;
    let most = 0;
    const { reader } = await hosted(w, {
      maxConcurrentLoads: 2,
      onPosition: ({ connector }) => positions.push(connector),
      onGet: async () => {
        most = Math.max(most, ++now);
        await new Promise((resolve) => setTimeout(resolve, 20));
        now--;
        return undefined;
      },
    });
    const statuses = await reader.forGrant(grant(...connectors)).sources();
    expect(statuses.map(({ state }) => state)).toEqual([
      "ready",
      "ready",
      "ready",
    ]);
    expect(most).toBe(2);
    expect(positions.sort()).toEqual([...connectors].sort());
  });

  it("counts bodies stored beside the log as they load, and removes the rows", async () => {
    const w = await world({ streams: 1, partTargetBytes: 4096 });
    const a = await w.device("a");
    await a.run("run-1", [{ stream: s, id: "big", pad: 40_000 }]);
    await a.cycle();
    const driver = openBetterSqlite3(":memory:");
    const { reader } = await hosted(w, { maxSourceBytes: 10_000, driver });
    expect(await stateOf(reader)).toMatchObject({ state: "too_large" });
    expect(await driver.query("SELECT 1 FROM records")).toEqual([]);
    const roomy = await hosted(w, { maxSourceBytes: 60_000 });
    expect(await keysOf(roomy.reader)).toEqual(["big"]);
  });

  it("drops a warm source that grew past the limit", async () => {
    const { w, a } = await large();
    const driver = openBetterSqlite3(":memory:");
    const { reader } = await hosted(w, {
      maxSourceBytes: 20_000,
      maxConcurrentLoads: 1,
      driver,
    });
    expect(await keysOf(reader)).toEqual(["p", "q", "r"]);
    await a.run("run-more", [{ stream: s, id: "more", pad: 5000 }], {
      full: false,
    });
    await a.cycle();
    expect(await stateOf(reader)).toMatchObject({ state: "too_large" });
    expect(await driver.query("SELECT 1 FROM records")).toEqual([]);
    // It was tried twice, in one turn that it gave back.
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
  });

  const stored = async (w: World) => {
    let bytes = 0;
    for (const key of w.innerBlobs.keys())
      bytes += (await w.innerBlobs.get(key))!.length;
    return bytes;
  };

  it.each([
    [
      "a record that goes back and forth",
      [["a"], ["b"], ["a"], ["b"], ["a"], ["b"]],
    ],
    ["a record deleted and added again", [["a"], [null], ["a"], [null], ["a"]]],
    ["a record two devices save", [["a"], ["a", 1], ["b"], ["a", 1]]],
  ] as const)("counts a stored body once: %s", async (_name, writes) => {
    const w = await world({ streams: 1, partTargetBytes: 4096 });
    const devices = [await w.device("a"), await w.device("b")];
    for (const [i, [padWith, by]] of writes.entries()) {
      const device = devices[by ?? 0]!;
      await device.cycle();
      await device.run(
        `run-${i}`,
        [
          padWith === null
            ? { stream: s, id: "big", remove: true }
            : { stream: s, id: "big", pad: 40_000, padWith },
        ],
        { full: false, covered: [s] },
      );
      await device.cycle();
    }
    const maxSourceBytes = await stored(w);
    const { reader } = await hosted(w, { maxSourceBytes });
    expect(await keysOf(reader)).toEqual(["big"]);
  });

  it("counts what it fetches when the listing did not show the log", async () => {
    const { w } = await large();
    let first = true;
    const { reader } = await hosted(w, {
      maxSourceBytes: 10_000,
      // Taken between the commit of the control row and that of the log.
      wrapList: (list) => async () => {
        const rows = await list();
        const shown = first ? rows.filter((r) => r.scope !== LOG) : rows;
        first = false;
        return shown;
      },
    });
    expect(await stateOf(reader)).toMatchObject({ state: "too_large" });
  });

  it("counts every object as storage holds it, encrypted", async () => {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    // Each object takes 400 bytes more in storage than it has in clear.
    const keys: LocalSyncDeps["keys"] = {
      ...a.deps.keys,
      encrypt: async (_scope, bytes) => padded(bytes),
      encryptPart: async (_scope, bytes) => padded(bytes),
      decrypt: async (_scope, bytes) => bytes.slice(0, -400),
    };
    const padded = (bytes: Uint8Array) => {
      const cipher = new Uint8Array(bytes.length + 400);
      cipher.set(bytes);
      return cipher;
    };
    Object.assign(a.deps, { keys });
    for (const id of ["p", "q", "r"]) {
      await a.run(`run-${id}`, [{ stream: s, id }], { full: false });
      await a.cycle();
    }
    const all = await stored(w);
    const exact = await hosted(w, { keys, maxSourceBytes: all });
    expect(await keysOf(exact.reader)).toEqual(["p", "q", "r"]);
    // Read again, nothing is counted twice.
    expect(await keysOf(exact.reader)).toEqual(["p", "q", "r"]);
    const { reader } = await hosted(w, { keys, maxSourceBytes: all - 1 });
    expect(await stateOf(reader)).toMatchObject({
      state: "too_large",
      bytes: all,
    });
  });

  it("refuses an object by the length storage declares, and takes none of it", async () => {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    await a.run("run-1", [{ stream: s, id: "big", pad: 40_000 }]);
    await a.cycle();
    const { reader, arrived } = await hosted(w, { maxSourceBytes: 10_000 });
    const state = await stateOf(reader);
    expect(state).toMatchObject({ state: "too_large" });
    expect(state.state === "too_large" && state.bytes).toBeGreaterThan(40_000);
    expect(arrived()).toBe(0);
  });

  it.each([
    ["one object", undefined],
    ["the pieces of a body", 4096],
  ])(
    "stops a download of unknown length at the limit: %s",
    async (_name, partTargetBytes) => {
      const w = await world({
        streams: 1,
        ...(partTargetBytes && { partTargetBytes }),
      });
      const a = await w.device("a");
      await a.run("run-1", [{ stream: s, id: "big", pad: 40_000 }]);
      await a.cycle();
      const { reader, arrived } = await hosted(w, {
        maxSourceBytes: 10_000,
        undeclared: true,
      });
      expect(await stateOf(reader)).toMatchObject({ state: "too_large" });
      // Up to 16 pieces are on the way at once, one chunk of each too many.
      expect(arrived()).toBeLessThanOrEqual(10_000 + 16 * CHUNK);
      expect(arrived()).toBeGreaterThan(9_000);
    },
  );

  it("stops a download where the sources together reach the limit", async () => {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    for (const [connector, pad] of [
      [CONNECTOR, 4000],
      [OTHER, 8000],
    ] as const)
      await a.run(`run-${connector}`, [{ stream: s, id: "o", pad }], {
        connector,
      });
    await a.cycle();
    const { reader, arrived } = await hosted(w, {
      maxSourceBytes: 10_000,
      maxTotalBytes: 10_000,
      undeclared: true,
    });
    const rows = reader
      .forGrant(grant(CONNECTOR))
      .recordsFor(link)
      .streamRecords(CONNECTOR, s)
      [Symbol.asyncIterator]();
    await rows.next();
    const held = arrived();
    expect(
      await stateOf(reader, { ...grant(OTHER), waitMs: 200 }),
    ).toMatchObject({ state: "loading" });
    expect(arrived()).toBeLessThanOrEqual(10_000 + CHUNK);
    expect(held).toBeGreaterThan(0);
    const waiting = keysOf(reader, s, OTHER);
    expect((await rows.next()).done).toBe(true);
    expect(await waiting).toEqual(["o"]);
  });

  it("does not count the log of a lifetime that ended", async () => {
    const { w, a } = await large();
    const old = w.gateway.versions.get(LOG)!.slice();
    await deleteSource(a);
    await a.run("run-new", [{ stream: s, id: "new" }], { connect: true });
    // Connected again, and nothing of the new lifetime is published.
    const position = w.gateway.versions.get(LOG)!.length;
    w.gateway.versions.set(LOG, old);
    const { reader, gets } = await hosted(w, { maxSourceBytes: 10_000 });
    expect(await stateOf(reader)).toMatchObject({
      state: "ready",
      position: { logPosition: old.length },
    });
    expect(await keysOf(reader)).toEqual([]);
    expect(gets.length).toBe(1);
    expect(position).toBeGreaterThan(0);
  });
});

describe("hosted reader: what it holds at once", () => {
  const names = ["c1", "c2", "c3", "c4", "c5", "c6"];
  /** Six sources of some 9 KB each. */
  async function six() {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    for (const connector of names)
      await a.run(
        `run-${connector}`,
        [{ stream: s, id: connector, pad: 9000 }],
        {
          connector,
        },
      );
    await a.cycle();
    return { w, a };
  }
  const limits = { maxSourceBytes: 12_000, maxTotalBytes: 24_000 };
  const connectorOf = (key: string) =>
    names.find((name) => key.startsWith(logScope(name, "")))!;
  const heldBy = async (driver: ReturnType<typeof openBetterSqlite3>) =>
    (
      await driver.query<{ id: string }>(
        "SELECT DISTINCT connection_id AS id FROM records ORDER BY id",
      )
    ).map(({ id }) => names.find((name) => controlScope(name, "") === id));

  it.each([
    [undefined, 2],
    [1, 1],
    [3, 3],
  ])(
    "loads few sources at a time (%s: %s)",
    async (maxConcurrentLoads, most) => {
      const { w } = await six();
      const live = new Map<string, number>();
      let peak = 0;
      const { reader } = await hosted(w, {
        ...(maxConcurrentLoads && { maxConcurrentLoads }),
        onGet: async (key) => {
          const name = connectorOf(key);
          live.set(name, (live.get(name) ?? 0) + 1);
          peak = Math.max(peak, live.size);
          await soon(10);
          if (live.get(name) === 1) live.delete(name);
          else live.set(name, live.get(name)! - 1);
          return undefined;
        },
      });
      const states = await reader.forGrant(grant(...names)).sources();
      expect(states.map(({ state }) => state)).toEqual(
        names.map(() => "ready"),
      );
      expect(peak).toBe(most);
    },
  );

  it("removes the source read longest ago to make room", async () => {
    const { w } = await six();
    const driver = openBetterSqlite3(":memory:");
    const { reader, gets } = await hosted(w, { ...limits, driver });
    await keysOf(reader, s, "c1");
    await keysOf(reader, s, "c2");
    await keysOf(reader, s, "c1");
    expect(await keysOf(reader, s, "c3")).toEqual(["c3"]);
    expect(await heldBy(driver)).toEqual(["c1", "c3"]);
    // What was removed loads again, with the same data.
    const fetched = gets.length;
    expect(await keysOf(reader, s, "c2")).toEqual(["c2"]);
    expect(gets.length).toBeGreaterThan(fetched);
    expect(await heldBy(driver)).toEqual(["c2", "c3"]);
  });

  it("says when one request needs more than it can hold, and serves the rest", async () => {
    const { w } = await six();
    const { reader } = await hosted(w, limits);
    const all = reader.forGrant(grant(...names));
    const started = Date.now();
    const { scopes, sources } = await all.list({ canRead });
    expect(Date.now() - started).toBeLessThan(10_000);
    const ready = sources.filter(({ state }) => state === "ready");
    expect(ready.length).toBe(2);
    expect(scopes.map((entry) => entry.connector).sort()).toEqual(
      ready.map(({ connector }) => connector).sort(),
    );
    for (const source of sources.filter(({ state }) => state !== "ready"))
      expect(source).toMatchObject({
        state: "failed",
        reason: "over_budget",
        retryable: false,
      });
    expect(await refused(all.listScopes({ canRead }))).toMatchObject({
      code: 413,
      errorCode: "REQUEST_TOO_LARGE",
      retryable: false,
    });
    // One at a time they all fit.
    for (const name of names)
      expect(await keysOf(reader, s, name)).toEqual([name]);
  });

  it("answers reads of two sources each that cannot all be held", async () => {
    const { w } = await six();
    const { reader } = await hosted(w, {
      ...limits,
      onGet: async () => void (await soon(5)),
    });
    const pairs = [
      ["c1", "c2"],
      ["c3", "c4"],
      ["c5", "c6"],
      ["c2", "c3"],
      ["c4", "c1"],
      ["c6", "c1"],
    ];
    const listed = await Promise.all(
      [...pairs, ...pairs].map((pair) =>
        reader.forGrant(grant(...pair)).listScopes({ canRead }),
      ),
    );
    expect(
      listed.map((scopes) => scopes.map((entry) => entry.connector).sort()),
    ).toEqual([...pairs, ...pairs].map((pair) => [...pair].sort()));
  }, 30_000);

  it("a source that grows while it loads does not stop another that does", async () => {
    const w = await world({ streams: 1, partTargetBytes: 4096 });
    const a = await w.device("a");
    for (const connector of ["c1", "c2"])
      await a.run(
        `run-${connector}`,
        ["p", "q"].map((id) => ({
          stream: s,
          id,
          pad: 10_000,
          padWith: id,
        })),
        { connector },
      );
    await a.cycle();
    const { reader } = await hosted(w, {
      maxSourceBytes: 30_000,
      maxTotalBytes: 30_000,
      onGet: async () => void (await soon(5)),
    });
    expect(
      await Promise.all(["c1", "c2"].map((name) => keysOf(reader, s, name))),
    ).toEqual([
      ["p", "q"],
      ["p", "q"],
    ]);
  });

  it("does not remove a source while a stream or a body of it is read", async () => {
    const { w } = await six();
    const driver = openBetterSqlite3(":memory:");
    const { reader } = await hosted(w, {
      maxSourceBytes: 12_000,
      maxTotalBytes: 12_000,
      driver,
    });
    const reads = reader.forGrant(grant("c1"));
    const rows = reads
      .recordsFor(link)
      .streamRecords("c1", s)
      [Symbol.asyncIterator]();
    expect((await rows.next()).done).toBe(false);
    const next = { ...grant("c2"), waitMs: 100 };
    expect(await stateOf(reader, next)).toMatchObject({ state: "loading" });
    expect((await rows.next()).done).toBe(true);

    const decision = await reads.resolveStreaming(ask(s, "c1"));
    expect(await stateOf(reader, next)).toMatchObject({ state: "loading" });
    const waiting = keysOf(reader, s, "c2");
    expect(await bodyOf(decision)).toContain('"c1"');
    expect(await waiting).toEqual(["c2"]);
    expect(await heldBy(driver)).toEqual(["c2"]);
  });

  it("takes the source of a stream nobody reads any more", async () => {
    const { w } = await six();
    const { reader } = await hosted(w, {
      maxSourceBytes: 12_000,
      maxTotalBytes: 12_000,
      waitMs: 200,
    });
    const rows = reader
      .forGrant(grant("c1"))
      .recordsFor(link)
      .streamRecords("c1", s)
      [Symbol.asyncIterator]();
    await rows.next();
    expect(
      await stateOf(reader, { ...grant("c2"), waitMs: 5000 }),
    ).toMatchObject({ state: "ready" });
    expect(await refused(rows.next())).toMatchObject({
      errorCode: "READ_CHANGED",
      retryable: true,
    });
  });
});

describe("hosted reader: every refusal is a HostedReadError", () => {
  it.each([401, 403])("a gateway that answers %s refused", async (status) => {
    const { w } = await published(["x"]);
    const registry = createGatewayStreamSyncRegistry({
      gatewayUrl: "https://gateway.test",
      ownerAddress: OWNER,
      fetch: (async () => new Response("{}", { status })) as typeof fetch,
    });
    const { reader } = await hosted(w, { registry });
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "GATEWAY_REFUSED",
      retryable: false,
    });
  });

  it("a gateway that refuses while a source loads", async () => {
    const { w } = await published(["x"]);
    const { reader } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["x"]);
    let refuse = false;
    const real = w.gateway.fetch;
    w.gateway.fetch = (async (input: string, init?: RequestInit) =>
      refuse
        ? new Response("{}", { status: 403 })
        : real(input, init)) as never;
    w.gateway.versions.get(LOG)!.length = 0;
    w.gateway.versions.delete(LOG);
    let lists = 0;
    const again = await hosted(w, {
      wrapList: (list) => async () => {
        const rows = await list();
        if (++lists === 1)
          // The listing missed the log, so the load asks for its row.
          refuse = true;
        return rows;
      },
    });
    expect(await stateOf(again.reader)).toMatchObject({
      state: "failed",
      reason: "gateway_refused",
      retryable: false,
    });
  });

  it("a full database is not damaged data, and is tried again", async () => {
    const { w } = await published(["x"]);
    let full = true;
    const { reader } = await hosted(w, {
      driver: fullWhen((sql) => full && /INTO records\b/.test(sql)),
    });
    expect(await stateOf(reader)).toMatchObject({
      state: "failed",
      reason: "database_failed",
      retryable: true,
    });
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_FAILED",
    });
    full = false;
    expect(await keysOf(reader)).toEqual(["x"]);
  });

  it("a copy that cannot be removed is refused until it is", async () => {
    const { w, a } = await published(["x"]);
    await a.run("run-other", [{ stream: s, id: "o" }], { connector: OTHER });
    await a.cycle();
    let full = false;
    const { reader } = await hosted(w, {
      driver: fullWhen((sql) => full && /DELETE FROM "?records/.test(sql)),
    });
    expect(await keysOf(reader)).toEqual(["x"]);
    full = true;
    await deleteSource(a);
    await a.run("run-new", [{ stream: s, id: "new" }], { connect: true });
    await a.cycle();
    // The read of another source removes ended ones, and is not stopped by it.
    expect(await keysOf(reader, s, OTHER)).toEqual(["o"]);
    for (let i = 0; i < 2; i++)
      expect(await refused(keysOf(reader))).toMatchObject({
        errorCode: "SOURCE_FAILED",
        sources: [{ reason: "database_failed", retryable: true }],
      });
    full = false;
    expect(await keysOf(reader)).toEqual(["new"]);
  });

  it("a database that fails under a query", async () => {
    const { w } = await published(["x"]);
    const driver = openBetterSqlite3(":memory:");
    let broken = false;
    const { reader } = await hosted(w, {
      driver: {
        ...driver,
        query: (async (...args: Parameters<typeof driver.query>) => {
          if (broken) throw new Error("disk I/O error");
          return driver.query(...args);
        }) as typeof driver.query,
      },
    });
    expect(await keysOf(reader)).toEqual(["x"]);
    broken = true;
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "SOURCE_FAILED",
      retryable: true,
    });
  });

  it("a stream and a body that are open when the reader closes", async () => {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    await a.run(
      "run-1",
      Array.from({ length: 1500 }, (_, id) => ({ stream: s, id: `${id}` })),
    );
    await a.cycle();
    const { reader } = await hosted(w);
    const reads = reader.forGrant(grant(CONNECTOR));
    const rows = reads
      .recordsFor(link)
      .streamRecords(CONNECTOR, s)
      [Symbol.asyncIterator]();
    await rows.next();
    const decision = await reads.resolveStreaming(ask());
    if (decision.kind !== "view") throw new Error("no view");
    const body = decision.body.getReader();
    await body.read();
    await reader.close();
    const drain = async (next: () => Promise<{ done?: boolean }>) => {
      while (!(await next()).done);
      return "the end";
    };
    for (const next of [() => rows.next(), () => body.read()])
      expect(await refused(drain(next))).toMatchObject({
        errorCode: "READER_CLOSED",
      });
  });
});

describe("hosted reader: its database", () => {
  it("refuses one that holds rows already", async () => {
    const { w } = await published(["x"]);
    const a = await w.device("b");
    await a.cycle();
    await expect(hosted(w, { driver: a.db })).rejects.toThrow(/empty database/);
  });

  it("closes during a load, and answers nothing afterwards", async () => {
    const { w } = await published(["x"]);
    let asked = () => {};
    const loading = new Promise<void>((resolve) => (asked = resolve));
    const driver = openBetterSqlite3(":memory:");
    const { reader } = await hosted(w, {
      driver,
      onGet: () => {
        asked();
        return new Promise(() => {});
      },
    });
    const read = refused(keysOf(reader));
    await loading;
    await reader.close();
    expect(await read).toMatchObject({ errorCode: "READER_CLOSED" });
    expect(await refused(keysOf(reader))).toMatchObject({
      errorCode: "READER_CLOSED",
    });
    await expect(driver.query("SELECT 1")).rejects.toThrow();
  });
});
