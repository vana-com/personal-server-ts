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
  type HostedSourceStatus,
  type HostedStreamReader,
  type HostedStreamReaderOptions,
} from "../../../core/src/localdb/hosted-reader.js";
import type { LocalSyncDeps } from "../../../core/src/localdb/index.js";
import { createStreamSyncKeyPorts } from "../../../core/src/stream-sync/crypto.js";
import { createGatewayStreamSyncRegistry } from "../../../core/src/stream-sync/index.js";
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
  } = {},
) {
  const { onList, wrapList, onGet, ...overrides } = options;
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
      async get(key: string) {
        gets.push(key);
        const given = await onGet?.(key);
        return given === undefined ? w.innerBlobs.get(key) : given;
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
  return { reader, requests, gets, writes };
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
    await unchanged(async () => expect(await keysOf(reader)).toEqual(["x"]));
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
  it("drops its copy and loads what the gateway shows", async () => {
    const { w } = await published(["x", "y", "z"]);
    const { reader } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["x", "y", "z"]);
    w.gateway.versions.get(LOG)!.splice(-2);
    expect(await keysOf(reader)).toEqual(["x"]);
    expect(await stateOf(reader)).toMatchObject({
      state: "ready",
      position: { logPosition: 1 },
    });
  });

  it("loads another history that reused the positions", async () => {
    const { w, a } = await published(["x"]);
    const b = await w.device("b");
    await b.cycle();
    await a.run("run-y", [{ stream: s, id: "y" }], { full: false });
    await a.cycle();
    const { reader } = await hosted(w);
    expect(await keysOf(reader)).toEqual(["x", "y"]);
    w.gateway.versions.get(LOG)!.splice(-1);
    for (const id of ["p", "q"]) {
      await b.run(`run-${id}`, [{ stream: s, id }], { full: false });
      await b.cycle();
    }
    expect(await keysOf(reader)).toEqual(["p", "q", "x"]);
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
});

describe("hosted reader: calls at the same time", () => {
  /** A storage that holds its answers until it is told to go on. */
  function gate() {
    let open = () => {};
    const opened = new Promise<void>((resolve) => (open = resolve));
    return { open, wait: () => opened };
  }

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
    const { reader } = await hosted(w, { maxSourceBytes: 20_000, driver });
    expect(await keysOf(reader)).toEqual(["p", "q", "r"]);
    await a.run("run-more", [{ stream: s, id: "more", pad: 5000 }], {
      full: false,
    });
    await a.cycle();
    expect(await stateOf(reader)).toMatchObject({ state: "too_large" });
    expect(await driver.query("SELECT 1 FROM records")).toEqual([]);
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
