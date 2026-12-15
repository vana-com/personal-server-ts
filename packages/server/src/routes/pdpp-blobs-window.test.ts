import Database from "better-sqlite3";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
  type PdppRecordStore,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import type { BlobReadStore } from "@opendatalabs/personal-server-ts-core/pdpp-http";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type { Grant } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import { createTestBoundRecordStore } from "../__fixtures__/bound-record-store.js";
import { pdppBlobsRoutes } from "./pdpp-blobs.js";

/**
 * A ranged read of a blob this process already read whole and verified reads
 * only its window (core/src/pdpp-http/pdpp-blobs.ts). These tests drive the
 * real route over real stores and check two things: the window is read from
 * storage without a second whole read, and a window reaches nothing a whole
 * read would not.
 */

function clientGrant(fields = ["id", "blob_ref"], instance = "inst_1"): Grant {
  return {
    version: "0.1.0",
    grant_id: "grant_1",
    issued_at: "2026-01-01T00:00:00Z",
    subject: { id: "sub_1" },
    client: { client_id: "client_1" },
    source: { kind: "provider_native", id: "src_1" },
    source_declaration: { version: "1" },
    purpose_code: "test",
    access_mode: "continuous",
    streams: [{ name: "media", instance_ids: [instance], fields }],
  };
}

const declarations = createStreamDeclarationRegistry([
  {
    name: "media",
    semantics: "mutable_state",
    primaryKey: ["id"],
    cursorField: "emitted_at",
    requiredFields: ["id"],
  },
]);

const backends: Array<{
  name: string;
  open: () => { store: PdppRecordStore; db?: Database.Database };
}> = [
  { name: "memory", open: () => ({ store: createMemoryRecordStore() }) },
  {
    name: "sqlite",
    open: () => {
      const db = new Database(":memory:");
      return { store: createTestBoundRecordStore(db), db };
    },
  },
];

const payload = (size: number) =>
  Uint8Array.from({ length: size }, (_, i) => (i * 7 + (i >> 8)) % 256);
const bytesOf = async (res: Response) =>
  new Uint8Array(await res.arrayBuffer());

describe.each(backends)("blob windows ($name store)", ({ open }) => {
  let stores: PdppRecordStore[] = [];
  afterEach(() => {
    for (const store of stores) store.close();
    stores = [];
  });

  function ingest(store: PdppRecordStore, bytes: Uint8Array, key = "media_1") {
    const meta = store.storeBlobBytes(bytes, "application/octet-stream");
    store.ingestBatch(
      [
        {
          instance: "inst_1",
          stream: "media",
          key,
          data: { id: key, blob_ref: { blob_id: meta.blobId } },
          emitted_at: "2026-04-01T00:00:00.000Z",
        },
      ],
      () => "mutable_state",
      () => ["id"],
    );
    return meta;
  }

  /** The real route over the real store, with every storage read counted. */
  function setup(
    bytes: Uint8Array,
    {
      forwardRange = true,
      readRateLimit,
    }: {
      forwardRange?: boolean;
      readRateLimit?: (grantId: string) => number | null;
    } = {},
  ) {
    const { store, db } = open();
    stores.push(store);
    const meta = ingest(store, bytes);
    const getBlobBytes = vi.fn((id: string) => store.getBlobBytes(id));
    const getBlobRange = vi.fn((id: string, start: number, end: number) =>
      store.getBlobRange?.(id, start, end),
    );
    const reader: BlobReadStore = {
      getBlobMeta: (id) => store.getBlobMeta(id),
      findBlobReferences: (id) => store.findBlobReferences(id),
      getRecord: (...args) => store.getRecord(...args),
      getBlobBytes,
      ...(forwardRange && { getBlobRange }),
      withReadSnapshot: (read) => store.withReadSnapshot?.(read) ?? read(),
    };
    const app = pdppBlobsRoutes({
      store,
      ...(readRateLimit && { readRateLimit }),
      reads: () => reader,
      auth: createFixtureAuthorizationService({
        "owner-tok": {
          active: true,
          tokenKind: "owner",
          subjectId: "sub_1",
          instanceIds: ["inst_1"],
        },
        "client-tok": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
          grant: clientGrant(),
        },
        "elsewhere-tok": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
          grant: clientGrant(["id", "blob_ref"], "inst_other"),
        },
        "hidden-field-tok": {
          active: true,
          tokenKind: "client",
          subjectId: "sub_1",
          grant: clientGrant(["id"]),
        },
        "revoked-tok": {
          active: false,
          tokenKind: "client",
          subjectId: "sub_1",
          inactiveReason: "grant_revoked",
        },
        "expired-tok": {
          active: false,
          tokenKind: "client",
          subjectId: "sub_1",
          inactiveReason: "grant_expired",
        },
      }),
      declarations,
      instancesForSubject: () => ["inst_1"],
    });
    const get = (
      headers: Record<string, string> = {},
      token: string | null = "owner-tok",
    ) =>
      app.request(`/${meta.blobId}?instance_id=inst_1`, {
        headers: {
          ...(token && { Authorization: `Bearer ${token}` }),
          ...headers,
        },
      });
    const head = (headers: Record<string, string> = { Range: "bytes=0-9" }) =>
      app.request(`/${meta.blobId}?instance_id=inst_1`, {
        method: "HEAD",
        headers: { Authorization: "Bearer owner-tok", ...headers },
      });
    return { store, db, meta, get, head, getBlobBytes, getBlobRange };
  }

  const size = 200 * 1024 + 5;
  const bytes = payload(size);

  it("verifies on the first ranged read of a blob, then reads only windows", async () => {
    const { get, getBlobBytes, getBlobRange } = setup(bytes);
    const first = await get({ Range: "bytes=10-19" });
    expect(first.status).toBe(206);
    expect(await bytesOf(first)).toEqual(bytes.slice(10, 20));
    expect(getBlobBytes).toHaveBeenCalledTimes(1);
    expect(getBlobRange).not.toHaveBeenCalled();

    const second = await get({ Range: "bytes=70000-70009" });
    expect(second.status).toBe(206);
    expect(second.headers.get("Content-Range")).toBe(
      `bytes 70000-70009/${size}`,
    );
    expect(await bytesOf(second)).toEqual(bytes.slice(70000, 70010));
    expect(getBlobBytes).toHaveBeenCalledTimes(1);
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    expect(getBlobRange).toHaveBeenLastCalledWith(
      expect.any(String),
      70000,
      70009,
    );

    const open = await get({ Range: "bytes=200000-" });
    expect(await bytesOf(open)).toEqual(bytes.slice(200000));
    expect(getBlobRange).toHaveBeenLastCalledWith(
      expect.any(String),
      200000,
      size - 1,
    );
    const suffix = await get({ Range: "bytes=-5" });
    expect(await bytesOf(suffix)).toEqual(bytes.slice(size - 5));
    expect(getBlobRange).toHaveBeenLastCalledWith(
      expect.any(String),
      size - 5,
      size - 1,
    );
    expect(getBlobBytes).toHaveBeenCalledTimes(1);
  });

  it("sends a window that spans several 64 KiB pieces intact", async () => {
    const { get, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    const res = await get({ Range: `bytes=65000-${size - 2}` });
    expect(res.status).toBe(206);
    expect(await bytesOf(res)).toEqual(bytes.slice(65000, size - 1));
    expect(getBlobRange).toHaveBeenCalledTimes(1);
  });

  it("a read with no Range always verifies the whole blob", async () => {
    const { get, getBlobBytes } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    await get({ Range: "bytes=1-1" });
    expect(getBlobBytes).toHaveBeenCalledTimes(1);
    const whole = await get();
    expect(whole.status).toBe(200);
    expect(await bytesOf(whole)).toEqual(bytes);
    expect(getBlobBytes).toHaveBeenCalledTimes(2);
  });

  it("an answer with the whole file (no usable Range) never uses a window", async () => {
    const { get, getBlobBytes, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    const res = await get({ Range: "bytes=0-1,5-6" });
    expect(res.status).toBe(200);
    expect(getBlobRange).not.toHaveBeenCalled();
    expect(getBlobBytes).toHaveBeenCalledTimes(2);
  });

  it("falls back to a whole read when the reader has no window", async () => {
    const { get, getBlobBytes } = setup(bytes, { forwardRange: false });
    for (const [first, last] of [
      [3, 8],
      [70000, 70009],
      [size - 4, size - 1],
    ] as const) {
      const res = await get({ Range: `bytes=${first}-${last}` });
      expect(res.status).toBe(206);
      expect(await bytesOf(res)).toEqual(bytes.slice(first, last + 1));
    }
    expect(getBlobBytes).toHaveBeenCalledTimes(3);
  });

  it("caught before any window: bytes that fail their digest are refused", async () => {
    const { get, store, meta, getBlobBytes, getBlobRange } = setup(bytes);
    store.putBlobMeta({ ...meta, sha256: "0".repeat(64) });
    for (let i = 0; i < 2; i++) {
      const res = await get({ Range: "bytes=0-9" });
      expect(res.status).toBe(500);
      expect((await res.json()).error.code).toBe("api_error");
    }
    expect(getBlobBytes).toHaveBeenCalledTimes(2);
    expect(getBlobRange).not.toHaveBeenCalled();
  });

  it("a blob whose stored size stops matching is read whole again, and fails closed", async () => {
    const { get, store, meta, getBlobBytes, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    await get({ Range: "bytes=1-1" });
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    store.putBlobMeta({ ...meta, sizeBytes: size + 1 });
    const res = await get({ Range: "bytes=10-19" });
    expect(res.status).toBe(500);
    expect((await res.json()).error.code).toBe("api_error");
    // The size is part of what was verified, so the changed size is a file
    // not yet verified: no window, one whole read, which fails closed.
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    expect(getBlobBytes).toHaveBeenCalledTimes(2);
    await get({ Range: "bytes=10-19" });
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    expect(getBlobBytes).toHaveBeenCalledTimes(3);
  });

  it("a digest replaced after verification (same id, same length) is never windowed", async () => {
    const { get, store, meta, getBlobBytes, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    await get({ Range: "bytes=1-1" });
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    // Same id and size, another digest: the stored bytes no longer match the
    // metadata. A window must not serve them under the new ETag.
    store.putBlobMeta({ ...meta, sha256: "0".repeat(64) });
    for (let i = 0; i < 2; i++) {
      const res = await get({ Range: "bytes=10-19" });
      expect(res.status).toBe(500);
      expect((await res.json()).error.code).toBe("api_error");
    }
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    expect(getBlobBytes).toHaveBeenCalledTimes(3);
  });

  it("a whole read that fails verification drops the mark", async () => {
    const { get, getBlobBytes, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    // A later whole read finds the bytes damaged and fails closed.
    getBlobBytes.mockImplementationOnce(() => {
      throw new Error("digest mismatch");
    });
    expect((await get()).status).toBe(500);
    // The file must be verified again before any further window.
    expect((await get({ Range: "bytes=1-1" })).status).toBe(206);
    expect(getBlobBytes).toHaveBeenCalledTimes(3);
    expect(getBlobRange).not.toHaveBeenCalled();
  });

  it("HEAD with a Range header answers the whole file's metadata and reads no bytes", async () => {
    const { get, head, getBlobBytes, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    const res = await head();
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Length")).toBe(String(size));
    expect(res.headers.get("Content-Range")).toBeNull();
    expect(getBlobBytes).toHaveBeenCalledTimes(1);
    expect(getBlobRange).not.toHaveBeenCalled();
  });

  it("an empty file answers every form of range with 416", async () => {
    const { get } = setup(new Uint8Array(0));
    for (const range of ["bytes=0-0", "bytes=0-", "bytes=-1"]) {
      const res = await get({ Range: range });
      expect(res.status).toBe(416);
      expect(res.headers.get("Content-Range")).toBe("bytes */0");
    }
    expect((await get()).status).toBe(200);
  });

  it("answers an unsatisfiable range with 416 and the file's size, version and ranges", async () => {
    const { get, meta } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    for (const range of [`bytes=${size}-`, `bytes=${size + 5}-${size + 9}`]) {
      const res = await get({ Range: range });
      expect(res.status).toBe(416);
      expect(res.headers.get("Content-Range")).toBe(`bytes */${size}`);
      expect(res.headers.get("Accept-Ranges")).toBe("bytes");
      expect(res.headers.get("ETag")).toBe(`"${meta.sha256}"`);
    }
  });

  it("If-Range: a matching validator allows the window, another one answers the whole file", async () => {
    const { get, meta, getBlobRange } = setup(bytes);
    await get({ Range: "bytes=0-0" });
    const match = await get({
      Range: "bytes=2-5",
      "If-Range": `"${meta.sha256}"`,
    });
    expect(match.status).toBe(206);
    expect(await bytesOf(match)).toEqual(bytes.slice(2, 6));
    expect(getBlobRange).toHaveBeenCalledTimes(1);
    const other = await get({ Range: "bytes=2-5", "If-Range": '"other"' });
    expect(other.status).toBe(200);
    expect(await bytesOf(other)).toEqual(bytes);
    expect(getBlobRange).toHaveBeenCalledTimes(1);
  });

  it("a depleted read budget refuses a windowed request before any byte is read", async () => {
    let allowed = 2;
    const { get, getBlobBytes, getBlobRange } = setup(bytes, {
      readRateLimit: () => (allowed-- > 0 ? null : 3),
    });
    expect((await get({ Range: "bytes=0-0" }, "client-tok")).status).toBe(206);
    expect((await get({ Range: "bytes=1-1" }, "client-tok")).status).toBe(206);
    const calls = [
      getBlobBytes.mock.calls.length,
      getBlobRange.mock.calls.length,
    ];
    const res = await get({ Range: "bytes=2-2" }, "client-tok");
    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBe("3");
    expect([
      getBlobBytes.mock.calls.length,
      getBlobRange.mock.calls.length,
    ]).toEqual(calls);
  });

  describe("a window reaches nothing a whole read would not", () => {
    const refusals: Array<[string, string | null]> = [
      ["an app with another connection's grant", "elsewhere-tok"],
      [
        "an app whose grant leaves out the field holding the file",
        "hidden-field-tok",
      ],
      ["an app whose access was revoked", "revoked-tok"],
      ["an app whose access has expired", "expired-tok"],
      ["a caller with no token", null],
    ];

    it.each(refusals)(
      "refuses %s exactly as a whole read does",
      async (_label, token) => {
        const { get, getBlobBytes, getBlobRange } = setup(bytes);
        // Verified and windowed by someone allowed, so the id is remembered.
        await get({ Range: "bytes=0-0" });
        await get({ Range: "bytes=1-1" });
        expect(getBlobRange).toHaveBeenCalledTimes(1);
        const calls = [
          getBlobBytes.mock.calls.length,
          getBlobRange.mock.calls.length,
        ];

        const whole = await get({}, token);
        expect(whole.status).toBeGreaterThanOrEqual(401);
        const wholeBody = await whole.json();
        for (const range of ["bytes=0-1", "bytes=-1", "bytes=70000-"]) {
          const res = await get({ Range: range }, token);
          expect(res.status).toBe(whole.status);
          expect(res.headers.get("Content-Range")).toBeNull();
          const body = await res.json();
          expect(body.error).toEqual({
            ...wholeBody.error,
            request_id: body.error.request_id,
          });
        }
        expect([
          getBlobBytes.mock.calls.length,
          getBlobRange.mock.calls.length,
        ]).toEqual(calls);
      },
    );

    it("refuses a window once the only record naming the file is gone", async () => {
      const { get, store, getBlobRange } = setup(bytes);
      await get({ Range: "bytes=0-0" });
      await get({ Range: "bytes=1-1" });
      expect(getBlobRange).toHaveBeenCalledTimes(1);
      store.deleteRecord(
        "inst_1",
        "media",
        "media_1",
        "2026-04-02T00:00:00.000Z",
        "mutable_state",
      );
      const whole = await get();
      expect(whole.status).toBe(404);
      const res = await get({ Range: "bytes=2-3" });
      expect(res.status).toBe(404);
      expect((await res.json()).error.code).toBe("blob_not_found");
      expect(getBlobRange).toHaveBeenCalledTimes(1);
    });

    it("stops a window mid-read when access ends, as a whole read stops", async () => {
      const { get, store } = setup(bytes);
      await get({ Range: "bytes=0-0" });
      const res = await get({ Range: `bytes=0-${size - 1}` }, "client-tok");
      expect(res.status).toBe(206);
      const reader = res.body!.getReader();
      const first = await reader.read();
      expect(first.done).toBe(false);
      store.deleteRecord(
        "inst_1",
        "media",
        "media_1",
        "2026-04-02T00:00:00.000Z",
        "mutable_state",
      );
      await expect(
        (async () => {
          for (;;) if ((await reader.read()).done) return;
        })(),
      ).rejects.toThrow("blob visibility changed during read");
    });
  });
});

describe("how many verified blobs a route remembers", () => {
  it("forgets the oldest after 4096 and verifies it again on its next ranged read", async () => {
    const store = createMemoryRecordStore();
    try {
      const ids: string[] = [];
      for (let i = 0; i < 4097; i++) {
        const meta = store.storeBlobBytes(
          Uint8Array.from([i % 256, i >> 8, 1]),
          "application/octet-stream",
        );
        store.ingestBatch(
          [
            {
              instance: "inst_1",
              stream: "media",
              key: `m${i}`,
              data: { id: `m${i}`, blob_ref: { blob_id: meta.blobId } },
              emitted_at: "2026-04-01T00:00:00.000Z",
            },
          ],
          () => "mutable_state",
          () => ["id"],
        );
        ids.push(meta.blobId);
      }
      const getBlobBytes = vi.fn((id: string) => store.getBlobBytes(id));
      const app = pdppBlobsRoutes({
        store,
        reads: () => ({
          windowIdentity: store,
          getBlobMeta: (id) => store.getBlobMeta(id),
          findBlobReferences: (id) => store.findBlobReferences(id),
          getRecord: (...args) => store.getRecord(...args),
          getBlobBytes,
          getBlobRange: (id, s, e) => store.getBlobRange?.(id, s, e),
        }),
        auth: createFixtureAuthorizationService({
          o: {
            active: true,
            tokenKind: "owner",
            subjectId: "sub_1",
            instanceIds: ["inst_1"],
          },
        }),
        declarations,
        instancesForSubject: () => ["inst_1"],
      });
      const ranged = (id: string) =>
        app.request(`/${id}?instance_id=inst_1`, {
          headers: { Authorization: "Bearer o", Range: "bytes=0-0" },
        });
      for (const id of ids) await ranged(id);
      expect(getBlobBytes).toHaveBeenCalledTimes(4097);
      // The newest is still remembered; the oldest was dropped.
      await ranged(ids[4096]!);
      expect(getBlobBytes).toHaveBeenCalledTimes(4097);
      await ranged(ids[0]!);
      expect(getBlobBytes).toHaveBeenCalledTimes(4098);
    } finally {
      store.close();
    }
  }, 60_000);
});

describe("a verified mark belongs to one store", () => {
  it("does not let a file verified in one store be windowed from another", async () => {
    const store = createMemoryRecordStore();
    try {
      const bytes = payload(5000);
      const meta = store.storeBlobBytes(bytes, "application/octet-stream");
      store.ingestBatch(
        [
          {
            instance: "inst_1",
            stream: "media",
            key: "m",
            data: { id: "m", blob_ref: { blob_id: meta.blobId } },
            emitted_at: "2026-04-01T00:00:00.000Z",
          },
        ],
        () => "mutable_state",
        () => ["id"],
      );
      const wholeA = vi.fn((id: string) => store.getBlobBytes(id));
      const rangeA = vi.fn((id: string, s: number, e: number) =>
        store.getBlobRange?.(id, s, e),
      );
      const wholeB = vi.fn((id: string) => store.getBlobBytes(id));
      // Store B holds same-length bytes that were never verified.
      const rangeB = vi.fn((_id: string, s: number, e: number) =>
        new Uint8Array(e - s + 1).fill(7),
      );
      const reader = (
        getBlobBytes: typeof wholeA,
        getBlobRange: typeof rangeA,
      ): BlobReadStore => ({
        getBlobMeta: (id) => store.getBlobMeta(id),
        findBlobReferences: (id) => store.findBlobReferences(id),
        getRecord: (...args) => store.getRecord(...args),
        getBlobBytes,
        getBlobRange,
      });
      const readerA = reader(wholeA, rangeA);
      const readerB = reader(wholeB, rangeB);
      const app = pdppBlobsRoutes({
        store,
        reads: (who) => (who === "owner" ? readerA : readerB),
        auth: createFixtureAuthorizationService({
          o: {
            active: true,
            tokenKind: "owner",
            subjectId: "sub_1",
            instanceIds: ["inst_1"],
          },
          c: {
            active: true,
            tokenKind: "client",
            subjectId: "sub_1",
            grant: clientGrant(),
          },
        }),
        declarations,
        instancesForSubject: () => ["inst_1"],
      });
      const ranged = (token: string, range: string) =>
        app.request(`/${meta.blobId}?instance_id=inst_1`, {
          headers: { Authorization: `Bearer ${token}`, Range: range },
        });
      await ranged("o", "bytes=0-0");
      await ranged("o", "bytes=1-1");
      expect(rangeA).toHaveBeenCalledTimes(1);
      const res = await ranged("c", "bytes=2-5");
      expect(res.status).toBe(206);
      expect(await bytesOf(res)).toEqual(bytes.slice(2, 6));
      expect(rangeB).not.toHaveBeenCalled();
      expect(wholeB).toHaveBeenCalledTimes(1);
    } finally {
      store.close();
    }
  });
});
