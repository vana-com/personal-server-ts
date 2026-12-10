// The legacy stage of a connection delete on a switched account, through the
// real deleter, the real seal and the real `deleteScope` worker, over a fake
// gateway that enforces cutover policy v3 (an exact tombstone over a live head,
// signed by the owner or a registered server) and a fake storage.
import { afterEach, describe, expect, it, vi } from "vitest";
import { createGatewayDataPointFeed } from "../../../core/src/sync/data-point-feed.js";
import { createVersionInventoryClient } from "../../../core/src/additions/version-inventory.js";
import { computeDataPointId } from "../../../core/src/sync/data-point-id.js";
import { TOMBSTONE_DATA_HASH } from "../../../core/src/sync/tombstone.js";
import {
  controlScope,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { LegacyWriteRefusedError } from "../../../core/src/api/legacy-write-gate.js";
import {
  createConnectionDeleter,
  inventoryVersionLister,
  legacyHeadFrom,
  type ConnectionDeleteStatus,
  type DeleteBlockReason,
  type LegacyDeletePorts,
  type LogErasurePorts,
} from "../../../core/src/localdb/index.js";
import { legacyScopesOfConnector } from "../../../core/src/legacy-projection/erase-connector.js";
import { legacyPortsOver } from "../../../core/src/test-utils/legacy-delete-ports.js";
import {
  createLegacyGatewayFake,
  FAKE_GATEWAY,
  type FakeCutover,
  type FakeSignerRole,
} from "../../../core/src/test-utils/legacy-gateway-fake.js";
import {
  CONNECTOR,
  OWNER,
  closeWorldDrivers,
  tempDbFile,
  sName,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);
/** A database file of one test, on disk (a device can restart). */
const dbFile = tempDbFile;

const RETRY = { first: 5, max: 20 };
/** A connector with legacy scopes bound to it. */
const GH = "github";
const SCOPES = legacyScopesOfConnector(GH);
const PART_TARGET = 65536;
type World = Awaited<ReturnType<typeof world>>;

const DONE = { state: "done" } as const;
const PENDING = { state: "pending" } as const;
const blockedBy = (reason: DeleteBlockReason) =>
  ({ state: "blocked", reason }) as const;

/** The host's storage ports over a world: its gateway inventory and its storage. */
function erasurePorts(w: World): LogErasurePorts {
  return {
    versions: {
      list: async (scope) => ({
        complete: true,
        versions: (w.gateway.versions.get(scope) ?? []).map((v, i) => ({
          expectedVersion: String(i + 1),
          dataHash: v.dataHash,
          isTombstone: v.dataHash === TOMBSTONE_DATA_HASH,
        })),
      }),
    },
    finality: {
      tombstoneState: async () => ({
        finalized: "99",
        settling: false,
        rolledBack: null,
      }),
    },
    objects: {
      tombstone: w.tombstone,
      deleteBlobVersions: async (scope, names) => {
        const out = {
          deleted: [] as string[],
          missing: [] as string[],
          failed: [] as { version: string; error: string }[],
        };
        for (const name of names)
          (w.innerBlobs.delete(`${scope}/${name}`)
            ? out.deleted
            : out.missing
          ).push(name);
        return out;
      },
    },
  };
}

/** A switched account whose `github` connection a device has collected and published. */
async function collected(
  options: {
    cutover?: FakeCutover;
    signer?: FakeSignerRole;
    big?: boolean;
    /** This device's erasure ports (default: storage as the world holds it). */
    erasure?: (w: World) => LogErasurePorts;
    /** The device's database file: it can restart (`device.restart`). */
    dbFile?: string;
    /** Whether the device can retire a legacy copy now (default: it can). */
    legacyOn?: () => boolean;
    /** The device's legacy ports, as a test breaks them. */
    wrapLegacy?: (ports: LegacyDeletePorts) => LegacyDeletePorts;
  } & NonNullable<Parameters<typeof legacyPortsOver>[1]> = {},
) {
  const w = await world({ streams: 1, partTargetBytes: PART_TARGET });
  const fake = createLegacyGatewayFake({
    owner: OWNER,
    cutover: options.cutover ?? "v3",
    signer: options.signer,
  });
  for (const scope of SCOPES) fake.seed(scope, 2);
  const legacy = await legacyPortsOver(fake, options);
  const a = await w.device("a", {
    erasure: () => (options.erasure ?? erasurePorts)(w),
    legacyDelete: () =>
      (options.legacyOn?.() ?? true)
        ? (options.wrapLegacy?.(legacy.ports) ?? legacy.ports)
        : undefined,
    deleteRetryMs: RETRY,
    ...(options.dbFile && { dbFile: options.dbFile }),
  });
  await a.run(
    "run-1",
    [
      options.big
        ? { stream: sName(0), id: "big", pad: PART_TARGET * 2 + 1000 }
        : { stream: sName(0), id: "x", v: 0 },
    ],
    { connector: GH, observedAt: 1100 },
  );
  await a.cycle();
  return { w, a, fake, legacy };
}

const statusOf = (a: Awaited<ReturnType<World["device"]>>) =>
  a.sync.deleter.deleteStatus(GH);
const gatewayDeletes = (fake: ReturnType<typeof createLegacyGatewayFake>) =>
  fake.requests.filter(
    (r) => r.url.startsWith(FAKE_GATEWAY) && r.method === "DELETE",
  );
const allDone = (s: ConnectionDeleteStatus) =>
  s.fence.state === "done" &&
  s.legacy.state === "done" &&
  s.storage.state === "done";

describe("the legacy stage of a connection delete after the switch", () => {
  it("tombstones every bound legacy point through the seal, and the delete reads done in all three parts", async () => {
    expect(SCOPES.length).toBeGreaterThan(0);
    const { a, fake, legacy } = await collected();

    await a.sync.deleter.requestConnectionDelete(GH);

    await vi.waitFor(async () => expect(allDone(await statusOf(a))).toBe(true));
    for (const scope of SCOPES) {
      expect(fake.isLive(scope)).toBe(false);
      expect(fake.tombstones.get(scope)).toEqual([3]);
    }
    expect(legacy.retired.sort()).toEqual([...SCOPES].sort());
    // The removal is admitted; a legacy write that adds data still is not.
    await expect(
      legacy.seal.commit(async () => undefined),
    ).rejects.toBeInstanceOf(LegacyWriteRefusedError);
  });

  it("sends nothing while the control tombstone is not final, then retires once it is", async () => {
    const finality = {
      finalized: null as string | null,
      settling: true,
      rolledBack: null,
    };
    const { a, fake } = await collected({ finality: () => finality });

    await a.sync.deleter.requestConnectionDelete(GH);
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(gatewayDeletes(fake)).toEqual([]);
    expect((await statusOf(a)).legacy).toEqual(PENDING);

    finality.finalized = "99";
    finality.settling = false;
    await vi.waitFor(async () =>
      expect((await statusOf(a)).legacy).toEqual(DONE),
    );
    expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true);
  });

  it("answers blocked(tombstone_rolled_back) and sends nothing when the control tombstone failed", async () => {
    const { a, fake } = await collected({
      finality: {
        finalized: null,
        settling: false,
        rolledBack: {
          tombstoneVersion: "2",
          head: {
            expectedVersion: "1",
            dataHash: "0x00",
            metadataHash: "0x00",
          },
        },
      },
    });

    await a.sync.deleter.requestConnectionDelete(GH);

    await vi.waitFor(async () => {
      const s = await statusOf(a);
      expect(s.fence).toEqual(blockedBy("tombstone_rolled_back"));
      expect(s.legacy).toEqual(blockedBy("tombstone_rolled_back"));
    });
    expect(gatewayDeletes(fake)).toEqual([]);
  });

  it("leaves the legacy copy alone on an account that has not switched", async () => {
    const { a, fake } = await collected({ mode: "off" });

    await a.sync.deleter.requestConnectionDelete(GH);

    await vi.waitFor(async () =>
      expect((await statusOf(a)).storage).toEqual(DONE),
    );
    expect((await statusOf(a)).legacy).toEqual(DONE);
    expect(gatewayDeletes(fake)).toEqual([]);
    expect(SCOPES.every((s) => fake.isLive(s))).toBe(true);
  });

  it("sends nothing for a connection that was never published, and does not wait on it", async () => {
    const w = await world({ streams: 1 });
    const fake = createLegacyGatewayFake({ owner: OWNER, cutover: "v3" });
    for (const scope of SCOPES) fake.seed(scope, 2);
    const legacy = await legacyPortsOver(fake);
    const a = await w.device("a", {
      erasure: () => erasurePorts(w),
      legacyDelete: () => legacy.ports,
      deleteRetryMs: RETRY,
    });

    const answer = await a.sync.deleter.requestConnectionDelete(GH);

    expect(answer.fenced).toBe(true);
    await vi.waitFor(async () => expect(allDone(await statusOf(a))).toBe(true));
    expect(fake.requests).toEqual([]);
  });

  it("does nothing for a connector with no legacy scope bound to it", async () => {
    const w = await world({ streams: 1 });
    const fake = createLegacyGatewayFake({ owner: OWNER, cutover: "v3" });
    const legacy = await legacyPortsOver(fake);
    const a = await w.device("a", {
      erasure: () => erasurePorts(w),
      legacyDelete: () => legacy.ports,
      deleteRetryMs: RETRY,
    });
    await a.run("run-1", [{ stream: sName(0), id: "x", v: 0 }], {
      observedAt: 1100,
    });
    await a.cycle();

    await a.sync.deleter.requestConnectionDelete(CONNECTOR);

    await vi.waitFor(async () =>
      expect(allDone(await a.sync.deleter.deleteStatus(CONNECTOR))).toBe(true),
    );
    expect(fake.requests).toEqual([]);
  });

  describe("a gateway answer that a retry cannot change", () => {
    it.each([
      ["a policy-v1 owner", "v1", "server", "owner_stream_sync_required"],
      ["a revoked server key", "v3", "revoked", "server_revoked"],
      [
        "an unregistered server key",
        "v3",
        "unregistered",
        "server_unregistered",
      ],
    ] as const)(
      "%s is blocked(%s) after one try per point, with no retry loop",
      async (_name, cutover, signer, reason) => {
        const { a, fake } = await collected({ cutover, signer });

        await a.sync.deleter.requestConnectionDelete(GH);

        await vi.waitFor(async () =>
          expect((await statusOf(a)).legacy).toEqual(blockedBy(reason)),
        );
        const tries = gatewayDeletes(fake).length;
        await new Promise((resolve) => setTimeout(resolve, 120));
        expect(gatewayDeletes(fake)).toHaveLength(tries);
        expect(tries).toBeLessThanOrEqual(SCOPES.length);
        expect(SCOPES.every((s) => fake.isLive(s))).toBe(true);
        // The fence and the storage objects are not held back by it.
        expect((await statusOf(a)).fence).toEqual(DONE);
        expect((await statusOf(a)).storage).toEqual(DONE);
      },
    );
  });

  describe("a gateway that disagrees with the feed this device read the head from", () => {
    it.each([
      ["already-deleted", { status: "ok", reason: "already-deleted" }],
      ["absent", { status: "skipped", reason: "not-registered" }],
    ] as const)(
      "the scope delete reads the gateway's %s answer as a step that did not fail, so the stage needs no second pass",
      async (race, step) => {
        const { fake, legacy } = await collected();
        fake.state.race = race;
        const scope = SCOPES[0]!;
        const head = await legacy.ports.head(scope);
        if (head.state !== "live") throw new Error("expected a live head");

        const result = await legacy.ports.retire(scope, head.fence);

        expect(result.steps.gateway).toMatchObject(step);
      },
    );

    it("reads done when the gateway answers 409 owner_stream_head_already_deleted: the head is deleted already, its blobs are confirmed gone", async () => {
      const { a, fake } = await collected();
      fake.state.race = "already-deleted";

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(DONE),
      );
      expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true);
      // Asked once per point: the answer is no reason to send it again.
      expect(gatewayDeletes(fake)).toHaveLength(SCOPES.length);
    });

    it("reads done, never blocked, when the gateway answers 409 owner_stream_head_absent and the feed then agrees", async () => {
      const { a, fake } = await collected();
      fake.state.race = "absent";

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(DONE),
      );
      expect(SCOPES.every((s) => fake.head(s) === null)).toBe(true);
    });

    it("keeps waiting, never blocked, while the gateway says absent and the feed still shows the head", async () => {
      const { a, fake } = await collected();
      // The gateway refuses, but the head stays in the feed this device reads.
      fake.state.race = "absent";
      const feedRead = fake.feed.getDataPoint.bind(fake.feed);
      fake.feed.getDataPoint = async (query) =>
        (await feedRead(query)) ?? {
          id: "x",
          ownerAddress: OWNER,
          scope: query.scope,
          dataHash: `0x${"aa".repeat(32)}`,
          metadataHash: `0x${"bb".repeat(32)}`,
          expectedVersion: "2",
          addedAt: "2026-11-23T00:00:00.000Z",
          deletedAt: null,
        };

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(() =>
        expect(gatewayDeletes(fake).length).toBeGreaterThan(SCOPES.length),
      );
      expect((await statusOf(a)).legacy).toEqual(PENDING);
    });
  });

  it("retries a gateway that is down, and sends one tombstone per point", async () => {
    const { a, fake } = await collected();
    fake.state.gatewayDown = 3;

    await a.sync.deleter.requestConnectionDelete(GH);

    await vi.waitFor(async () =>
      expect((await statusOf(a)).legacy).toEqual(DONE),
    );
    for (const scope of SCOPES) expect(fake.tombstones.get(scope)).toEqual([3]);
  });

  it("reads pending while blob deletes are queued behind a rate limit, and done when they drain", async () => {
    const { a, fake, legacy } = await collected();
    fake.state.storageRateLimited = 1000;

    await a.sync.deleter.requestConnectionDelete(GH);

    // The tombstones landed; the blobs did not go.
    await vi.waitFor(() =>
      expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true),
    );
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect((await statusOf(a)).legacy).toEqual(PENDING);
    expect((await legacy.pendingBlobDeletions.list()).length).toBeGreaterThan(
      0,
    );

    // The sync manager's drain finishes them; here the store is emptied and
    // storage takes the deletes again. An empty queue alone is not enough:
    // the stage confirms the blobs are gone.
    await legacy.pendingBlobDeletions.remove(
      await legacy.pendingBlobDeletions.list(),
    );
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect((await statusOf(a)).legacy).toEqual(PENDING);
    fake.state.storageRateLimited = 0;
    await vi.waitFor(async () =>
      expect((await statusOf(a)).legacy).toEqual(DONE),
    );
  });

  it("never tombstones a head that moved after it was read", async () => {
    const { a, fake } = await collected();
    const scope = SCOPES[0]!;
    let moved = false;
    fake.state.beforeTombstone = async (s) => {
      if (s === scope && !moved) {
        moved = true;
        fake.moveHead(scope);
      }
    };

    await a.sync.deleter.requestConnectionDelete(GH);

    // The first try is refused; the next pass reads the head that is there.
    await vi.waitFor(async () =>
      expect((await statusOf(a)).legacy).toEqual(DONE),
    );
    expect(fake.tombstones.get(scope)).toEqual([4]);
  });

  describe("a delete that more than one device of the account sees", () => {
    it("ends with one tombstone per point when two devices send at once", async () => {
      const w = await world({ streams: 1, partTargetBytes: PART_TARGET });
      const fake = createLegacyGatewayFake({ owner: OWNER, cutover: "v3" });
      for (const scope of SCOPES) fake.seed(scope, 2);
      const one = await legacyPortsOver(fake);
      const two = await legacyPortsOver(fake);
      const a = await w.device("a", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => one.ports,
        deleteRetryMs: RETRY,
      });
      const b = await w.device("b", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => two.ports,
        deleteRetryMs: RETRY,
      });
      await a.run("run-1", [{ stream: sName(0), id: "x", v: 0 }], {
        connector: GH,
        observedAt: 1100,
      });
      await a.cycle();
      await b.cycle();
      // Both reach the gateway before either is answered.
      let arrived = 0;
      let release!: () => void;
      const together = new Promise<void>((resolve) => (release = resolve));
      fake.state.beforeTombstone = async () => {
        arrived += 1;
        if (arrived >= 2) release();
        await Promise.race([
          together,
          new Promise((resolve) => setTimeout(resolve, 100)),
        ]);
      };

      await a.sync.deleter.requestConnectionDelete(GH);
      await b.cycle();

      await vi.waitFor(async () => {
        expect((await statusOf(a)).legacy).toEqual(DONE);
        expect((await statusOf(b)).legacy).toEqual(DONE);
      });
      for (const scope of SCOPES)
        expect(fake.tombstones.get(scope)).toEqual([3]);
    });

    it("is finished by a device with the ports when the deleting one has none", async () => {
      const w = await world({ streams: 1, partTargetBytes: PART_TARGET });
      const fake = createLegacyGatewayFake({ owner: OWNER, cutover: "v3" });
      for (const scope of SCOPES) fake.seed(scope, 2);
      const legacy = await legacyPortsOver(fake);
      // The phone cannot delete at the gateway; the desktop can.
      const phone = await w.device("phone", { deleteRetryMs: RETRY });
      const desktop = await w.device("desktop", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => legacy.ports,
        deleteRetryMs: RETRY,
      });
      await phone.run("run-1", [{ stream: sName(0), id: "x", v: 0 }], {
        connector: GH,
        observedAt: 1100,
      });
      await phone.cycle();
      await desktop.cycle();

      await phone.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect((await statusOf(phone)).fence).toEqual(DONE),
      );
      // Said plainly: this device cannot do it.
      expect((await statusOf(phone)).legacy).toEqual(
        blockedBy("needs_another_device"),
      );
      expect((await statusOf(phone)).storage).toEqual(
        blockedBy("needs_another_device"),
      );
      expect(SCOPES.every((s) => fake.isLive(s))).toBe(true);

      await desktop.cycle();
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(desktop))).toBe(true),
      );
      expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true);
    });
  });

  it("does not touch what a connection added again writes: it lives in its own log, the legacy scopes accept no write", async () => {
    const { w, a, fake, legacy } = await collected();
    // The stage is held at the gateway while the person connects again.
    let reached!: () => void;
    const atGateway = new Promise<void>((resolve) => (reached = resolve));
    let proceed!: () => void;
    const held = new Promise<void>((resolve) => (proceed = resolve));
    let first = true;
    fake.state.beforeTombstone = async () => {
      if (!first) return;
      first = false;
      reached();
      await held;
    };

    await a.sync.deleter.requestConnectionDelete(GH);
    await atGateway;
    await a.run("run-2", [{ stream: sName(0), id: "new", v: 1 }], {
      connector: GH,
      connect: true,
      observedAt: 1200,
    });
    await a.cycle();
    proceed();

    await vi.waitFor(() =>
      expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true),
    );
    // The legacy scopes took no write after the switch.
    await expect(
      legacy.seal.commit(async () => undefined),
    ).rejects.toBeInstanceOf(LegacyWriteRefusedError);
    // The new connection's log is untouched, and reads on another device.
    const newLog = logScope(GH, "");
    expect(
      w.innerBlobs.keys().some((key) => key.startsWith(`${newLog}/`)),
    ).toBe(true);
    const b = await w.device("b");
    await b.cycle();
    expect(await b.records()).toEqual(await a.records());
    expect((await b.records()).length).toBeGreaterThan(0);
  });

  it("reads storage as blocked(body_pieces_retained) when a body stays in storage", async () => {
    const { a } = await collected({ big: true });

    await a.sync.deleter.requestConnectionDelete(GH);

    await vi.waitFor(async () =>
      expect((await statusOf(a)).storage).toEqual(
        blockedBy("body_pieces_retained"),
      ),
    );
    expect((await statusOf(a)).legacy).toEqual(DONE);
    expect((await statusOf(a)).fence).toEqual(DONE);
  });

  describe("a legacy part reads done only on evidence any device can re-check", () => {
    const bothGone = (fake: ReturnType<typeof createLegacyGatewayFake>) =>
      SCOPES.map((scope) => fake.blobCount(scope));

    async function deleteWithLegacyCopies() {
      const w = await world({ streams: 1 });
      const fake = createLegacyGatewayFake({ owner: OWNER, cutover: "v3" });
      for (const scope of SCOPES) fake.seed(scope, 2);
      const a = await w.device("a");
      await a.run("run-1", [{ stream: sName(0), id: "x" }], {
        connector: GH,
      });
      await a.cycle();
      expect((await a.sync.deleter.requestConnectionDelete(GH)).fenced).toBe(
        true,
      );
      await a.sync.close();
      return { w, fake };
    }

    it("finishes a discovered legacy delete from gateway history on a device with no local rows", async () => {
      const { w, fake } = await deleteWithLegacyCopies();
      const { ports, pendingBlobDeletions } = await legacyPortsOver(fake);
      const b = await w.device("b", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => ports,
      });
      expect(await pendingBlobDeletions.list()).toEqual([]);
      expect(bothGone(fake).every((n) => n > 0)).toBe(true);

      await b.sync.deleter.resumeDeletes();

      expect(await b.sync.deleter.deleteStatusSnapshot(GH)).toEqual({
        fence: DONE,
        legacy: DONE,
        storage: DONE,
      });
      expect(await b.db.query("SELECT 1 FROM connections")).toEqual([]);
      expect(bothGone(fake)).toEqual(SCOPES.map(() => 0));
      for (const scope of SCOPES)
        expect(fake.tombstones.get(scope)).toEqual([3]);
    });

    it.each([
      "transport failure",
      "HTTP 503",
      "incomplete pagination",
    ] as const)("keeps legacy pending on %s", async (failure) => {
      const { w, fake } = await deleteWithLegacyCopies();
      const scope = SCOPES[0]!;
      fake.foreignTombstone(scope);
      const { ports } = await legacyPortsOver(fake);
      const initial = fake.blobCount(scope);
      const fetch = vi.fn(async () => {
        if (failure === "transport failure")
          throw new Error("connection reset");
        if (failure === "HTTP 503") return new Response(null, { status: 503 });
        return Response.json({
          data: {
            dataPointId: computeDataPointId(OWNER, scope),
            ownerAddress: OWNER,
            scope,
            head: null,
            versions: [],
          },
          pagination: { limit: 100, hasMore: true, nextAfter: null },
        });
      });
      const b = await w.device("b", {
        legacyDelete: () => ({
          ...ports,
          scopesOf: () => [scope],
          ...(failure === "incomplete pagination"
            ? {
                versions: inventoryVersionLister(
                  createVersionInventoryClient({
                    gatewayUrl: FAKE_GATEWAY,
                    ownerAddress: OWNER,
                    ownerSigner: { signRequest: async () => "fixture" },
                    fetch,
                  }),
                ),
              }
            : {
                head: legacyHeadFrom(
                  createGatewayDataPointFeed({
                    gatewayUrl: FAKE_GATEWAY,
                    fetch,
                  }),
                  OWNER,
                ),
              }),
        }),
      });

      await b.sync.deleter.resumeDeletes();

      expect(fetch).toHaveBeenCalledTimes(1);
      expect((await b.sync.deleter.deleteStatusSnapshot(GH)).legacy).toEqual(
        PENDING,
      );
      expect(fake.blobCount(scope)).toBe(initial);
    });

    it("does not read done on a device with an empty queue while the deleting device's blobs are still in storage, and finishes them itself", async () => {
      const { w, fake, a } = await collected();
      // Device b has the connection too, and has not seen the delete.
      const other = await legacyPortsOver(fake);
      const b = await w.device("b", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => other.ports,
        deleteRetryMs: RETRY,
      });
      await b.cycle();
      // Device a tombstones every point, then storage refuses its blob deletes.
      fake.state.storageRateLimited = 1000;
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(() =>
        expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true),
      );
      expect(bothGone(fake).every((n) => n > 0)).toBe(true);

      // Device b adopts the delete. Its own queue is empty; the gateway shows
      // every head deleted. That is not proof of erasure.
      await b.cycle();
      await new Promise((resolve) => setTimeout(resolve, 80));
      expect((await statusOf(b)).legacy).toEqual(PENDING);
      expect(bothGone(fake).every((n) => n > 0)).toBe(true);

      // Storage recovers: b re-derives what is left from the gateway's history
      // and removes it, then says done.
      fake.state.storageRateLimited = 0;
      await vi.waitFor(async () =>
        expect((await statusOf(b)).legacy).toEqual(DONE),
      );
      expect(bothGone(fake)).toEqual(SCOPES.map(() => 0));
    });

    it("finishes the blobs after a crash between the gateway tombstone and the queue write", async () => {
      // The queue write is lost and storage refuses the blob deletes: what is
      // left is a deleted head, an empty queue and blobs in storage, which is
      // also what a restart finds after a process crash at that point.
      const { a, fake } = await collected({ queueWritesLost: 1000 });
      fake.state.storageRateLimited = 1000;

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(() =>
        expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true),
      );
      await new Promise((resolve) => setTimeout(resolve, 80));
      expect((await statusOf(a)).legacy).toEqual(PENDING);
      expect(bothGone(fake).every((n) => n > 0)).toBe(true);

      fake.state.storageRateLimited = 0;
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(DONE),
      );
      expect(bothGone(fake)).toEqual(SCOPES.map(() => 0));
    });
  });

  describe("a delete is judged by its own control tombstone, not by the head the control row holds now", () => {
    it("retires the legacy copy of a delete whose tombstone was replaced by a reconnect before the first pass", async () => {
      const { a, fake, legacy } = await collected();
      // The registry holds the connection's live head (it was added again
      // before any pass ran); the delete this device adopted ended at the
      // tombstone one version above the head it saw.
      const head = await a.deps.registry.read(controlScope(GH, ""));
      if (!head.found) throw new Error("the connection has a control row");
      const deleter = createConnectionDeleter(a.deps, {
        legacy: () => legacy.ports,
      });

      deleter.noteSettled(GH, { ns: "", version: head.version + 1 });
      await deleter.resumeErasures();

      expect((await deleter.deleteStatus(GH)).legacy).toEqual(DONE);
      for (const scope of SCOPES) {
        expect(fake.isLive(scope)).toBe(false);
        expect(fake.tombstones.get(scope)).toEqual([3]);
      }
    });

    it("reads blocked(tombstone_rolled_back) in every part when the rollback restored the registry's live head", async () => {
      const finality = {
        finalized: null as string | null,
        settling: true,
        rolledBack: null as unknown,
      };
      const { w, a, fake } = await collected({
        finality: () => finality,
        erasure: (world) => ({
          ...erasurePorts(world),
          finality: { tombstoneState: async () => finality },
        }),
      });

      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(PENDING),
      );

      // The registry rolls the tombstone back: its row is gone and the live
      // head is the control row again.
      w.gateway.versions.get(controlScope(GH, ""))!.pop();
      finality.settling = false;
      finality.rolledBack = {
        tombstoneVersion: "2",
        head: { expectedVersion: "1", dataHash: "0x00", metadataHash: "0x00" },
      };

      await vi.waitFor(async () => {
        const s = await statusOf(a);
        expect(s.fence).toEqual(blockedBy("tombstone_rolled_back"));
        expect(s.legacy).toEqual(blockedBy("tombstone_rolled_back"));
        expect(s.storage).toEqual(blockedBy("tombstone_rolled_back"));
      });
      expect(gatewayDeletes(fake)).toEqual([]);
    });
  });

  describe("a restart between a delete and its erasure", () => {
    it("retires the legacy copy of a delete a reconnect replaced before the first pass", async () => {
      const on = { legacy: false };
      const { w, a, fake, legacy } = await collected({
        dbFile: dbFile(),
        legacyOn: () => on.legacy,
      });
      await a.sync.deleter.requestConnectionDelete(GH);
      // This device cannot retire the legacy copy yet: no pass has.
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(
          blockedBy("needs_another_device"),
        ),
      );
      expect(SCOPES.every((scope) => fake.isLive(scope))).toBe(true);
      // The connection is added again: the control row's head is live data.
      const control = controlScope(GH, "");
      w.gateway.write(control, { ...w.gateway.versions.get(control)![0]! });
      const head = await a.deps.registry.read(controlScope(GH, ""));
      expect(head).toMatchObject({ found: true, version: 3 });

      on.legacy = true;
      const restarted = await a.restart();
      await restarted.sync.deleter.resumeDeletes();

      // The deleter reads its delete from the tombstone it wrote to disk, not
      // from the head the registry holds now.
      await vi.waitFor(async () =>
        expect((await restarted.sync.deleter.deleteStatus(GH)).legacy).toEqual(
          DONE,
        ),
      );
      for (const scope of SCOPES) {
        expect(fake.isLive(scope)).toBe(false);
        expect(fake.tombstones.get(scope)).toEqual([3]);
      }
      expect(legacy.retired.sort()).toEqual([...SCOPES].sort());
    });

    it("reads blocked(tombstone_rolled_back) in every part when the rollback restored the registry's live head before the restart", async () => {
      const finality = {
        finalized: null as string | null,
        settling: true,
        rolledBack: null as unknown,
      };
      const { w, a, fake } = await collected({
        dbFile: dbFile(),
        finality: () => finality,
        erasure: (world) => ({
          ...erasurePorts(world),
          finality: { tombstoneState: async () => finality },
        }),
      });
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(PENDING),
      );
      w.gateway.versions.get(controlScope(GH, ""))!.pop();
      finality.settling = false;
      finality.rolledBack = {
        tombstoneVersion: "2",
        head: { expectedVersion: "1", dataHash: "0x00", metadataHash: "0x00" },
      };

      const restarted = await a.restart();
      await restarted.sync.deleter.resumeDeletes();

      await vi.waitFor(async () => {
        const s = await restarted.sync.deleter.deleteStatus(GH);
        expect(s.fence).toEqual(blockedBy("tombstone_rolled_back"));
        expect(s.legacy).toEqual(blockedBy("tombstone_rolled_back"));
        expect(s.storage).toEqual(blockedBy("tombstone_rolled_back"));
      });
      expect(gatewayDeletes(fake)).toEqual([]);
    });
  });

  describe("a delete's final verdict is durable", () => {
    it("reads done in every part after the connection is added again and the process restarts, with nothing queued and nothing sent", async () => {
      const { w, a, fake } = await collected({ dbFile: dbFile() });
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
      // The connection is added again: the control row's head is live data.
      const control = controlScope(GH, "");
      w.gateway.write(control, { ...w.gateway.versions.get(control)![0]! });
      const sent = fake.requests.length;

      const restarted = await a.restart();
      expect(allDone(await restarted.sync.deleter.deleteStatus(GH))).toBe(true);
      await restarted.sync.deleter.resumeDeletes();

      expect(allDone(await restarted.sync.deleter.deleteStatus(GH))).toBe(true);
      expect(restarted.sync.deleter.erasureOwed()).toBe(false);
      expect(fake.requests).toHaveLength(sent);
    });

    /**
     * Another device adds the connection again and deletes it again. This
     * device has not synced since: the gateway listing is the only place the
     * newer tombstone shows.
     */
    async function deletedAgainElsewhere(options: { dbFile?: string } = {}) {
      const { w, a } = await collected(options);
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
      // Another device adds the connection again (a live head) and deletes it
      // again (a tombstone, the same bytes as the first delete's).
      const control = controlScope(GH, "");
      const versions = w.gateway.versions.get(control)!;
      const live = { ...versions[0]! };
      const tombstone = { ...versions[versions.length - 1]! };
      w.gateway.write(control, live);
      w.gateway.write(control, tombstone);
      return { w, a };
    }
    const ledgerOf = (a: Awaited<ReturnType<World["device"]>>) =>
      a.db.query<{ ns: string; version: number; done_at: number | null }>(
        "SELECT ns, version, done_at FROM delete_tombstones WHERE connector = ? ORDER BY ns",
        [GH],
      );

    it("reads pending, not done, when another device deleted again and this one has not synced; the pass that follows judges the newer tombstone", async () => {
      const { a } = await deletedAgainElsewhere();
      const [before] = await ledgerOf(a);

      const status = await statusOf(a);
      expect(allDone(status)).toBe(false);
      expect(status.legacy).toEqual(PENDING);
      expect(status.storage).toEqual(PENDING);
      // The newer tombstone is recorded, with no verdict, and work is owed.
      const [after] = await ledgerOf(a);
      expect(after!.version).toBeGreaterThan(before!.version);
      expect(after!.done_at).toBeNull();
      expect(a.sync.deleter.erasureOwed()).toBe(true);

      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
      expect((await ledgerOf(a))[0]!.done_at).not.toBeNull();
    });

    it("reads pending on an already-fenced delete request after another device deleted again", async () => {
      const { a } = await deletedAgainElsewhere();
      await a.sync.deleter.requestConnectionDelete(GH);
      // Nothing was fenced or purged here: the request found a delete that
      // was done, and the listing shows a newer one.
      expect(await ledgerOf(a)).toEqual([
        expect.objectContaining({ done_at: null }),
      ]);
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
    });

    it("reads pending after a restart when another device deleted again while this one was off, and the start sweep judges the newer tombstone", async () => {
      const { a } = await deletedAgainElsewhere({ dbFile: dbFile() });
      const [before] = await ledgerOf(a);
      const restarted = await a.restart();

      expect(allDone(await restarted.sync.deleter.deleteStatus(GH))).toBe(
        false,
      );
      await restarted.sync.deleter.resumeDeletes();
      await vi.waitFor(async () =>
        expect(allDone(await restarted.sync.deleter.deleteStatus(GH))).toBe(
          true,
        ),
      );
      const rows = await restarted.db.query<{
        version: number;
        done_at: number | null;
      }>("SELECT version, done_at FROM delete_tombstones WHERE connector = ?", [
        GH,
      ]);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.version).toBeGreaterThan(before!.version);
      expect(rows[0]!.done_at).not.toBeNull();
    });

    it("reads pending when another device deletes the connector in a namespace this device has no connection in, and the pass judges it", async () => {
      const { w, a } = await collected();
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
      expect(await ledgerOf(a)).toHaveLength(1);

      // Another device deletes the connector in a namespace of its own.
      const other = "b".repeat(16);
      const versions = w.gateway.versions.get(controlScope(GH, ""))!;
      w.gateway.write(controlScope(GH, other), {
        ...versions[versions.length - 1]!,
      });

      const status = await statusOf(a);
      expect(allDone(status)).toBe(false);
      expect(status.storage).toEqual(PENDING);
      expect(a.sync.deleter.erasureOwed()).toBe(true);
      expect((await ledgerOf(a)).map((row) => row.ns)).toEqual(["", other]);
      expect((await ledgerOf(a)).every((row) => row.done_at === null)).toBe(
        true,
      );

      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
      expect((await ledgerOf(a)).every((row) => row.done_at !== null)).toBe(
        true,
      );
    });

    it("drops the verdict when a newer delete of the connection lands", async () => {
      const { a } = await collected({ dbFile: dbFile() });
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
      const [row] = await a.db.query<{
        version: number;
        done_at: number | null;
      }>("SELECT version, done_at FROM delete_tombstones WHERE connector = ?", [
        GH,
      ]);
      expect(row!.done_at).not.toBeNull();

      // A later delete's tombstone replaces the row, with no verdict.
      await a.db.batch([
        {
          sql: "INSERT INTO delete_tombstones(connector, ns, version) VALUES (?, '', ?) ON CONFLICT(connector, ns) DO UPDATE SET version = excluded.version, done_at = NULL WHERE excluded.version > delete_tombstones.version",
          params: [GH, row!.version + 2],
        },
      ]);
      const restarted = await a.restart();
      expect(allDone(await restarted.sync.deleter.deleteStatus(GH))).toBe(
        false,
      );
    });
  });

  describe("a terminal refusal stays terminal for the same delete", () => {
    it("is not asked again by a sync cycle, a repeated purge note or a restart's sweep, and is asked again for a newer delete", async () => {
      const { a, fake, legacy } = await collected({ cutover: "v1" });
      await a.sync.deleter.requestConnectionDelete(GH);
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(
          blockedBy("owner_stream_sync_required"),
        ),
      );
      const tries = () => gatewayDeletes(fake).length;
      const asked = tries();

      // Full sync cycles read the deleted control row again.
      await a.cycle();
      await a.cycle();
      await a.sync.deleter.resumeDeletes();
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(tries()).toBe(asked);

      // The same tombstone noted again, over the deleter's own memory.
      const deleter = createConnectionDeleter(a.deps, {
        legacy: () => legacy.ports,
      });
      deleter.noteSettled(GH, { ns: "", version: 2 });
      await deleter.resumeErasures();
      const first = tries();
      expect((await deleter.deleteStatus(GH)).legacy).toEqual(
        blockedBy("owner_stream_sync_required"),
      );
      deleter.noteSettled(GH, { ns: "", version: 2 });
      deleter.noteSettled(GH, { ns: "", version: 2 });
      await deleter.resumeErasures();
      expect(tries()).toBe(first);

      // A higher tombstone is a newer delete: the gateway is asked again.
      deleter.noteSettled(GH, { ns: "", version: 4 });
      await deleter.resumeErasures();
      expect(tries()).toBeGreaterThan(first);
    });
  });

  describe("a scope that fails to read", () => {
    it("reads pending and is retried, and the scopes after it still retire", async () => {
      expect(SCOPES.length).toBeGreaterThan(1);
      const broken = { on: true };
      const { a, fake } = await collected({
        wrapLegacy: (ports) => ({
          ...ports,
          head: async (scope, signal) => {
            if (broken.on && scope === SCOPES[0])
              throw new Error("the feed is down for one scope");
            return ports.head(scope, signal);
          },
        }),
      });
      await a.sync.deleter.requestConnectionDelete(GH);

      // The healthy scopes retire though the first one throws, every pass.
      await vi.waitFor(() =>
        expect(SCOPES.slice(1).every((s) => !fake.isLive(s))).toBe(true),
      );
      expect((await statusOf(a)).legacy).toEqual(PENDING);
      // Owed again once the failed pass has queued its connector: a pass in
      // flight has taken its entry and not yet given it back.
      await vi.waitFor(() => expect(a.sync.deleter.erasureOwed()).toBe(true));

      // The scope recovers: the retry finishes the delete.
      broken.on = false;
      await vi.waitFor(async () =>
        expect(allDone(await statusOf(a))).toBe(true),
      );
    });
  });

  describe("a deleted head whose tombstone is not final", () => {
    it("reads pending until the registry finalizes the legacy tombstone, then done", async () => {
      const legacyFinal = { value: false };
      const { a, fake } = await collected({
        // The control tombstone is final; a legacy scope's is not yet.
        finality: (scope) =>
          scope.startsWith("pdpp.") || legacyFinal.value
            ? { finalized: "99", settling: false, rolledBack: null }
            : { finalized: null, settling: true, rolledBack: null },
      });

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(() =>
        expect(SCOPES.every((s) => !fake.isLive(s))).toBe(true),
      );
      await new Promise((resolve) => setTimeout(resolve, 80));
      expect((await statusOf(a)).legacy).toEqual(PENDING);

      legacyFinal.value = true;
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(DONE),
      );
    });
  });

  describe("retries by scope and by stage, apart from what is shown", () => {
    /** Two bound scopes: one refused for good, one that fails twice, then lands. */
    function mixed() {
      const scopes = ["one.s1", "two.s2"] as const;
      const heads = new Map<string, "live" | "deleted">(
        scopes.map((s) => [s, "live"]),
      );
      const tries = new Map<string, number>(scopes.map((s) => [s, 0]));
      const blobs = new Set(["two.s2/1"]);
      const failure = (code?: "server_revoked") => ({
        scope: "",
        dataPointId: null,
        durable: false,
        pendingBlobDeletion: false,
        steps: {
          gateway: {
            status: "failed" as const,
            error: "x",
            ...(code && { code }),
          },
          storage: { status: "skipped" as const },
          local: { status: "skipped" as const },
        },
      });
      const ports: LegacyDeletePorts = {
        scopesOf: (connector) => (connector === GH ? [...scopes] : []),
        mode: () => "switched",
        head: async (scope) =>
          heads.get(scope) === "deleted"
            ? { state: "deleted", version: "2" }
            : {
                state: "live",
                fence: {
                  expectedVersion: "1",
                  dataHash: "0x01",
                  metadataHash: "0x02",
                },
              },
        retire: async (scope) => {
          const n = (tries.get(scope) ?? 0) + 1;
          tries.set(scope, n);
          if (scope === "one.s1") return failure("server_revoked");
          if (n <= 2) return failure();
          heads.set(scope, "deleted");
          return {
            ...failure(),
            durable: true,
            steps: {
              gateway: { status: "ok" as const },
              storage: { status: "ok" as const },
              local: { status: "ok" as const },
            },
          };
        },
        pendingBlobs: async () => 0,
        finality: {
          tombstoneState: async () => ({
            finalized: "99",
            settling: false,
            rolledBack: null,
          }),
        },
        versions: {
          list: async (scope) => ({
            complete: true,
            versions:
              heads.get(scope) === "deleted"
                ? [
                    {
                      expectedVersion: "1",
                      dataHash: "0x01",
                      isTombstone: false,
                    },
                    {
                      expectedVersion: "2",
                      dataHash: "0x03",
                      isTombstone: true,
                    },
                  ]
                : [],
          }),
        },
        objects: {
          deleteBlobVersions: async (scope, names) => ({
            deleted: names.filter((n) => blobs.delete(`${scope}/${n}`)),
            missing: names.filter((n) => !n),
            failed: [],
          }),
        },
      };
      return { ports, tries, blobs };
    }

    it("keeps retrying a pending scope beside one the gateway refused for good, and asks the refused one once", async () => {
      const { ports, tries } = mixed();
      const w = await world({ streams: 1, partTargetBytes: PART_TARGET });
      const a = await w.device("a", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => ports,
        deleteRetryMs: RETRY,
      });
      await a.run("run-1", [{ stream: sName(0), id: "x", v: 0 }], {
        connector: GH,
        observedAt: 1100,
      });
      await a.cycle();

      await a.sync.deleter.requestConnectionDelete(GH);

      // The pending scope's work continues to its end ...
      await vi.waitFor(() =>
        expect(tries.get("two.s2")).toBeGreaterThanOrEqual(3),
      );
      // ... and what is shown is the refusal, which no retry changes.
      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(blockedBy("server_revoked")),
      );
      await new Promise((resolve) => setTimeout(resolve, 80));
      expect(tries.get("one.s1")).toBe(1);
    });

    it("records the blobs storage removed before it reports pending, so a steady 429 on some slots cannot stall the rest", async () => {
      // One deleted scope with six blob slots. Storage takes the first two
      // names of each request and answers 429 for the others, so a pass that
      // starts over at slot 1 spends its whole budget on the same two slots.
      const slotCount = 6;
      const blobs = new Set(
        Array.from({ length: slotCount }, (_, i) => String(i + 1)),
      );
      const tombstone = String(slotCount + 1);
      const ports: LegacyDeletePorts = {
        scopesOf: (connector) => (connector === GH ? ["one.s1"] : []),
        mode: () => "switched",
        head: async () => ({ state: "deleted", version: tombstone }),
        retire: async () => {
          throw new Error("a deleted head is not retired again");
        },
        pendingBlobs: async () => 0,
        finality: {
          tombstoneState: async () => ({
            finalized: "99",
            settling: false,
            rolledBack: null,
          }),
        },
        versions: {
          list: async () => ({
            complete: true,
            versions: [
              ...Array.from({ length: slotCount }, (_, i) => ({
                expectedVersion: String(i + 1),
                dataHash: `0x0${i + 1}`,
                isTombstone: false,
              })),
              {
                expectedVersion: tombstone,
                dataHash: "0xff",
                isTombstone: true,
              },
            ],
          }),
        },
        objects: {
          deleteBlobVersions: async (_scope, names) => ({
            deleted: names.slice(0, 2).filter((n) => blobs.delete(n)),
            missing: names.slice(0, 2).filter((n) => !blobs.has(n)),
            failed: names
              .slice(2)
              .map((version) => ({ version, error: "429" })),
          }),
        },
      };
      const w = await world({ streams: 1, partTargetBytes: PART_TARGET });
      const a = await w.device("a", {
        erasure: () => erasurePorts(w),
        legacyDelete: () => ports,
        deleteRetryMs: RETRY,
      });
      await a.run("run-1", [{ stream: sName(0), id: "x", v: 0 }], {
        connector: GH,
        observedAt: 1100,
      });
      await a.cycle();

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(async () =>
        expect((await statusOf(a)).legacy).toEqual(DONE),
      );
      expect(blobs.size).toBe(0);
    });

    it("does not send a refused tombstone again while log erasure is still pending", async () => {
      const unfinalized = (w: World): LogErasurePorts => ({
        ...erasurePorts(w),
        finality: {
          tombstoneState: async () => ({
            finalized: null,
            settling: true,
            rolledBack: null,
          }),
        },
      });
      const { a, fake } = await collected({
        cutover: "v1",
        erasure: unfinalized,
      });

      await a.sync.deleter.requestConnectionDelete(GH);

      await vi.waitFor(async () => {
        expect((await statusOf(a)).legacy).toEqual(
          blockedBy("owner_stream_sync_required"),
        );
      });
      const tries = gatewayDeletes(fake).length;
      // Erasure keeps retrying (its tombstone is not final) ...
      await new Promise((resolve) => setTimeout(resolve, 150));
      expect((await statusOf(a)).storage).toEqual(PENDING);
      // ... and the legacy scopes are not asked again.
      expect(gatewayDeletes(fake)).toHaveLength(tries);
      expect(tries).toBeLessThanOrEqual(SCOPES.length);
    });
  });
});

describe("a delete's status while an erasure run holds it", () => {
  it("does not stick at pending when the verdict write fails after every part was judged done", async () => {
    const { a } = await collected();
    const db = a.deps.db as any;
    const realBatch = db.batch.bind(db);
    let refused = 0;
    db.batch = async (statements: { sql: string }[]) => {
      if (statements.some((s) => /SET done_at/.test(s.sql))) {
        refused++;
        throw new Error("disk went away");
      }
      return realBatch(statements);
    };
    await a.sync.deleter.requestConnectionDelete(GH);
    await vi.waitFor(() => expect(refused).toBeGreaterThan(0), {
      timeout: 10_000,
    });
    await vi.waitFor(
      async () => expect(allDone(await statusOf(a))).toBe(true),
      {
        timeout: 10_000,
      },
    );
    expect(allDone(await a.sync.deleter.deleteStatusSnapshot(GH))).toBe(true);
    const rows = await a.db.query<{ done_at: number | null }>(
      "SELECT done_at FROM delete_tombstones WHERE connector = ?",
      [GH],
    );
    expect(rows.every((r) => r.done_at === null)).toBe(true);
  });

  it("keeps a delete whose verdict is recorded reading done while a restart's sweep runs an erasure over it", async () => {
    const { a, legacy } = await collected();
    await a.sync.deleter.requestConnectionDelete(GH);
    await vi.waitFor(async () => expect(allDone(await statusOf(a))).toBe(true));
    const recorded = await a.db.query<{ done_at: number | null }>(
      "SELECT done_at FROM delete_tombstones WHERE connector = ?",
      [GH],
    );
    expect(recorded.length).toBeGreaterThan(0);
    expect(recorded.every((r) => r.done_at !== null)).toBe(true);

    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let lists = 0;
    const real = a.deps.registry;
    const fresh = createConnectionDeleter(
      {
        ...a.deps,
        registry: {
          ...real,
          listControlRows: async (...args: any[]) => {
            lists++;
            if (lists >= 2) await gate;
            return (real.listControlRows as any)(...args);
          },
        },
      } as any,
      { legacy: () => legacy.ports },
    );
    expect(allDone(await fresh.deleteStatusSnapshot(GH))).toBe(true);
    const resumed = fresh.resumeErasures();
    await vi.waitFor(() => expect(lists).toBeGreaterThanOrEqual(2));
    const during = await fresh.deleteStatusSnapshot(GH);
    release();
    await resumed;
    expect(during).toEqual({ fence: DONE, legacy: DONE, storage: DONE });
    expect(allDone(await fresh.deleteStatusSnapshot(GH))).toBe(true);
    await fresh.close();
  });
});
