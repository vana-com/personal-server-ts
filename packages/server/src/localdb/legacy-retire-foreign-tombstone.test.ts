import { afterEach, expect, it, vi } from "vitest";
import {
  closeWorldDrivers,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";
import {
  createLegacyGatewayFake,
  FAKE_CHAIN_ID,
  FAKE_GATEWAY,
  FAKE_STORAGE,
} from "../../../core/src/test-utils/legacy-gateway-fake.js";
import { legacyHeadFrom } from "../../../core/src/localdb/legacy-delete.js";
import {
  createLegacyRetirePipeline,
  type LegacyRetirePipelinePorts,
} from "../../../core/src/localdb/legacy-retire-pipeline.js";
import { createLegacyRetireRemote } from "../../../core/src/localdb/legacy-retire-remote.js";

afterEach(closeWorldDrivers);
const owner = `0x${"11".repeat(20)}` as const;
const scope = "github.events";
const check = () => {};

async function fixture(device: { dbFile?: string } = {}) {
  const w = await world({ streams: 1 });
  const a = await w.device("a", device);
  const fake = createLegacyGatewayFake({ owner, cutover: "v3" });
  fake.seed(scope, 2);
  const finality = {
    finalized: null as string | null,
    settling: true,
    rolledBack: null,
  };
  let present = true;
  const erase = vi.fn(async () => {
    present = false;
  });
  const options = {
    gatewayUrl: FAKE_GATEWAY,
    dataPointFeed: fake.feed,
    serverOwner: owner,
    signer: fake.signer,
    storage: {
      endpoint: FAKE_STORAGE,
      chainId: FAKE_CHAIN_ID,
      signMessage: async () => `0x${"ab".repeat(65)}`,
    },
    fetch: fake.fetch,
  };
  const remote = createLegacyRetireRemote(options);
  const ports: LegacyRetirePipelinePorts = {
    mode: () => "switched",
    scopesOf: () => [scope],
    streamsOf: () => ["events"],
    head: legacyHeadFrom(fake.feed, owner),
    ...remote,
    versions: fake.inventory,
    finality: { tombstoneState: async () => finality },
    rows: {
      capture: async (save) =>
        save([
          {
            id: 1,
            path: "legacy.json",
            scope,
            collectedAt: "2026-01-01T00:00:00.000Z",
            createdAt: "2026-01-01T00:00:00.000Z",
            fileId: null,
            schemaId: null,
            sizeBytes: 1,
            version: 2,
            casRevision: 1,
            dataPointId: null,
          },
        ]),
      erase,
      absent: async () => !present,
    },
  };
  const pipeline = createLegacyRetirePipeline(a.deps, ports);
  const id = await pipeline.capture("github", check);
  const advance = (signal = new AbortController().signal) =>
    createLegacyRetirePipeline(a.deps, ports).advance(id, check, signal);
  const acknowledgement = async () => {
    const [row] = await a.db.query<{ manifest: string }>(
      "SELECT manifest FROM legacy_retire_manifests WHERE retire_id = ?",
      [id],
    );
    return JSON.parse(row.manifest).scopes[0].acknowledgement;
  };
  return {
    a,
    fake,
    ports,
    options,
    finality,
    erase,
    id,
    advance,
    acknowledgement,
  };
}

const unacknowledged = {
  state: "blocked",
  reason: "legacy_tombstone_unacknowledged",
};
const gatewayDeletes = (f: Awaited<ReturnType<typeof fixture>>) =>
  f.fake.requests.filter(
    (r) => r.url.startsWith(FAKE_GATEWAY) && r.method === "DELETE",
  );

it("test_foreign_tombstone_cannot_authorize_erase", async () => {
  const f = await fixture();
  f.fake.foreignTombstone(scope);
  f.finality.finalized = "3";
  f.finality.settling = false;

  const verdict = await f.advance();
  expect(gatewayDeletes(f)).toEqual([]);
  expect(f.fake.blobCount(scope)).toBe(2);
  expect(f.erase).not.toHaveBeenCalled();
  expect(verdict).toEqual(unacknowledged);
});

it("test_not_sent_retries_without_authorizing_foreign_tombstone", async () => {
  const f = await fixture();
  const send = f.ports.tombstone;
  f.ports.tombstone = async () => "not-sent";
  await expect(f.advance()).resolves.toEqual({ state: "pending" });
  expect(await f.acknowledgement()).toBe("not-sent");
  expect(gatewayDeletes(f)).toEqual([]);

  f.ports.tombstone = send;
  f.fake.foreignTombstone(scope);
  f.finality.finalized = "3";
  f.finality.settling = false;

  const verdict = await f.advance();
  expect(gatewayDeletes(f)).toEqual([]);
  expect(f.fake.blobCount(scope)).toBe(2);
  expect(f.erase).not.toHaveBeenCalled();
  expect(verdict).toEqual(unacknowledged);
});

it("retries a not-sent attempt while the original live pin remains", async () => {
  const f = await fixture();
  const send = f.ports.tombstone;
  f.ports.tombstone = async () => "not-sent";
  await expect(f.advance()).resolves.toEqual({ state: "pending" });
  expect(gatewayDeletes(f)).toEqual([]);
  expect(f.fake.blobCount(scope)).toBe(2);

  f.ports.tombstone = send;
  f.finality.finalized = "3";
  f.finality.settling = false;
  await expect(f.advance()).resolves.toEqual({ state: "done" });
  expect(await f.acknowledgement()).toBe("accepted");
  expect(gatewayDeletes(f)).toHaveLength(1);
  expect(f.fake.blobCount(scope)).toBe(0);
  expect(f.erase).toHaveBeenCalledOnce();
});

it("test_not_applied_persists_blocked_verdict_on_restart", async () => {
  const f = await fixture();
  f.fake.state.race = "already-deleted";
  f.finality.finalized = "3";
  f.finality.settling = false;

  const verdict = await f.advance();
  const persisted = await f.acknowledgement();
  const replay = await f.advance();
  expect(gatewayDeletes(f)).toHaveLength(1);
  expect(f.fake.blobCount(scope)).toBe(2);
  expect(f.erase).not.toHaveBeenCalled();
  expect(verdict).toEqual(unacknowledged);
  expect(persisted).toBe("blocked");
  expect(replay).toEqual(unacknowledged);
});

it("test_not_applied_stays_blocked_after_rollback_and_restart", async () => {
  const f = await fixture({ dbFile: tempDbFile() });
  const pinned = await f.ports.head(scope);
  f.fake.state.race = "already-deleted";
  await expect(f.advance()).resolves.toEqual(unacknowledged);
  expect(await f.acknowledgement()).toBe("blocked");
  expect(gatewayDeletes(f)).toHaveLength(1);

  f.fake.seed(scope, 2);
  f.fake.state.race = undefined;
  f.finality.finalized = "3";
  f.finality.settling = false;
  expect(await f.ports.head(scope)).toEqual(pinned);

  const { deps } = await f.a.restart();
  const replay = await createLegacyRetirePipeline(deps, f.ports).advance(
    f.id,
    check,
    new AbortController().signal,
  );

  expect(gatewayDeletes(f)).toHaveLength(1);
  expect(f.fake.blobCount(scope)).toBe(2);
  expect(f.erase).not.toHaveBeenCalled();
  expect(replay).toEqual(unacknowledged);
});

for (const failure of ["timeout", "unrelated-409", "already-deleted"] as const)
  it(`a ${failure} retry without an acknowledgement keeps the old copy`, async () => {
    const f = await fixture();
    const timeout = async () => {
      throw Error("ambiguous timeout");
    };
    f.ports.tombstone = createLegacyRetireRemote({
      ...f.options,
      fetch: timeout,
    }).tombstone;
    await expect(f.advance()).rejects.toThrow("ambiguous timeout");
    expect(await f.acknowledgement()).toBe("unconfirmed");
    if (failure === "already-deleted") {
      f.fake.state.race = "already-deleted";
      f.ports.tombstone = createLegacyRetireRemote(f.options).tombstone;
      await expect(f.advance()).resolves.toEqual(unacknowledged);
    } else {
      f.ports.tombstone = createLegacyRetireRemote({
        ...f.options,
        fetch:
          failure === "timeout"
            ? timeout
            : async () =>
                new Response(JSON.stringify({ code: "other_conflict" }), {
                  status: 409,
                }),
      }).tombstone;
      await expect(f.advance()).rejects.toThrow();
      f.fake.foreignTombstone(scope);
    }
    expect(await f.acknowledgement()).toBe(
      failure === "already-deleted" ? "blocked" : "unconfirmed",
    );
    await expect(f.advance()).resolves.toEqual(unacknowledged);
    expect(f.erase).not.toHaveBeenCalled();
    expect(f.fake.blobCount(scope)).toBe(2);
  });

it("keeps shutdown during a reply body unconfirmed and permits a later authorized pass", async () => {
  const f = await fixture();
  const shutdown = new AbortController();
  let reading!: () => void;
  const bodyRead = new Promise<void>((resolve) => {
    reading = resolve;
  });
  f.ports.tombstone = createLegacyRetireRemote({
    ...f.options,
    fetch: async (_input, init) =>
      new Response(
        new ReadableStream({
          start(controller) {
            init!.signal!.addEventListener(
              "abort",
              () => {
                controller.error(init!.signal!.reason);
              },
              { once: true },
            );
          },
          pull() {
            reading();
          },
        }),
        { status: 200 },
      ),
  }).tombstone;
  const attempt = f.advance(shutdown.signal);
  await bodyRead;
  shutdown.abort();
  await expect(attempt).rejects.toMatchObject({ name: "AbortError" });
  expect(await f.acknowledgement()).toBe("unconfirmed");
  expect(f.erase).not.toHaveBeenCalled();
  expect(f.fake.isLive(scope)).toBe(true);

  f.ports.tombstone = createLegacyRetireRemote(f.options).tombstone;
  f.finality.finalized = "3";
  f.finality.settling = false;
  await expect(f.advance()).resolves.toEqual({ state: "done" });
  expect(await f.acknowledgement()).toBe("accepted");
  expect(f.fake.blobCount(scope)).toBe(0);
  expect(f.erase).toHaveBeenCalledOnce();
});

it("blocks a fully read successful reply without the pin+1 echo", async () => {
  const f = await fixture();
  f.ports.tombstone = createLegacyRetireRemote({
    ...f.options,
    fetch: async () => new Response("{}", { status: 200 }),
  }).tombstone;
  await expect(f.advance()).resolves.toEqual({
    state: "blocked",
    reason: "legacy_tombstone_unacknowledged",
  });
  expect(await f.acknowledgement()).toBe("blocked");
  expect(f.erase).not.toHaveBeenCalled();
});
