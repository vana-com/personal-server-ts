import { afterEach, expect, it, vi } from "vitest";
import { streamScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { RegistryUnavailableError } from "../../../core/src/stream-sync/ports.js";
import {
  closeWorldDrivers,
  CONNECTOR,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(() => {
  vi.restoreAllMocks();
  return closeWorldDrivers();
});
const stream = "s0";
const scope = streamScope(CONNECTOR, "", stream);
const link = () => ({ connector: CONNECTOR, namespace: "" });
type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;
type Reads = Pick<Fixture["writer"], "sync">;

async function switched(fx: Fixture) {
  await fx.writer.run("seed", [{ stream, id: "base", v: 1 }]);
  await fx.writer.cycle();
  const result = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (result.kind !== "activated") throw new Error("Cutover did not activate");
  await fx.writer.sync.apply();
  return result.lifetime;
}
async function read(
  { sync }: Reads,
  requireRegistered = false,
  cursor: string | null = null,
) {
  const result = await sync.resolver.resolve({
    scope,
    connection: null,
    cursor,
    legacyFile: false,
    isOwnerView: false,
    requireRegistered,
  });
  if (result.kind !== "view")
    return { kind: result.kind, rows: [] as { id: string; v?: number }[] };
  const { data } = JSON.parse(await new Response(result.body).text());
  return {
    kind: result.kind,
    rows: data.records as { id: string; v?: number }[],
  };
}
const keys = async ({ sync }: Reads) =>
  (
    await sync
      .recordsFor(link)
      .listRecords({ connectionId: CONNECTOR, stream, limit: 100 })
  ).records
    .map((r) => r.recordKey)
    .sort();
async function localRun(fx: Fixture) {
  const off = await fx.writer.restart({ localOnly: true });
  await fx.writer.run(
    "local",
    [
      { stream, id: "base", v: 2 },
      { stream, id: "local", v: 1 },
    ],
    { full: false },
  );
  return off;
}

it("serves the finished local successor run but leaves registered reads on the certified fold", async () => {
  const fx = await cutoverFixture();
  const lifetime = await switched(fx);
  const off = await localRun(fx);
  expect(
    (await read(off)).rows.sort((a, b) => a.id.localeCompare(b.id)),
  ).toEqual([
    { id: "base", v: 2 },
    { id: "local", v: 1 },
  ]);
  expect(await keys(off)).toEqual(["base", "local"]);
  expect((await read(off, true)).rows).toEqual([{ id: "base", v: 1 }]);
  expect(
    await off.db.query(
      "SELECT connection_id FROM local_heads WHERE connection_id=?",
      [lifetime],
    ),
  ).toHaveLength(1);
});

it("combines a current peer's accepted preview with local work; preserves preview refusal", async () => {
  const fx = await cutoverFixture();
  const lifetime = await switched(fx);
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  fx.awaitingFinality.add(2);
  await peer.run("peer", [{ stream, id: "peer", v: 3 }], { full: false });
  await publishLog(peer.deps, lifetime);
  await fx.writer.sync.apply();
  const off = await localRun(fx);
  expect(await keys(off)).toEqual(["base", "local", "peer"]);
  vi.spyOn(off.deps.registry, "read").mockRejectedValue(
    new RegistryUnavailableError("synthetic outage"),
  );
  await expect(keys(off)).rejects.toBeDefined();
});

it("no held preview needs no live lookup for the existing authorized linked view", async () => {
  const fx = await cutoverFixture();
  await switched(fx);
  const off = await localRun(fx);
  vi.spyOn(off.deps.registry, "read").mockRejectedValue(
    new RegistryUnavailableError("synthetic outage"),
  );
  expect(await keys(off)).toEqual(["base", "local"]);
});

it("expires a linked listing cursor when a completed local run changes the view", async () => {
  const fx = await cutoverFixture();
  await switched(fx);
  await fx.writer.run("second", [{ stream, id: "other", v: 1 }], {
    full: false,
  });
  await fx.writer.cycle();
  const page = await fx.writer.sync
    .recordsFor(link)
    .listRecords({ connectionId: CONNECTOR, stream, limit: 1 });
  expect(page.nextCursor).not.toBeNull();
  const off = await localRun(fx);
  await expect(
    off.sync.recordsFor(link).listRecords({
      connectionId: CONNECTOR,
      stream,
      limit: 1,
      cursor: page.nextCursor!,
    }),
  ).rejects.toBeDefined();
});

it("turning sync back on publishes the pending successor import once", async () => {
  const fx = await cutoverFixture();
  const lifetime = await switched(fx);
  const off = await localRun(fx);
  expect(await keys(off)).toEqual(["base", "local"]);
  const on = await fx.writer.restart({ localOnly: false });
  await fx.writer.cycle();
  await fx.writer.cycle();
  expect(await keys(on)).toEqual(["base", "local"]);
  expect(
    fx.sends.filter(
      (sent) => sent.position === 2 && sent.scope.startsWith(lifetime),
    ),
  ).toHaveLength(1);
});

it("honors owner suppression in the local overlay", async () => {
  const fx = await cutoverFixture();
  const lifetime = await switched(fx);
  const off = await localRun(fx);
  await off.db.batch([
    {
      sql: `INSERT INTO log_owner_suppression(connection_id,stream,pk_hash)
    SELECT connection_id,stream,pk_hash FROM records WHERE connection_id=? AND stream=? AND record_key='local'`,
      params: [lifetime, stream],
    },
  ]);
  expect(await keys(off)).toEqual(["base"]);
});

it("does not select a successor still carrying a legacy fold", async () => {
  const fx = await cutoverFixture();
  const lifetime = await switched(fx);
  const off = await localRun(fx);
  await off.db.batch([
    {
      sql: "UPDATE log_cutovers SET published=0,carry_mark=1 WHERE lifetime=?",
      params: [lifetime],
    },
  ]);
  expect((await read(off)).rows.map((row) => row.id)).not.toContain("local");
});

for (const newer of [false, true])
  it(`resolves an accepted ${newer ? "newer" : "older"} deletion against a local observation`, async () => {
    const fx = await cutoverFixture();
    const lifetime = await switched(fx);
    const peer = await fx.peer({ dbFile: tempDbFile() });
    await peer.sync.apply();
    const off = await fx.writer.restart({ localOnly: true });
    await fx.writer.run("local-change", [{ stream, id: "base", v: 2 }], {
      full: false,
      observedAt: 2000000,
    });
    fx.awaitingFinality.add(2);
    await peer.run("peer-delete", [{ stream, id: "base", remove: true }], {
      full: false,
      observedAt: newer ? 3000000 : 1000000,
    });
    await publishLog(peer.deps, lifetime);
    await off.sync.apply();
    expect(await keys(off)).toEqual(newer ? [] : ["base"]);
  });
