import { afterEach, expect, it } from "vitest";
import {
  closeWorldDrivers,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";
import { discoverReplicationSuccessor } from "../../../core/src/localdb/log-cutover.js";
import { installReadSuccessor } from "../../../core/src/localdb/log-cutover-install.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";

afterEach(closeWorldDrivers);

async function movedSource() {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "one" }]);
  await fx.writer.cycle();
  const result = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (result.kind !== "activated") throw new Error("Cutover did not activate");
  const successor = await fx.writer.deps.cutover!.reads.successor(CONTROL);
  if (!successor) throw new Error("Verified successor not found in fixture");
  return { fx, successor };
}

async function installed(db: SqlDriver) {
  return {
    version: await db.query("PRAGMA user_version"),
    connections: await db.query(
      "SELECT * FROM connections ORDER BY connection_id",
    ),
    cutovers: await db.query("SELECT * FROM log_cutovers ORDER BY legacy_id"),
    suppressions: await db.query(
      "SELECT * FROM log_owner_suppression ORDER BY connection_id,stream,pk_hash",
    ),
  };
}

it("installs the same successor in an empty read cache as a clean device", async () => {
  const { fx, successor } = await movedSource();
  const reader = await fx.w.device("reader", { localOnly: true });
  const device = await fx.peer({ dbFile: tempDbFile(), localOnly: true });
  expect(await reader.db.query("SELECT 1 FROM connections")).toEqual([]);
  expect(await device.db.query("SELECT 1 FROM connections")).toEqual([]);
  await installReadSuccessor(reader.db, CONTROL, successor);
  expect(await discoverReplicationSuccessor(device.deps, CONTROL)).toBe(
    successor.lifetime,
  );
  expect(await installed(reader.db)).toEqual(await installed(device.db));
  expect(
    await reader.db.query(
      "SELECT lifetime,published FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ lifetime: successor.lifetime, published: 0 }]);
});

it("refuses a different successor binding before changing the cache", async () => {
  const { fx, successor } = await movedSource();
  const reader = await fx.w.device("reader", { localOnly: true });
  const before = await installed(reader.db);
  await expect(
    installReadSuccessor(reader.db, successor.lifetime, successor),
  ).rejects.toThrow("Invalid successor binding");
  expect(await installed(reader.db)).toEqual(before);
});

it("refuses to install over a retained local attempt", async () => {
  const { fx, successor } = await movedSource();
  const reader = await fx.w.device("reader", { localOnly: true });
  await reader.db.batch([
    {
      sql: "INSERT INTO log_attempts(connection_id,attempt) VALUES (?,?)",
      params: [CONTROL, "{}"],
    },
  ]);
  const before = await installed(reader.db);
  const attempts = await reader.db.query("SELECT * FROM log_attempts");
  await expect(
    installReadSuccessor(reader.db, CONTROL, successor),
  ).rejects.toThrow("Local publication attempt is pending");
  expect(await installed(reader.db)).toEqual(before);
  expect(await reader.db.query("SELECT * FROM log_attempts")).toEqual(attempts);
});
