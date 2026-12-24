// Residuals of the independent review of the switch and its recovery: a 413
// must not park a request forever, a successor lookup outage must not break a
// connection that already switched, and a fetch by file id must keep working
// while a successor is staged.
import { afterEach, expect, it } from "vitest";
import { readAttempt } from "../../../core/src/localdb/log-attempt.js";
import { discoverReplicationSuccessor } from "../../../core/src/localdb/log-cutover.js";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import {
  closeWorldDrivers,
  CONTROL,
  tempDbFile,
} from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";
import { findLocalFileStream } from "./local-file-stream.js";

afterEach(closeWorldDrivers);

type Fixture = Awaited<ReturnType<typeof cutoverFixture>>;

async function seeded(fx: Fixture) {
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  await fx.writer.sync.apply();
  return seed.lifetime;
}

it("drops an append the Gateway refuses as too large and sends it again once it fits", async () => {
  const fx = await cutoverFixture();
  const lifetime = await seeded(fx);
  await fx.writer.run("pending", [{ stream: "s0", id: "kept" }], {
    full: false,
  });
  fx.tooLarge.add(2);
  await expect(publishLog(fx.writer.deps, lifetime)).rejects.toMatchObject({
    code: "request-too-large",
  });
  // Not parked: the next pass replans from local state, so a raised limit heals.
  expect(await readAttempt(fx.writer.db, lifetime)).toBeNull();
  await publishLog(fx.writer.deps, lifetime);
  expect(fx.sends.at(-1)?.position).toBe(2);
  const peer = await fx.peer({ dbFile: tempDbFile() });
  await peer.sync.apply();
  expect(
    (
      await peer.db.query<{ record_key: string }>(
        "SELECT record_key FROM log_final_records WHERE connection_id=? ORDER BY record_key",
        [lifetime],
      )
    ).map((row) => row.record_key),
  ).toEqual(["base", "kept"]);
});

it("drops a seed the Gateway refuses as too large and plans a fresh one next time", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  fx.tooLarge.add(1);
  await expect(
    fx.writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).resolves.toEqual({ kind: "refused", code: "gateway-refused" });
  expect(await readAttempt(fx.writer.db, CONTROL)).toBeNull();
  await expect(
    fx.writer.sync.seedReplicationLifetime({ connectionId: CONTROL }),
  ).resolves.toMatchObject({ kind: "activated" });
});

it("sends a request whose size does not depend on how many records the append carries", async () => {
  const fx = await cutoverFixture();
  const lifetime = await seeded(fx);
  await fx.writer.run("one", [{ stream: "s0", id: "k-one" }], { full: false });
  await publishLog(fx.writer.deps, lifetime);
  const small = JSON.stringify(fx.sends.at(-1)!.request).length;
  await fx.writer.run(
    "many",
    Array.from({ length: 200 }, (_, i) => ({ stream: "s0", id: `k${i}` })),
    { full: false },
  );
  await publishLog(fx.writer.deps, lifetime);
  const large = JSON.stringify(fx.sends.at(-1)!.request).length;
  // The segment goes to storage; the Gateway's request names it. A 413 cannot
  // be cured by splitting the records of an append across smaller requests.
  expect(large).toBeLessThan(small * 1.25);
});

it("answers a successor lookup outage on a staged connection with the successor it holds", async () => {
  const fx = await cutoverFixture();
  const lifetime = await seeded(fx);
  fx.outage.down = true;
  await expect(
    discoverReplicationSuccessor(fx.writer.deps, CONTROL, "pdpp.fixture~other"),
  ).resolves.toBe(lifetime);
});

it("finds the stream of a head file fetched by id while the successor is staged", async () => {
  const fx = await cutoverFixture();
  await fx.writer.run("seed", [{ stream: "s0", id: "base" }]);
  await fx.writer.cycle();
  await fx.writer.db.batch([
    {
      sql: "UPDATE stream_state SET head_blob='file-1' WHERE connection_id=? AND stream='s0'",
      params: [CONTROL],
    },
  ]);
  expect(await findLocalFileStream(fx.writer.db, "file-1")).toMatchObject({
    connection_id: CONTROL,
  });
  const seed = await fx.writer.sync.seedReplicationLifetime({
    connectionId: CONTROL,
  });
  if (seed.kind !== "activated") throw new Error("Cutover failed");
  expect(
    await fx.writer.db.query(
      "SELECT published FROM log_cutovers WHERE legacy_id=?",
      [CONTROL],
    ),
  ).toEqual([{ published: 0 }]);
  expect(await findLocalFileStream(fx.writer.db, "file-1")).toMatchObject({
    connection_id: CONTROL,
  });
});
