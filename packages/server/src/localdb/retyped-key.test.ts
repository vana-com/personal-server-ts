// A connector that changes a key field from a number to the same digits as text
// (Instagram's like ordinal) keeps writing to the records it already saved.
// Real intake, run end, publish and apply, on several devices of one owner.
import { afterEach, describe, expect, it } from "vitest";
import { applySegmentOperations } from "../../../core/src/localdb/index.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONNECTOR,
  idHash,
  OWNER,
  sName,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const stream = sName(0);
type World = Awaited<ReturnType<typeof world>>;
type Device = Awaited<ReturnType<World["device"]>>;

/** Likes 1, 2 and 3 saved and published with number keys. */
async function numericStore(publishWhileCollecting = false) {
  const w = await world({ streams: 1, publishWhileCollecting });
  const a = await w.device("a");
  await a.run(
    "numeric",
    [1, 2, 3].map((id) => ({ stream, id, v: 1 })),
    { observedAt: 1100 },
  );
  await a.cycle();
  return { w, a };
}
const partial = (observedAt: number) => ({ full: false, observedAt });
const converges = async (w: World, devices: Device[], expected: string[]) => {
  const fresh = await w.device(`fresh-${devices.length}`);
  for (const device of [...devices, fresh]) {
    await device.cycle();
    expect(await device.records()).toEqual(expected);
  }
};
const operations = async (w: World, position: number) =>
  (await w.segments()).get(position)!.operations;

describe("a key field retyped from a number to the same digits as text", () => {
  it.each([false, true])(
    "updates, deletes, keeps and adds records on every device (publish while collecting: %s)",
    async (publishWhileCollecting) => {
      const { w, a } = await numericStore(publishWhileCollecting);
      const reader = await w.device("reader");
      await reader.cycle();

      await a.run(
        "text",
        [
          { stream, id: "1", v: 2 },
          { stream, id: "2", remove: true },
          { stream, id: "3", v: 1 },
          { stream, id: "4", v: 1 },
        ],
        partial(1200),
      );
      const expected = [
        `${stream}/1={"id":1,"v":2}`,
        `${stream}/3={"id":3,"v":1}`,
        `${stream}/4={"id":"4","v":1}`,
      ];
      expect(await a.records()).toEqual(expected);
      await a.cycle();
      const published = await operations(w, 2);
      expect(published).toHaveLength(3);
      expect(published).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ kind: "upsert", pkHash: await idHash(1) }),
          expect.objectContaining({
            kind: "delete",
            pkHash: await idHash(2),
            key: [2],
          }),
          expect.objectContaining({
            kind: "upsert",
            pkHash: await idHash("4"),
          }),
        ]),
      );
      await converges(w, [a, reader], expected);
    },
  );

  it("a device that learned the number keys from the log takes text keys too", async () => {
    const { w, a } = await numericStore();
    const b = await w.device("b");
    await b.cycle();
    await b.run(
      "text",
      [
        { stream, id: "1", v: 2 },
        { stream, id: "2", remove: true },
      ],
      partial(1200),
    );
    await b.cycle();
    await converges(
      w,
      [a, b],
      [`${stream}/1={"id":1,"v":2}`, `${stream}/3={"id":3,"v":1}`],
    );
  });

  it("a deleted record stays deleted when the delete or the stored log is replayed", async () => {
    const { w, a } = await numericStore();
    await a.run("delete", [{ stream, id: "2", remove: true }], partial(1200));
    await a.cycle();
    const expected = [
      `${stream}/1={"id":1,"v":1}`,
      `${stream}/3={"id":3,"v":1}`,
    ];
    await a.run(
      "delete-again",
      [{ stream, id: "2", remove: true }],
      partial(1300),
    );
    await a.cycle();
    await converges(w, [a], expected);

    // The log keeps one identity for the key, so a device that folds it from
    // the start has no second row for the delete to miss.
    const hashes = new Set<string>();
    for (const segment of (await w.segments()).values())
      for (const operation of segment.operations)
        if (operation.kind === "upsert" || operation.kind === "delete")
          hashes.add(operation.pkHash);
    expect(hashes).not.toContain(await idHash("2"));
  });

  it("an older run's text row does not bring a deleted record back", async () => {
    const { w, a } = await numericStore(true);
    const batch = (runId: string, remove: boolean) =>
      a.sync.intake.batch(runId, {
        batch: 0,
        records: [
          {
            stream,
            ...(remove ? { op: "delete" as const } : {}),
            data: { id: "2", v: 9 },
          },
        ],
      });
    const end = (runId: string, remove: boolean) =>
      a.sync.intake.end(
        runId,
        endRequest({
          lastBatch: 0,
          streams: [stream],
          [remove ? "deleted" : "live"]: [stream],
        }),
      );
    await a.begin("older", partial(1200));
    await a.begin("newer", partial(1300));
    await batch("newer", true);
    await end("newer", true);
    await batch("older", false);
    await end("older", false);
    await a.cycle();
    await converges(
      w,
      [a],
      [`${stream}/1={"id":1,"v":1}`, `${stream}/3={"id":3,"v":1}`],
    );
  });

  it("a full text read drops the number-keyed record it no longer lists", async () => {
    const { w, a } = await numericStore();
    await a.run(
      "full",
      [
        { stream, id: "1", v: 1 },
        { stream, id: "3", v: 2 },
      ],
      { observedAt: 1200 },
    );
    await a.cycle();
    await converges(
      w,
      [a],
      [`${stream}/1={"id":1,"v":1}`, `${stream}/3={"id":3,"v":2}`],
    );
  });

  it("acknowledges a replayed batch without writing a second record", async () => {
    const { a } = await numericStore();
    await a.begin("text", partial(1200));
    const batch = {
      batch: 0,
      records: [{ stream, data: { id: "1", v: 2 } }],
    };
    expect((await a.sync.intake.batch("text", batch)).applied).toBe(true);
    expect((await a.sync.intake.batch("text", batch)).applied).toBe(false);
    await a.sync.intake.end(
      "text",
      endRequest({ lastBatch: 0, streams: [stream], live: [stream] }),
    );
    expect(await a.records()).toEqual([
      `${stream}/1={"id":1,"v":2}`,
      `${stream}/2={"id":2,"v":1}`,
      `${stream}/3={"id":3,"v":1}`,
    ]);
  });
});

// A device without this rule, already on the new connector, writes the text
// key beside the number key of the same record.
describe("a log that already holds both identities of one key", () => {
  const removed = async (id: string | number, o: number) => ({
    kind: "delete" as const,
    stream,
    pkHash: await idHash(id),
    key: [id],
    stamp: { o, r: "peer" },
  });
  const afterPeer = async (
    peer: Parameters<typeof applySegmentOperations>[2]["operations"],
  ) => {
    const { w, a } = await numericStore();
    const base = (await w.segments()).get(1)!;
    await applySegmentOperations(a.deps, CONNECTION_ID, {
      ...base,
      position: 2,
      base: 1,
      refs: [],
      operations: peer,
    });
    await a.run("text", [{ stream, id: "2", v: 5 }], partial(1300));
    return (await a.records()).filter((row) => row.startsWith(`${stream}/2=`));
  };

  it("saves the record again when both were deleted", async () => {
    expect(
      await afterPeer([await removed(2, 1150), await removed("2", 1160)]),
    ).toEqual([`${stream}/2={"id":"2","v":5}`]);
  });

  it("keeps the live number when the text was deleted", async () => {
    expect(await afterPeer([await removed("2", 1160)])).toEqual([
      `${stream}/2={"id":2,"v":5}`,
    ]);
  });

  it("keeps the live text when the number was deleted", async () => {
    expect(
      await afterPeer([
        await removed(2, 1150),
        {
          kind: "upsert",
          stream,
          pkHash: await idHash("2"),
          stamp: { o: 1160, r: "peer" },
          firstSeen: 1160,
          value: { id: "2", v: 1 },
        },
      ]),
    ).toEqual([`${stream}/2={"id":"2","v":5}`]);
  });
});

describe("keys that are not the same digits stay refused or separate", () => {
  const intake = async (device: Device, runId: string, ids: unknown[]) => {
    await device.sync.intake.begin(runId, {
      connector: CONNECTOR,
      artifactDigest: CONNECTOR,
      wantFull: false,
      join: true,
      observedAt: 1200,
      owner: { address: OWNER, leaseId: null },
    });
    return device.sync.intake.batch(runId, {
      batch: 0,
      records: ids.map((id) => ({ stream, data: { id } as { id: string } })),
    });
  };

  it("refuses one batch that carries a key in both shapes, and stages nothing", async () => {
    const { a } = await numericStore();
    for (const [runId, ids] of [
      ["number-first", [1, "1"]],
      ["text-first", ["1", 1]],
      ["unsaved", [9, "9"]],
    ] as const)
      await expect(intake(a, runId, [...ids])).rejects.toMatchObject({
        message: "key_type_conflict",
      });
    expect(await a.db.query("SELECT * FROM run_rows")).toEqual([]);
    expect(await a.records()).toHaveLength(3);
  });

  it("refuses true against text, and a number against a stored text key", async () => {
    const w = await world({ streams: 1 });
    const a = await w.device("a");
    await intake(a, "stored", [true, "7"]);
    await a.sync.intake.end(
      "stored",
      endRequest({ lastBatch: 0, streams: [stream], live: [stream] }),
    );
    for (const [runId, id] of [
      ["boolean", "true"],
      ["number", 7],
    ] as const)
      await expect(intake(a, runId, [id])).rejects.toMatchObject({
        message: "key_type_conflict",
      });
  });

  it("keeps 01 apart from 1", async () => {
    const { a } = await numericStore();
    await a.run("padded", [{ stream, id: "01", v: 5 }], partial(1200));
    expect(await a.records()).toEqual([
      `${stream}/01={"id":"01","v":5}`,
      `${stream}/1={"id":1,"v":1}`,
      `${stream}/2={"id":2,"v":1}`,
      `${stream}/3={"id":3,"v":1}`,
    ]);
  });
});
