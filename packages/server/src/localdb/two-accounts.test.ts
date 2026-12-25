// One source, two signed-in accounts. A whole read of one account says nothing
// about the other's records, so it must not remove them: not here, and not on
// the person's other devices.
import { createHmac } from "node:crypto";
import { afterEach, expect, it, vi } from "vitest";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  withdrawRunRows,
  withOrigin,
} from "../../../core/src/localdb/merge.js";
import type { SqlDriver } from "../../../core/src/localdb/index.js";
import {
  closeWorldDrivers,
  CONNECTOR,
  OWNER,
  sName,
  world as logWorld,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

const S0 = sName(0);
const A = { kind: "email", id: "first-person@example.test" };
const B = { kind: "email", id: "second-person@example.test" };

type World = Awaited<ReturnType<typeof logWorld>>;
type Device = Awaited<ReturnType<World["device"]>>;

/** One owner's two devices, with a hash that tells accounts apart. */
async function devices(options: { publishWhileCollecting?: boolean } = {}) {
  const w = await logWorld({
    streams: 1,
    namespaceHmac: async (message) =>
      new Uint8Array(createHmac("sha256", "key").update(message).digest()),
    ...options,
  });
  return { a: await w.device("a"), b: await w.device("b") };
}

const listed = (...ids: string[]) => ids.map((id) => ({ stream: S0, id }));

const held = async (device: Device) =>
  (
    await device.db.query<{ record_key: string }>(
      "SELECT record_key FROM records ORDER BY record_key",
    )
  ).map((row) => row.record_key);

/** Runs reach the other device, and both then hold `ids`. */
async function bothHold(from: Device, to: Device, ids: string[]) {
  await from.cycle();
  await to.cycle();
  expect(await held(from)).toEqual(ids);
  expect(await held(to)).toEqual(ids);
}

it.each([false, true])(
  "keeps each account's records and still removes its own deleted ones (publishing while it collects: %s)",
  async (publishWhileCollecting) => {
    const { a, b } = await devices({ publishWhileCollecting });
    await a.run("r1", listed("a1", "a2"), { account: A });
    await bothHold(a, b, ["a1", "a2"]);
    await a.run("r2", listed("b1", "b2"), { account: B });
    await bothHold(a, b, ["a1", "a2", "b1", "b2"]);
    // The second account again: its own deleted record goes, the first's stay.
    await a.run("r3", listed("b1"), { account: B });
    await bothHold(a, b, ["a1", "a2", "b1"]);
    await a.run("r4", listed("a1"), { account: A });
    await bothHold(a, b, ["a1", "b1"]);
  },
);

it("keeps both accounts when they sync before either is published", async () => {
  const { a, b } = await devices();
  await a.run("r1", listed("a1"), { account: A });
  await a.run("r2", listed("b1"), { account: B });
  await bothHold(a, b, ["a1", "b1"]);
});

it("removes nothing when either run does not say which account it read", async () => {
  const { a, b } = await devices();
  await a.run("r1", listed("x1", "x2"), { account: null });
  await a.cycle();
  await a.run("r2", listed("a1", "a2"), { account: A });
  await bothHold(a, b, ["a1", "a2", "x1", "x2"]);
  await a.run("r3", listed("b1"), { account: null });
  await bothHold(a, b, ["a1", "a2", "b1", "x1", "x2"]);
});

it.each([false, true])(
  "keeps a record both accounts hold when one of them loses it (publishing while it collects: %s)",
  async (publishWhileCollecting) => {
    const { a, b } = await devices({ publishWhileCollecting });
    await a.run("r1", listed("a1", "both"), { account: A });
    await a.cycle();
    await a.run("r2", listed("b1", "both"), { account: B });
    await a.cycle();
    await a.run("r3", listed("a1"), { account: A });
    await bothHold(a, b, ["a1", "b1", "both"]);
    await a.run("r4", listed("b1"), { account: B });
    await bothHold(a, b, ["a1", "b1", "both"]);
  },
);

it("does not say whose a row is once its run is withdrawn", async () => {
  const { a } = await devices();
  await a.run("r1", listed("a1"), { account: A });
  const [run] = await a.db.query<{ connection_id: string; o: number }>(
    "SELECT connection_id, o FROM runs WHERE run_id = 'r1'",
  );
  const marks = () => a.db.query("SELECT seen_account FROM records");
  expect(await marks()).not.toEqual([{ seen_account: null }]);
  await a.db.batch(
    withOrigin("purge", withdrawRunRows(run!.connection_id, S0, run!.o, "r1")),
  );
  // The row is still shown, and no whole read may drop it as that account's.
  expect(await marks()).toEqual([{ seen_account: null }]);
});

it("keeps the first account's records that came from another device", async () => {
  const { a, b } = await devices();
  await a.run("r1", listed("a1", "a2"), { account: A });
  await bothHold(a, b, ["a1", "a2"]);
  await b.run("r2", listed("b1", "b2"), { account: B });
  await bothHold(b, a, ["a1", "a2", "b1", "b2"]);
  await b.run("r3", listed("b1"), { account: B });
  await bothHold(b, a, ["a1", "a2", "b1"]);
});

it("keeps records stored before accounts were told apart", async () => {
  const { a, b } = await devices();
  await a.run("r1", listed("old1", "old2"), { account: A });
  await a.cycle();
  // As the upgrade leaves them: whose they are is not known.
  await a.db.batch([
    { sql: "UPDATE records SET seen_account = NULL" },
    { sql: "UPDATE runs SET account = NULL" },
  ]);
  await a.run("r2", listed("b1"), { account: B });
  await bothHold(a, b, ["b1", "old1", "old2"]);
});

it("tells accounts apart that are named only as the run ends", async () => {
  const { a, b } = await devices();
  await a.run("r1", listed("a1", "a2"), { account: null, endAccount: A });
  await a.cycle();
  await a.run("r2", listed("b1"), { account: null, endAccount: B });
  await bothHold(a, b, ["a1", "a2", "b1"]);
  await a.run("r3", listed("a1"), { account: null, endAccount: A });
  await bothHold(a, b, ["a1", "b1"]);
});

it("removes nothing when a run's start and end name different accounts", async () => {
  const { a, b } = await devices();
  await a.run("r1", listed("a1", "a2"), { account: A });
  await a.cycle();
  await a.run("r2", listed("b1"), { account: A, endAccount: B });
  await bothHold(a, b, ["a1", "a2", "b1"]);
  await a.run("r3", listed("b2"), { account: B, endAccount: A });
  await bothHold(a, b, ["a1", "a2", "b1", "b2"]);
});

it("does not take a run that was refused as proof of whose a record is", async () => {
  const { a, b } = await devices();
  await b.run("r1", listed("x1", "x2"), { account: null, version: "1.0.0" });
  await b.cycle();
  await a.cycle();
  await a.run("r2", listed("x1", "x2"), { account: A, version: "1.0.0" });
  // Another device publishes under a newer connector first: r2 is refused.
  await b.run("r3", listed("x1", "x2"), { account: null, version: "2.0.0" });
  await b.cycle();
  await a.cycle();
  await a.run("r4", listed("x1"), { account: A, version: "2.0.0" });
  await bothHold(a, b, ["x1", "x2"]);
});

it("reads whole for an account whose position it does not hold", async () => {
  const { a } = await devices();
  const next = (runId: string, account: typeof A) =>
    a.begin(runId, { full: false, account });
  await a.run("r1", listed("a1"), {
    account: A,
    checkpoints: { [S0]: "from-a" },
  });
  await a.cycle();
  expect((await next("r2", A)).start.state).toEqual({ [S0]: "from-a" });
  await a.sync.intake.abort("r2", "cancelled");
  expect((await next("r3", B)).start.state ?? {}).toEqual({});
});

it("gives each of two accounts a whole read when they are named only at the end", async () => {
  const { a, b } = await devices();
  // No run here asks for a whole read: each gets one only by having no position.
  const sync = async (runId: string, ids: string[], account: typeof A) => {
    const begun = await a.run(runId, listed(...ids), {
      full: false,
      account: null,
      endAccount: account,
      checkpoints: { [S0]: `position-${runId}` },
    });
    await a.cycle();
    return begun.start.state ?? {};
  };
  await sync("r1", ["a1"], A);
  // The second account starts from the first's position, so it can miss records.
  expect(await sync("r2", ["b2"], B)).toEqual({ [S0]: "position-r1" });
  expect(await sync("r3", ["a1"], A)).toEqual({});
  // It is read whole on its next turn, and gets what it missed.
  expect(await sync("r4", ["b1", "b2"], B)).toEqual({});
  await bothHold(a, b, ["a1", "b1", "b2"]);
  // From then on the position is its own and it no longer reads whole.
  expect(await sync("r5", [], B)).toEqual({ [S0]: "position-r4" });
  await bothHold(a, b, ["a1", "b1", "b2"]);
});

/** Every value in every table, as text. */
async function everything(db: SqlDriver): Promise<string> {
  const tables = await db.query<{ name: string }>(
    "SELECT name FROM sqlite_master WHERE type = 'table'",
  );
  const text: string[] = [];
  for (const { name } of tables)
    for (const row of await db.query<Record<string, unknown>>(
      `SELECT * FROM "${name}"`,
    ))
      for (const value of Object.values(row))
        text.push(
          value instanceof Uint8Array
            ? Buffer.from(value).toString("latin1")
            : String(value),
        );
  return text.join("\n");
}

it("stores and logs only a hash of the account, and takes a repeated end", async () => {
  const { a } = await devices();
  const info = vi.spyOn(a.deps.logger, "info");
  const warn = vi.spyOn(a.deps.logger, "warn");
  const begin = (runId: string, selectedStreams?: string[]) =>
    a.sync.intake.begin(runId, {
      connector: CONNECTOR,
      artifactDigest: CONNECTOR,
      wantFull: true,
      join: true,
      ...(selectedStreams && { selectedStreams }),
      source_account: A,
      owner: { address: OWNER, leaseId: null },
    });
  const absent = async () => {
    const stored = await everything(a.db);
    expect(stored).toContain("source_account");
    expect(stored).not.toContain(A.id);
    expect(JSON.stringify([info.mock.calls, warn.mock.calls])).not.toContain(
      A.id,
    );
  };
  const ends = {
    observed: {
      ...endRequest({ lastBatch: 0, live: [S0], provenFullStreams: [S0] }),
      source_account: A,
    },
    evidence: {
      wireDialect: "connector-end-evidence/1" as const,
      source_account: A,
      lastBatch: 0,
      selectedStreams: [S0],
      done: { status: "succeeded" as const },
      errors: [],
      checkpoints: {},
      preflightExcludedStreams: [],
      detailCoverage: {},
      invalidDetailCoverageStreams: [],
      wholeStreamEvidence: [],
    },
  };
  for (const [runId, end] of Object.entries(ends)) {
    // Only the evidence form of the end goes with chosen streams.
    const chosen = runId === "evidence" ? [S0] : undefined;
    const begun = await begin(runId, chosen);
    // The same begin again is the same run.
    expect(begun).toMatchObject(await begin(runId, chosen));
    await a.sync.intake.batch(runId, {
      batch: 0,
      records: [{ stream: S0, data: { id: "a1" } }],
    });
    await absent();
    const ended = await a.sync.intake.end(runId, end);
    expect(await a.sync.intake.end(runId, end)).toEqual(ended);
    await absent();
    await a.cycle();
    await absent();
  }
});
