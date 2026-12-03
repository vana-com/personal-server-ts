import { expect, it } from "vitest";
import { submitBatch, type SqlDriver, type SqlValue } from "./driver.js";
import { createSaveWorkAdmission } from "./save-work-admission.js";
import { createViewChanges, type ViewChange } from "./view-changes.js";

function barrier() {
  let release!: () => void;
  const reached = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { reached, release };
}

function counterDriver(
  beforeReturn: (read: number) => Promise<void>,
  host: SqlDriver["info"]["host"] = "phone",
) {
  const versions = new Map<string, number>();
  let reads = 0;
  const driver: SqlDriver = {
    info: { sqliteVersion: "3.22.0", host, persistent: true },
    async query<R extends Record<string, SqlValue>>() {
      const snapshot = [...versions].map(([id, v]) => ({ id, v }));
      await beforeReturn(++reads);
      return snapshot as unknown as R[];
    },
    async batch(statements) {
      for (const statement of statements) {
        if (!statement.sql.startsWith("UPDATE connections")) continue;
        const id = String(statement.params?.[0]);
        versions.set(id, (versions.get(id) ?? 0) + 1);
      }
      return { changes: statements.map(() => 1) };
    },
    async close() {},
  };
  return { driver, reads: () => reads };
}

const moveView = (writer: SqlDriver, id: string) =>
  writer.batch([
    {
      sql: "UPDATE connections SET control_state='active' WHERE connection_id=?",
      params: [id],
    },
  ]);

it("publishes one trailing view change when another commit lands during the read", async () => {
  const firstSnapshot = barrier();
  const letFirstReplyReturn = barrier();
  const { driver, reads } = counterDriver(async (read) => {
    if (read === 2) {
      firstSnapshot.release();
      await letFirstReplyReturn.reached;
    }
  });
  const recorder = createViewChanges();
  const updates: ViewChange[] = [];
  const unlisten = recorder.subscribe((update) => updates.push(update));
  const writer = recorder.attach(driver, { warn() {} });
  try {
    await recorder.settled();
    await moveView(writer, "a");
    await firstSnapshot.reached;
    await moveView(writer, "b");
    letFirstReplyReturn.release();
    await recorder.settled();

    expect(updates).toEqual([{ connectionIds: ["a", "b"] }]);
    expect(reads()).toBe(3);
  } finally {
    unlisten();
    letFirstReplyReturn.release();
    await writer.close();
  }
});

it.each(["node", "web"] as const)(
  "delivers a valid %s view change while maintenance writes continue",
  async (host) => {
    const firstSnapshot = barrier();
    const letFirstReplyReturn = barrier();
    const trailingSnapshot = barrier();
    const letTrailingReplyReturn = barrier();
    const { driver } = counterDriver(async (read) => {
      if (read === 2) {
        firstSnapshot.release();
        await letFirstReplyReturn.reached;
      }
      if (read === 3) {
        trailingSnapshot.release();
        await letTrailingReplyReturn.reached;
      }
    }, host);
    const recorder = createViewChanges(createSaveWorkAdmission());
    const updates: ViewChange[] = [];
    const unlisten = recorder.subscribe((update) => updates.push(update));
    const writer = recorder.attach(driver, { warn() {} });
    try {
      await moveView(writer, "a");
      await firstSnapshot.reached;
      await writer.batch([{ sql: "UPDATE maintenance SET checkpoint=1" }]);
      letFirstReplyReturn.release();
      await trailingSnapshot.reached;
      expect(updates).toEqual([{ connectionIds: ["a"] }]);
    } finally {
      unlisten();
      letFirstReplyReturn.release();
      letTrailingReplyReturn.release();
      await writer.close();
    }
  },
);

it("holds one view invalidation through the save receipt and reads the latest committed revisions", async () => {
  const { driver, reads } = counterDriver(async () => {});
  const admission = createSaveWorkAdmission();
  const recorder = createViewChanges(admission);
  const updates: ViewChange[] = [];
  const unlisten = recorder.subscribe((update) => updates.push(update));
  const writer = recorder.attach(driver, { warn() {} });
  try {
    await recorder.settled();
    await admission.foreground(
      async () => {
        await moveView(writer, "a");
        await moveView(writer, "b");
        expect(reads()).toBe(1);
        expect(updates).toEqual([]);
      },
      { maxHoldMs: 10_000 },
    );

    await recorder.settled();
    expect(reads()).toBe(2);
    expect(updates).toEqual([{ connectionIds: ["a", "b"] }]);
  } finally {
    unlisten();
    admission.close();
    await writer.close();
  }
});

it("checks a guarded write after the view baseline has settled", async () => {
  const baseline = barrier();
  const { driver } = counterDriver(() => baseline.reached);
  const recorder = createViewChanges();
  const writer = recorder.attach(driver, { warn() {} });
  let superseded = false;
  const write = submitBatch(
    writer,
    [
      {
        sql: "UPDATE connections SET control_state='active' WHERE connection_id=?",
        params: ["a"],
      },
    ],
    () => {
      if (superseded) throw new Error("observation superseded");
    },
  );
  try {
    superseded = true;
    baseline.release();
    await expect(write).rejects.toThrow("observation superseded");
    await expect(
      driver.query("SELECT connection_id, version FROM view_versions"),
    ).resolves.toEqual([]);
  } finally {
    baseline.release();
    await writer.close();
  }
});
