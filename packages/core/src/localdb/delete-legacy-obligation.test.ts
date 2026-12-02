import { afterEach, describe, expect, it, vi } from "vitest";
import {
  closeWorldDrivers,
  tempDbFile,
  world,
  CONNECTOR,
  OWNER,
} from "../../../server/src/localdb/log-world.test-utils.js";
import { openBetterSqlite3 } from "../../../server/src/localdb/better-sqlite3-driver.js";

afterEach(closeWorldDrivers);

describe("zero-pin connector delete cleanup obligation", () => {
  it("resumes legacy cleanup after a crash between persisting and completing it", async () => {
    const dbFile = tempDbFile();
    let cleanupCalls = 0;
    const leftovers = new Set(["meta.profile"]);
    const cleanup = async () => {
      cleanupCalls += 1;
      if (cleanupCalls === 1) throw new Error("simulated crash before cleanup");
      leftovers.clear();
    };
    const w = await world({
      streams: 1,
      database: () => openBetterSqlite3(dbFile),
    });
    const first = await w.device("first", { eraseLegacy: cleanup, dbFile });
    await first.begin("unpublished", { connect: true });

    await expect(
      first.sync.deleter.requestConnectionDelete(CONNECTOR),
    ).resolves.toMatchObject({ fenced: true });
    await vi.waitFor(() => expect(cleanupCalls).toBe(1));
    await first.sync.close();

    const restarted = await first.restart();
    await restarted.sync.deleter.resumeDeletes();
    await vi.waitFor(() => expect(cleanupCalls).toBe(2));
    expect(leftovers).toEqual(new Set());
    await vi.waitFor(async () => {
      const [intent] = await restarted.db.query(
        "SELECT 1 FROM delete_intents WHERE connector=?",
        [CONNECTOR],
      );
      expect(intent).toBeUndefined();
    });
    await expect(
      restarted.sync.intake.begin("reconnect-after-cleanup", {
        connector: CONNECTOR,
        artifactDigest: CONNECTOR,
        wantFull: true,
        connect: true,
        owner: { address: OWNER, leaseId: null },
      }),
    ).resolves.toBeDefined();
  });
});
