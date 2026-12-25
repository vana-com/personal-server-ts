import { afterEach, expect, it, vi } from "vitest";
import { publishLog } from "../../../core/src/localdb/log-publish.js";
import { purgeConnection } from "../../../core/src/localdb/purge.js";
import { readEndReceipt } from "../../../core/src/localdb/run-receipts.js";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import { AmbiguousRegistryReplyError } from "../../../core/src/stream-sync/ports.js";
import {
  CONNECTION_ID,
  CONTROL,
  LOG,
  closeWorldDrivers,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

function barrier() {
  let release!: () => void;
  const wait = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { wait, release };
}

const cursorEvidence = (db: SqlDriver) =>
  db.query(
    `SELECT cursor_applied, cursor_unpublished, cursor_seq, cursor_write,
            publish_watermark, last_delete_version
       FROM stream_state WHERE connection_id=? AND stream=?`,
    [CONNECTION_ID, sName(0)],
  );

it.each([1, 2])(
  "holds the connection through registry settlement ahead of a queued purge (%i lost replies)",
  async (lostReplies) => {
    const w = await world({ streams: 1 });
    const a = await w.device("a", { dbFile: tempDbFile() });
    const stream = sName(0);
    await a.run("save", [{ stream, id: "old" }], {
      checkpoints: { [stream]: { page: 42 } },
    });
    const receipt = await readEndReceipt(a.db, "save");
    expect(receipt).not.toBeNull();
    expect((await a.sync.intake.publicationStatus("save")).state).toBe(
      "pending",
    );
    const revalidated = barrier();
    const submit = barrier();
    const sign = a.deps.signer.signAddData;
    const signer = vi
      .spyOn(a.deps.signer, "signAddData")
      .mockImplementation(async (request) => {
        if (request.scope === LOG) {
          revalidated.release();
          await submit.wait;
        }
        return sign(request);
      });
    const order: string[] = [];
    let attempts = 0;
    w.gateway.beforeBatch = async ({ body }) => {
      expect(body.rows.some((row) => row.scope === LOG)).toBe(true);
      expect(await a.records()).toEqual(['s0/old={"id":"old"}']);
      order.push("registry");
      w.gateway.dropNextBatchReply = ++attempts <= lostReplies;
    };
    const publishing = publishLog(a.deps, CONNECTION_ID);
    let purge: Promise<void> | undefined;
    let beforePurge: unknown;
    let purgeEntered = false;
    try {
      await Promise.race([
        revalidated.wait,
        publishing.then(() => {
          throw new Error(
            "Publication settled before the revalidation barrier",
          );
        }),
      ]);
      purge = a.deps.queue.run(CONNECTION_ID, "purge", async () => {
        purgeEntered = true;
        beforePurge = {
          cursor: await cursorEvidence(a.db),
          status: await a.sync.intake.publicationStatus("save"),
        };
        // Model adopting a confirmed control tombstone, retaining log history.
        await w.tombstone(CONTROL);
        await purgeConnection(
          { ...a.deps, queue: { run: (_id, _kind, work) => work() } },
          CONNECTION_ID,
          { controlVersion: 2 },
        );
        order.push("purge");
      });
      await new Promise<void>(setImmediate);
      expect(purgeEntered).toBe(false);
      submit.release();
      if (lostReplies === 1) {
        await expect(publishing).resolves.toBeDefined();
      } else {
        await expect(publishing).rejects.toBeInstanceOf(
          AmbiguousRegistryReplyError,
        );
      }
      await purge;
    } finally {
      submit.release();
      await Promise.allSettled([publishing, purge]);
      signer.mockRestore();
      w.gateway.beforeBatch = undefined;
    }
    expect(order).toEqual(["registry", "registry", "purge"]);
    expect(w.gateway.rowsOf(LOG)).toBe(1);

    expect(w.gateway.rowsOf(CONTROL)).toBe(2);
    expect(await a.records()).toEqual([]);
    const cursor = await cursorEvidence(a.db);
    const status = await a.sync.intake.publicationStatus("save");
    if (lostReplies === 2) {
      const registryCalls = w.gateway.calls.length;
      await publishLog(a.deps, CONNECTION_ID);
      expect(w.gateway.calls.slice(registryCalls)).toContainEqual({
        kind: "read",
        scope: LOG,
      });
      expect(await a.records()).toEqual([]);
    }
    const recovered = await a.restart();
    await recovered.sync.cycle();
    expect(w.gateway.rowsOf(LOG)).toBe(1);
    expect(await recovered.db.query("SELECT record_key FROM records")).toEqual(
      [],
    );
    expect(await cursorEvidence(recovered.db)).toEqual(cursor);
    expect(await readEndReceipt(recovered.db, "save")).toEqual(receipt);
    expect(await recovered.sync.intake.publicationStatus("save")).toEqual(
      status,
    );
    expect({ beforePurge, cursor, receipt, status, order }).toMatchSnapshot();
  },
);
