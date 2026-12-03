import { afterEach, expect, it, vi } from "vitest";
import { applyConnection } from "../../../core/src/localdb/apply.js";
import { createSaveWorkAdmission } from "../../../core/src/localdb/save-work-admission.js";
import { endRequest } from "../../../core/src/test-utils/run-end.js";
import {
  CONNECTION_ID,
  closeWorldDrivers,
  sName,
  tempDbFile,
  world,
} from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

function barrier() {
  let release!: () => void;
  const reached = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { reached, release };
}

it("lets the apply already holding the connection finish ahead of END while unrelated work waits", async () => {
  const w = await world({ streams: 1 });
  const source = await w.device("source");
  const admission = createSaveWorkAdmission();
  const fetching = barrier();
  const applyReply = barrier();
  const receipt = barrier();
  let pauseApply = false;
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
    async beforeGet() {
      if (!pauseApply) return;
      fetching.release();
      await applyReply.reached;
    },
  });
  const stream = sName(0);
  await source.run("first", [{ stream, id: "first" }]);
  await source.cycle();
  await phone.cycle();
  await phone.begin("phone-save", { full: false });
  await phone.sync.intake.batch("phone-save", {
    batch: 0,
    records: [{ stream, data: { id: "phone" } }],
  });
  await source.run("second", [{ stream, id: "second" }], { full: false });
  await source.cycle();

  pauseApply = true;
  const applying = applyConnection(phone.deps, CONNECTION_ID);
  const events: string[] = [];
  const incoming = applying.then((result) => {
    events.push("apply");
    return result;
  });
  let saving: Promise<unknown> | undefined;
  let pending: Promise<boolean> | undefined;
  try {
    await Promise.race([
      fetching.reached,
      incoming.then(() => {
        throw new Error(
          "Apply released the connection before the fetch barrier",
        );
      }),
    ]);
    saving = admission.foreground(
      async () => {
        const answer = await phone.sync.intake.end(
          "phone-save",
          endRequest({
            lastBatch: 0,
            live: [stream],
          }),
        );
        events.push("end");
        await receipt.reached;
        return answer;
      },
      { maxHoldMs: 10_000 },
    );
    const queries = vi.spyOn(phone.db, "query");
    try {
      pending = phone.sync.hasPendingPublication();
      expect(queries).not.toHaveBeenCalled();
    } finally {
      queries.mockRestore();
    }
    applyReply.release();
    await expect(incoming).resolves.toMatchObject({ kind: "applied" });
    receipt.release();
    await expect(saving).resolves.toMatchObject({ outcome: "succeeded" });
    await expect(pending).resolves.toBe(true);
    expect(events).toEqual(["apply", "end"]);
    expect(await phone.records()).toEqual([
      's0/first={"id":"first"}',
      's0/phone={"id":"phone"}',
      's0/second={"id":"second"}',
    ]);
  } finally {
    applyReply.release();
    receipt.release();
    await Promise.allSettled([incoming, saving, pending]);
    admission.close();
  }
});

it("an admitted publication and its run-scoped follower settle inside the save hold", async () => {
  const w = await world({ streams: 1 });
  const admission = createSaveWorkAdmission();
  const phone = await w.device("phone", {
    dbFile: tempDbFile(),
    saveWorkAdmission: admission,
  });
  await phone.run("save", [{ stream: sName(0), id: "new" }]);
  const submitted = barrier();
  const registryReply = barrier();
  w.gateway.beforeBatch = async () => {
    submitted.release();
    await registryReply.reached;
  };

  const existing = phone.sync.publish();
  let following: Promise<unknown> | undefined;
  let runScoped: Promise<unknown> | undefined;
  try {
    await Promise.race([
      submitted.reached,
      existing.then(() => {
        throw new Error("Publication settled before the registry barrier");
      }),
    ]);
    following = phone.sync.intake.prioritizeSave!(
      async () => {
        const queries = vi.spyOn(phone.db, "query");
        try {
          runScoped = phone.sync.publishRun("save");
          expect(queries).toHaveBeenCalled();
        } finally {
          queries.mockRestore();
        }
        registryReply.release();
        await runScoped;
        return phone.sync.intake.publicationStatus("save");
      },
      { maxHoldMs: 10_000 },
    );
    await expect(following).resolves.toMatchObject({ state: "published" });
    await expect(existing).resolves.toMatchObject({
      connections: [{ connectionId: CONNECTION_ID, error: null }],
    });
    expect(w.gateway.batches()).toHaveLength(1);
  } finally {
    registryReply.release();
    await Promise.allSettled([existing, following, runScoped]);
    admission.close();
  }
});
