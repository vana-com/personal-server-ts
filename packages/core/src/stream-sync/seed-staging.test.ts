import { expect, it } from "vitest";
import { createSeedStaging } from "./seed-staging.js";
import type { StreamSyncFiles } from "./ports.js";

it("asks again for the install id after a failed first attempt, and keeps one id", async () => {
  const stored = new Map<string, Uint8Array>();
  let failNext = true;
  let writes = 0;
  const files = {
    async read(path) {
      return stored.get(path) ?? null;
    },
    async write(path, bytes) {
      writes++;
      if (failNext) {
        failNext = false;
        throw new Error("disk busy");
      }
      stored.set(path, bytes);
    },
  } as StreamSyncFiles;
  const staging = createSeedStaging(files);
  await expect(staging.installId()).rejects.toThrow("disk busy");
  const id = await staging.installId();
  expect(id).toMatch(/^[0-9a-f]{32}$/);
  expect(await staging.installId()).toBe(id);
  expect(writes).toBe(2);
});

it("shares one in-flight install id read between concurrent callers", async () => {
  let writes = 0;
  const stored = new Map<string, Uint8Array>();
  const files = {
    async read(path) {
      return stored.get(path) ?? null;
    },
    async write(path, bytes) {
      writes++;
      await Promise.resolve();
      stored.set(path, bytes);
    },
  } as StreamSyncFiles;
  const staging = createSeedStaging(files);
  const ids = await Promise.all([staging.installId(), staging.installId()]);
  expect(ids[0]).toBe(ids[1]);
  expect(writes).toBe(1);
});
