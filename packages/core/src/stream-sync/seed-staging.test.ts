import { expect, it } from "vitest";
import { createSeedStaging, SeedUploadError } from "./seed-staging.js";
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

const seedBody = async function* (records: number) {
  yield new TextEncoder().encode(
    `${JSON.stringify({ primaryKey: ["id"], profile: { key: null, version: "1" }, records })}\n{"id":"a"}\n`,
  );
};

function seedUploadFixture({
  failRemove = false,
  losePointerAck = false,
} = {}) {
  const stored = new Map<string, Uint8Array>();
  const removed: string[] = [];
  const files = {
    async read(path) {
      return stored.get(path) ?? null;
    },
    async appendMany(entries) {
      for (const { path, bytes } of entries) stored.set(path, bytes);
    },
    async sync() {},
    async write(path, bytes) {
      stored.set(path, bytes);
      if (losePointerAck) throw new Error("pointer acknowledgement lost");
    },
    async remove(path) {
      removed.push(path);
      if (failRemove) throw new Error("private cleanup path and record detail");
    },
  } satisfies Pick<
    StreamSyncFiles,
    "read" | "appendMany" | "sync" | "write" | "remove"
  >;
  return {
    staging: createSeedStaging(files as StreamSyncFiles),
    removed,
    stored,
  };
}

it("preserves the count mismatch and attaches only a safe cleanup note", async () => {
  const { staging, removed } = seedUploadFixture({ failRemove: true });
  const error = await staging
    .stage("gmail", "messages", seedBody(2))
    .catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(SeedUploadError);
  expect(error).toMatchObject({
    errorCode: "SEED_COUNT_MISMATCH",
    message: "expected 2 record lines, got 1",
    cleanupNote: "temporary upload cleanup also failed",
  });
  expect(JSON.stringify(error)).not.toContain("private cleanup path");
  expect(removed).toHaveLength(1);
});

it("does not add a note after successful cleanup", async () => {
  const { staging, removed } = seedUploadFixture();
  const error = await staging
    .stage("gmail", "messages", seedBody(2))
    .catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(SeedUploadError);
  expect(error).toMatchObject({
    errorCode: "SEED_COUNT_MISMATCH",
    message: "expected 2 record lines, got 1",
  });
  expect(error).not.toHaveProperty("cleanupNote");
  expect(removed).toHaveLength(1);
});

it("keeps rows when a committed pointer acknowledgement is lost", async () => {
  const { staging, removed, stored } = seedUploadFixture({
    failRemove: true,
    losePointerAck: true,
  });
  const seed = await staging.stage("gmail", "messages", seedBody(1));
  const pointer = [...stored].find(([path]) => path.startsWith("staged/"))?.[1];
  expect(pointer).toBeDefined();
  expect(seed).toEqual(JSON.parse(new TextDecoder().decode(pointer)));
  expect(stored.has(`uploads/${seed.upload}/rows.ndjson`)).toBe(true);
  expect(removed).toEqual([]);
});
