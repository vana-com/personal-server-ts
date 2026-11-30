import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type * as FsPromises from "node:fs/promises";
import { createFileModeRecordStore } from "./file-record-store.js";

const fixture = vi.hoisted(() => ({ dir: "", fail: false }));
vi.mock("node:fs/promises", async (importOriginal) => {
  const fs = await importOriginal<typeof FsPromises>();
  return {
    ...fs,
    open: async (...args: Parameters<typeof fs.open>) => {
      if (fixture.fail && args[0] === fixture.dir && args[1] === "r") {
        return {
          sync: async () => {
            throw new Error("inert dir sync failure");
          },
          close: async () => {},
        };
      }
      return fs.open(...args);
    },
  };
});

beforeEach(async () => {
  fixture.dir = await mkdtemp(join(tmpdir(), "mode-dir-sync-"));
});
afterEach(async () => {
  fixture.fail = false;
  vi.restoreAllMocks();
  await rm(fixture.dir, { recursive: true, force: true });
});

it("keeps the visible new mode and reports only a durability warning after rename", async () => {
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  const store = createFileModeRecordStore(fixture.dir);
  await store.save("owner", { answer: "off", generation: 1, receivedAt: 1 });
  fixture.fail = true;
  const record = { answer: "on" as const, generation: 2, receivedAt: 2 };
  await expect(store.save("owner", record)).resolves.toBeUndefined();
  expect((await store.load()).get("owner")).toEqual(record);
  expect(await readdir(fixture.dir)).toEqual(["owner.json"]);
  expect(warn).toHaveBeenCalledWith(expect.stringContaining("durability"));
});

it("ignores leftover private temp files as records and does not report corruption", async () => {
  const onCorrupt = vi.fn();
  await writeFile(join(fixture.dir, ".owner.abcdef012345.tmp"), "{partial");
  const store = createFileModeRecordStore(fixture.dir, { onCorrupt });
  expect((await store.load()).size).toBe(0);
  expect(onCorrupt).not.toHaveBeenCalled();
});
