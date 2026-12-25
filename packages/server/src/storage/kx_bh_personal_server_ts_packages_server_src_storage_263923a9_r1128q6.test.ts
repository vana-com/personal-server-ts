import { mkdtemp, open, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { DataFileEnvelope } from "@opendatalabs/vana-sdk/browser";
import { expect, it } from "vitest";
import { stageDataFile } from "./hierarchy.js";

const envelope = {
  scope: "fixture.records",
  collectedAt: "2026-11-28T15:00:00.000Z",
  data: [{ id: "one" }],
} as DataFileEnvelope;

it("cleans an unpublished stage if directory durability fails, leaving a clean retry", async () => {
  const dataDir = await mkdtemp(join(tmpdir(), "storage-stage-cleanup-"));
  const fault = new Error("synthetic directory sync failure");
  let createdStage: string | undefined;
  const openWithFault: typeof open = async (path, flags, mode) => {
    const handle = await open(path, flags, mode);
    if (flags === "wx") {
      createdStage = String(path);
    } else if (flags === "r") {
      handle.sync = async () => {
        throw fault;
      };
    }
    return handle;
  };
  try {
    await expect(
      stageDataFile({ dataDir }, envelope, { openFile: openWithFault }),
    ).rejects.toBe(fault);
    expect(createdStage).toBeDefined();
    expect(await readdir(dirname(createdStage!))).toEqual([]);

    const retry = await stageDataFile({ dataDir }, envelope);
    expect(JSON.parse(await readFile(retry.stagePath, "utf8"))).toEqual(
      envelope,
    );
    expect(await readdir(dirname(retry.stagePath))).toHaveLength(1);
  } finally {
    await rm(dataDir, { recursive: true, force: true });
  }
});
