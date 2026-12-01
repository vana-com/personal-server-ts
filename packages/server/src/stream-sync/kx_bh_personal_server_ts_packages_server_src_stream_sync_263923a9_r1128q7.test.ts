import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "vitest";
import { createFsStreamSyncFiles } from "./fs-files.js";

it("lists a real file with a .tmp- infix but not an atomic-write temporary sibling", async () => {
  const root = await mkdtemp(join(tmpdir(), "stream-sync-list-"));
  try {
    const files = createFsStreamSyncFiles(root);
    const content = new Uint8Array([42]);
    const path = "reports/summary.tmp-notes.json";
    await files.write(path, content);
    await writeFile(join(root, `${path}.tmp-12345-1`), content);
    assert.deepEqual(await files.read(path), content);
    assert.deepEqual(await files.list("reports"), [path]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
