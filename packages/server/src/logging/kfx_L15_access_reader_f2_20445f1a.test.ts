import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "vitest";
import { createAccessLogReader } from "./access-reader.js";

it("reports skipped log rows separately from the valid pagination total", async () => {
  const dir = await mkdtemp(join(tmpdir(), "access-log-count-"));
  const valid = {
    logId: "synthetic-entry",
    grantId: "synthetic-grant",
    builder: "synthetic-builder",
    scope: "example.records",
    action: "read",
    timestamp: "2026-11-29T12:00:00Z",
  };
  try {
    await writeFile(
      join(dir, "access-2026-11-29.log"),
      [JSON.stringify(valid), "", "{ unfinished fixture", "null", ""].join(
        "\n",
      ),
    );
    const reader = createAccessLogReader(dir);
    const page = await reader.read({ limit: 1 });
    assert.deepEqual(page.logs, [valid]);
    assert.equal(page.total, 1);
    assert.equal(page.skippedInvalid, 2);
    const end = await reader.read({ limit: 1, offset: 1 });
    assert.deepEqual(end.logs, []);
    assert.equal(end.total, 1);
    assert.equal(end.skippedInvalid, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
