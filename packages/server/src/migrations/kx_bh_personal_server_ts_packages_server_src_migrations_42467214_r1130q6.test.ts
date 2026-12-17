import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { migrateLocalState } from "./local-state.js";

it("leaves a null token-store file unchanged and finishes the other migrations", async () => {
  const root = await mkdtemp(join(tmpdir(), "migration-null-token-store-"));
  try {
    const configPath = join(root, "config.json");
    const tokensPath = join(root, "tokens.json");
    const syncCursorPath = join(root, "sync-cursor.json");
    const stamp = "2026-01-21T00:00:00Z";
    await writeFile(
      configPath,
      JSON.stringify({ sync: { lastProcessedTimestamp: stamp } }),
    );
    await writeFile(tokensPath, "null");
    const result = await migrateLocalState({
      storageRoot: root,
      dataDir: join(root, "data"),
      configPath,
      tokensPath,
      syncCursorPath,
    });
    expect(result.tokensFileVersioned).toBe(false);
    expect(result.syncCursorCreated).toBe(true);
    expect(await readFile(tokensPath, "utf8")).toBe("null");
    expect(JSON.parse(await readFile(result.statePath, "utf8")).version).toBe(
      1,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
