import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { loadConfig } from "./loader.js";

it("rejects a mistyped cloud boolean without replacing the saved tunnel config", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ps-config-cloud-bool-"));
  const configPath = join(dir, "config.json");
  const raw = '{"tunnel":{"enabled":true}}\n';
  try {
    await writeFile(configPath, raw);
    vi.stubEnv("CLOUD_MODE", "true");
    vi.stubEnv("TUNNEL_ENABLED", "TURE");
    await expect(loadConfig({ configPath })).rejects.toThrow(
      'TUNNEL_ENABLED must be "true" or "false"',
    );
    expect(await readFile(configPath, "utf8")).toBe(raw);
  } finally {
    vi.unstubAllEnvs();
    await rm(dir, { recursive: true, force: true });
  }
});
