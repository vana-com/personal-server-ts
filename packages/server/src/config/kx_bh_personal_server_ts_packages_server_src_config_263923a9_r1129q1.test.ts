import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { loadConfig } from "./loader.js";

it("uses cloud environment overrides without persisting them across starts", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ps-config-cloud-overlay-"));
  try {
    const configPath = join(dir, "config.json");
    await writeFile(configPath, JSON.stringify({ server: { port: 3000 } }));
    vi.stubEnv("CLOUD_MODE", "true");
    vi.stubEnv("SERVER_PORT", "9999");
    expect((await loadConfig({ configPath })).server.port).toBe(9999);
    expect(JSON.parse(await readFile(configPath, "utf8")).server.port).toBe(
      3000,
    );
    vi.stubEnv("CLOUD_MODE", "false");
    expect((await loadConfig({ configPath })).server.port).toBe(3000);
  } finally {
    vi.unstubAllEnvs();
    await rm(dir, { recursive: true, force: true });
  }
});
