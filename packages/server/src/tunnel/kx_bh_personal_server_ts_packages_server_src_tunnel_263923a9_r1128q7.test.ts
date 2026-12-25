import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { TunnelManager, type TunnelConfig } from "./manager.js";

it("reports a missing tunnel binary as failed rather than still starting", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tunnel-status-"));
  try {
    const manager = new TunnelManager(dir);
    manager.reserve(
      {
        walletAddress: "0x1111111111111111111111111111111111111111",
        ownerAddress: "0x2222222222222222222222222222222222222222",
        serverKeypair: {} as TunnelConfig["serverKeypair"],
        runId: "test",
        serverAddr: "frpc.server.vana.org",
        serverPort: 7000,
        localPort: 8080,
      },
      join(dir, "not-present"),
    );
    await expect(manager.connect()).rejects.toThrow(/frpc binary not found/);
    expect(manager.getStatus()).toMatchObject({
      status: "error",
      error: "The tunnel binary is missing or not executable.",
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
