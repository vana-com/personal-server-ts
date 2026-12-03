import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import {
  ensureFrpcBinary,
  FRPC_VERSION,
  getBinaryPath,
  writeVersionFile,
} from "./binary.js";

it("uses the cached tunnel binary when the configured binary path is a directory", async () => {
  const root = await mkdtemp(join(tmpdir(), "frpc-directory-"));
  try {
    const configured = join(root, "configured-directory");
    await mkdir(configured);
    await mkdir(join(root, "bin"));
    const cached = getBinaryPath(root);
    await writeFile(cached, "synthetic cached binary");
    await writeVersionFile(root, FRPC_VERSION);
    const fetcher = vi
      .fn<typeof fetch>()
      .mockRejectedValue(new Error("network disabled in test"));
    vi.stubGlobal("fetch", fetcher);
    expect(await ensureFrpcBinary(root, { binaryPath: configured })).toBe(
      cached,
    );
    expect(fetcher).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
    await rm(root, { recursive: true, force: true });
  }
});
