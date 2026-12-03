import {
  mkdir,
  mkdtemp,
  rename,
  rm,
  readFile,
  writeFile,
} from "node:fs/promises";
import type * as FsPromises from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { revokeDeviceTokenContract } from "@opendatalabs/personal-server-ts-core/contracts";
import { createTokenStore } from "./token-store.js";
import pino from "pino";

const logger = pino({ level: "silent" });

vi.mock("node:fs/promises", async (importOriginal) => {
  const fs = await importOriginal<typeof FsPromises>();
  return { ...fs, mkdir: vi.fn(fs.mkdir), writeFile: vi.fn(fs.writeFile) };
});

describe("createTokenStore", () => {
  let tempDir: string;
  let tokensPath: string;

  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "token-store-test-"));
    tokensPath = join(tempDir, "tokens.json");
  });

  afterEach(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it("starts with no tokens when file does not exist", async () => {
    const store = createTokenStore(tokensPath, logger);
    expect(await store.getTokens()).toEqual([]);
  });

  it("adds a token and persists to disk", async () => {
    const store = createTokenStore(tokensPath, logger);
    await store.addToken("vana_ps_abc123");

    expect(await store.isValid("vana_ps_abc123")).toBe(true);
    expect(await store.getTokens()).toEqual(["vana_ps_abc123"]);

    // Verify persisted
    const raw = await readFile(tokensPath, "utf-8");
    const data = JSON.parse(raw);
    expect(data.version).toBe(1);
    expect(data.tokens).toEqual(["vana_ps_abc123"]);
  });

  it("persists expiry metadata when provided", async () => {
    const store = createTokenStore(tokensPath, logger);
    const expiresAt = new Date(Date.now() + 60_000).toISOString();

    await store.addToken("vana_ps_expiring", { expiresAt });

    const raw = await readFile(tokensPath, "utf-8");
    const data = JSON.parse(raw);
    expect(data.version).toBe(1);
    expect(data.tokens).toEqual([{ token: "vana_ps_expiring", expiresAt }]);
  });

  it("keeps loading legacy token files without a version", async () => {
    await writeFile(
      tokensPath,
      JSON.stringify({ tokens: ["vana_ps_legacy"] }),
      "utf-8",
    );

    const store = createTokenStore(tokensPath, logger);

    expect(await store.isValid("vana_ps_legacy")).toBe(true);
  });

  it("supports multiple tokens", async () => {
    const store = createTokenStore(tokensPath, logger);
    await store.addToken("vana_ps_token1");
    await store.addToken("vana_ps_token2");

    expect(await store.isValid("vana_ps_token1")).toBe(true);
    expect(await store.isValid("vana_ps_token2")).toBe(true);
    expect(await store.getTokens()).toHaveLength(2);
  });

  it("removes a token", async () => {
    const store = createTokenStore(tokensPath, logger);
    await store.addToken("vana_ps_token1");
    await store.addToken("vana_ps_token2");

    await store.removeToken("vana_ps_token1");

    expect(await store.isValid("vana_ps_token1")).toBe(false);
    expect(await store.isValid("vana_ps_token2")).toBe(true);
  });

  it("keeps a newer credential across restart when cleanup is still saving", async () => {
    const store = createTokenStore(tokensPath, logger);
    await store.addToken("unclaimed");
    const cleanupWriting = Promise.withResolvers<void>();
    const releaseCleanup = Promise.withResolvers<void>();
    let persisted: string | undefined;
    vi.mocked(mkdir)
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined);
    vi.mocked(writeFile)
      .mockImplementationOnce(async (_path, data) => {
        cleanupWriting.resolve();
        await releaseCleanup.promise;
        persisted = String(data);
      })
      .mockImplementationOnce(async (_path, data) => {
        persisted = String(data);
      });

    const removing = store.removeToken("unclaimed");
    await cleanupWriting.promise;
    const adding = store.addToken("new");
    // With mkdir and writeFile controlled, a concurrent save can finish in
    // this turn before the delayed cleanup is released.
    await new Promise<void>((resolve) => setImmediate(resolve));
    releaseCleanup.resolve();
    await Promise.all([removing, adding]);
    expect(await store.isValid("new")).toBe(true);

    await writeFile(tokensPath, persisted!);
    const restarted = createTokenStore(tokensPath, logger);
    expect(await restarted.getTokens()).toEqual(["new"]);
  });

  it("reports a failed revocation save so the caller can retry it", async () => {
    const store = createTokenStore(tokensPath, logger);
    await store.addToken("vana_ps_undelivered");
    const backup = join(tempDir, "tokens.backup");
    await rename(tokensPath, backup);
    await mkdir(tokensPath);

    await expect(store.removeToken("vana_ps_undelivered")).rejects.toThrow();
    expect(await store.isValid("vana_ps_undelivered")).toBe(false);

    await rm(tokensPath, { recursive: true });
    await rename(backup, tokensPath);
    await store.removeToken("vana_ps_undelivered");
    const restarted = createTokenStore(tokensPath, logger);
    expect(await restarted.isValid("vana_ps_undelivered")).toBe(false);
  });

  it("flushes a failed logout before confirming a retry", async () => {
    const store = createTokenStore(tokensPath, logger);
    await store.addToken("session");
    vi.mocked(writeFile).mockRejectedValueOnce(
      new Error("disk temporarily unavailable"),
    );
    const logout = () =>
      revokeDeviceTokenContract({ tokenStore: store, bearerToken: "session" });

    await expect(logout()).rejects.toThrow();
    await expect(store.isValid("session")).resolves.toBe(false);
    await expect(logout()).resolves.toMatchObject({ status: 200 });
    await expect(
      createTokenStore(tokensPath, logger).isValid("session"),
    ).resolves.toBe(false);
  });

  it("loads tokens from existing file on creation", async () => {
    // Write a file first
    const store1 = createTokenStore(tokensPath, logger);
    await store1.addToken("vana_ps_persisted");

    // Create new store pointing at same file
    const store2 = createTokenStore(tokensPath, logger);
    // Need to wait for async load
    await store2.addToken("vana_ps_new"); // triggers await ready

    expect(await store2.isValid("vana_ps_persisted")).toBe(true);
    expect(await store2.isValid("vana_ps_new")).toBe(true);
  });

  it("returns false for invalid tokens", async () => {
    const store = createTokenStore(tokensPath, logger);
    expect(await store.isValid("nonexistent")).toBe(false);
    expect(await store.isValid("")).toBe(false);
  });

  it("does not treat expired tokens as valid", async () => {
    const store = createTokenStore(tokensPath, logger);
    const expiresAt = new Date(Date.now() - 60_000).toISOString();

    await store.addToken("vana_ps_expired", { expiresAt });

    expect(await store.isValid("vana_ps_expired")).toBe(false);
    expect(await store.getTokens()).toEqual([]);
  });
});
