import {
  mkdir,
  mkdtemp,
  readdir,
  rm,
  writeFile,
  readFile,
} from "node:fs/promises";
import type * as FsPromises from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createMcpConnection } from "@opendatalabs/personal-server-ts-core/mcp";
import { openLocalMcpState } from "./local-state.js";

const transient = vi.hoisted(() => ({ path: "", failed: false }));

vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof FsPromises>();
  return {
    ...real,
    readFile: (async (...args: Parameters<typeof real.readFile>) => {
      if (
        transient.path &&
        !transient.failed &&
        String(args[0]) === transient.path
      ) {
        transient.failed = true;
        throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
      }
      return real.readFile(...args);
    }) as typeof real.readFile,
  };
});

const directories: string[] = [];

async function tempDir(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "mcp-local-state-"));
  directories.push(directory);
  return directory;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    directories.splice(0).map((d) => rm(d, { recursive: true, force: true })),
  );
});

describe("openLocalMcpState", () => {
  it("keeps MCP connections and authorizations across a restart", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    const masterKey = randomBytes(32);

    const first = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store: first.connections, publicOrigin: "https://ps.example" },
    );
    await first.connections.update(created.connectionId, {
      status: "approved",
    });
    await first.authorizations.create({
      id: "auth-1",
      clientId: "client-1",
      redirectUri: "https://claude.ai/api/mcp/auth_callback",
      codeChallenge: "challenge",
      codeChallengeMethod: "S256",
      connectionId: created.connectionId,
      granteeAddress: "0x2222222222222222222222222222222222222222",
      status: "pending",
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });

    // A restart opens the same file with the same owner key.
    const second = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    const connection = await second.connections.getById(created.connectionId);
    expect(connection?.status).toBe("approved");
    expect(await second.authorizations.getById("auth-1")).not.toBeNull();
  });

  it("keeps a migrated owner's state readable: the capsule signature wins over the DRK", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    const signature = randomBytes(65);

    // Before the migration the server held the signature only.
    const before = await openLocalMcpState({
      path,
      keyring: { legacyMasterSig: signature },
    });
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store: before.connections, publicOrigin: "https://ps.example" },
    );

    // After it, the DRK plus the same signature from the capsule.
    const after = await openLocalMcpState({
      path,
      keyring: {
        drk: randomBytes(32),
        drkId: "00".repeat(16),
        legacyMasterSig: signature,
      },
    });
    expect(
      await after.connections.getById(created.connectionId),
    ).not.toBeNull();
  });

  it("refuses to open without an owner key", async () => {
    const directory = await tempDir();
    await expect(
      openLocalMcpState({ path: join(directory, "s.json"), keyring: {} }),
    ).rejects.toThrow("MCP state needs an owner key");
  });

  it("close lands the writes already started and refuses later ones", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    const masterKey = randomBytes(32);
    const state = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store: state.connections, publicOrigin: "https://ps.example" },
    );

    const started = state.connections.update(created.connectionId, {
      lastUsedAt: "2026-01-01T00:00:00.000Z",
    });
    await state.close();
    await expect(started).resolves.not.toBeNull();
    await expect(
      state.connections.update(created.connectionId, {
        lastUsedAt: "2026-02-02T00:00:00.000Z",
      }),
    ).rejects.toThrow("MCP state is closed");

    const reopened = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    expect(
      (await reopened.connections.getById(created.connectionId))?.lastUsedAt,
    ).toBe("2026-01-01T00:00:00.000Z");
    expect(await readdir(directory)).toEqual(["mcp-state.json"]);
  });

  it("starts empty and moves the file aside when it no longer decrypts", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");

    const first = await openLocalMcpState({
      path,
      keyring: { drk: randomBytes(32) },
    });
    await createMcpConnection(
      { displayName: "Claude" },
      { store: first.connections, publicOrigin: "https://ps.example" },
    );

    const warnings: unknown[] = [];
    const other = await openLocalMcpState({
      path,
      keyring: { drk: randomBytes(32) },
      logger: { warn: (...args: unknown[]) => warnings.push(args) },
    });
    expect(await other.connections.list()).toEqual([]);
    expect(warnings).toHaveLength(1);
    const files = await readdir(directory);
    expect(files.some((f) => f.startsWith("mcp-state.json.unreadable-"))).toBe(
      true,
    );
  });

  it("starts empty and moves an unreadable directory aside", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    await mkdir(path);

    const state = await openLocalMcpState({
      path,
      keyring: { drk: randomBytes(32) },
    });

    expect(await state.connections.list()).toEqual([]);
    const files = await readdir(directory);
    expect(files).toHaveLength(1);
    expect(files[0]).toMatch(/^mcp-state\.json\.unreadable-/);
  });

  it("preserves both unreadable backups when recoveries share a timestamp", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    const original = "first damaged connection state";
    await writeFile(path, original);
    vi.spyOn(Date, "now").mockReturnValue(123456789);
    const first = await openLocalMcpState({
      path,
      keyring: { drk: randomBytes(32) },
    });
    await first.close();

    await writeFile(path, "second damaged connection state");
    const second = await openLocalMcpState({
      path,
      keyring: { drk: randomBytes(32) },
    });
    await second.close();

    const backups = (await readdir(directory)).filter((name) =>
      name.startsWith("mcp-state.json.unreadable-"),
    );
    expect(backups).toHaveLength(2);
    expect(
      await Promise.all(
        backups.map((name) => readFile(join(directory, name), "utf8")),
      ),
    ).toContain(original);
  });

  it("moves the original unreadable bytes aside and keeps later valid state", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    const original = "damaged state bytes";
    await writeFile(path, original);

    const masterKey = randomBytes(32);
    const recovered = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    await createMcpConnection(
      { displayName: "Claude" },
      { store: recovered.connections, publicOrigin: "https://ps.example" },
    );
    await recovered.close();

    const files = await readdir(directory);
    const backup = files.find((name) => name.includes("unreadable"));
    expect(backup).toBeDefined();
    expect(await readFile(join(directory, backup!), "utf8")).toBe(original);
    expect(files).toContain("mcp-state.json");
    expect((await readFile(path)).length).toBeGreaterThan(0);
  });
});

describe("openLocalMcpState transient read errors", () => {
  it("keeps a readable state when the first open fails once and the second succeeds", async () => {
    const directory = await tempDir();
    const path = join(directory, "mcp-state.json");
    const masterKey = randomBytes(32);
    const first = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    const created = await createMcpConnection(
      { displayName: "Claude" },
      { store: first.connections, publicOrigin: "https://ps.example" },
    );
    await first.connections.update(created.connectionId, {
      status: "approved",
    });
    await first.close();

    transient.path = path;
    transient.failed = false;

    const second = await openLocalMcpState({
      path,
      keyring: { drk: masterKey },
    });
    expect(transient.failed).toBe(true);
    expect(
      (await second.connections.getById(created.connectionId))?.status,
    ).toBe("approved");
    expect(
      (await readdir(directory)).filter((n) => n.includes("unreadable")),
    ).toEqual([]);
  });
});
