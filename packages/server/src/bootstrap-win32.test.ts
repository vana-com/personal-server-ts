import { createMcpConnection } from "@opendatalabs/personal-server-ts-core/mcp";
import { createHash, randomBytes } from "node:crypto";
import type * as Fs from "node:fs";
import type * as FsPromises from "node:fs/promises";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { access, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import Database from "better-sqlite3";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createUnswitchedServer } from "./account-mode/unswitched-server.test-utils.js";
import { type ServerContext } from "./bootstrap.js";
import {
  McpStateRequirement,
  openMcpDurableState,
} from "./mcp/durable-state.js";
import { writeFileDurably } from "./storage/fsync.js";
import { initializeDatabase } from "./storage/index-schema.js";
import { createFileUploadAttemptStore } from "./upload-attempts.js";

const win32SyncGuard = vi.hoisted(() => ({
  readOnlySyncs: [] as string[],
}));

function isReadOnlyFlag(flags: unknown): boolean {
  if (flags === undefined) return true;
  if (typeof flags === "string") {
    return (
      flags.startsWith("r") &&
      !flags.includes("+") &&
      !flags.startsWith("w") &&
      !flags.startsWith("a")
    );
  }
  if (typeof flags === "number") {
    return (flags & 3) === 0;
  }
  return false;
}

function makeWin32FsyncEpermError(): NodeJS.ErrnoException {
  return Object.assign(new Error("EPERM: operation not permitted, fsync"), {
    code: "EPERM",
    syscall: "fsync",
  });
}

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof FsPromises>();
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>) => {
      const targetPath = resolve(String(args[0]));
      const readOnly = isReadOnlyFlag(args[1]);
      const handle = await actual.open(...args);
      const originalSync = handle.sync.bind(handle);
      handle.sync = async () => {
        if (process.platform === "win32" && readOnly) {
          win32SyncGuard.readOnlySyncs.push(targetPath);
          throw makeWin32FsyncEpermError();
        }
        return originalSync();
      };
      return handle;
    },
  };
});

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof Fs>();
  const openFds = new Map<number, { path: string; readOnly: boolean }>();
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      const fd = actual.openSync(...args);
      openFds.set(fd, {
        path: resolve(String(args[0])),
        readOnly: isReadOnlyFlag(args[1]),
      });
      return fd;
    },
    fsyncSync: (fd: number) => {
      const tracked = openFds.get(fd);
      if (process.platform === "win32" && tracked?.readOnly) {
        win32SyncGuard.readOnlySyncs.push(tracked.path);
        throw makeWin32FsyncEpermError();
      }
      return actual.fsyncSync(fd);
    },
    closeSync: (fd: number) => {
      openFds.delete(fd);
      return actual.closeSync(fd);
    },
  };
});

async function pathExists(filePath: string): Promise<boolean> {
  try {
    await access(filePath);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

async function testOwnerSignature(): Promise<`0x${string}`> {
  const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
  return owner.signMessage({ message: "Disposably authorize Node" });
}

function makeConfig() {
  return ServerConfigSchema.parse({
    tunnel: { enabled: false },
    sync: { enabled: false },
    logging: { level: "fatal", pretty: false },
  });
}

async function postLegacy(
  ctx: ServerContext,
  scope: string,
  payload: Record<string, unknown>,
  headers: Record<string, string> = {},
) {
  const res = await ctx.app.request(`/v1/data/${scope}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${ctx.devToken}`,
      "content-type": "application/json",
      ...headers,
    },
    body: JSON.stringify(payload),
  });
  return { status: res.status, body: await res.json() };
}

function createLegacyIndexDbWithoutOpenMarkerProtocol(
  rootDir: string,
  scope: string,
  casRevision: number,
): void {
  const db = initializeDatabase(join(rootDir, "index.db"));
  try {
    db.prepare(
      "INSERT INTO scope_revisions (scope, cas_revision, closed_for_writes) VALUES (?, ?, 0)",
    ).run(scope, casRevision);
    const collectedAt = "2026-10-15T10:00:00Z";
    db.prepare(
      `INSERT INTO data_files (path, scope, collected_at, size_bytes, version, cas_revision)
       VALUES (?, ?, ?, 16, ?, ?)`,
    ).run(
      `${scope.replace(".", "/")}/2026-10-15T10-00-00Z.json`,
      scope,
      collectedAt,
      casRevision,
      casRevision,
    );
  } finally {
    db.close();
  }
}

describe("Windows boot and storage fsync compatibility (simulated win32)", () => {
  let root: string;
  const originalPlatform = Object.getOwnPropertyDescriptor(
    process,
    "platform",
  )!;

  beforeEach(async () => {
    root = mkdtempSync(join(tmpdir(), "bootstrap-win32-"));
    win32SyncGuard.readOnlySyncs.length = 0;
    Object.defineProperty(process, "platform", { value: "win32" });
  });

  afterEach(async () => {
    Object.defineProperty(process, "platform", originalPlatform);
    vi.unstubAllEnvs();
    await rm(root, { recursive: true, force: true });
  });

  it("boots a fresh Personal Server and serves writes/reads on Windows without read-only fsync", async () => {
    const serverRoot = join(root, "nested", "ps-root");
    const ctx = await createUnswitchedServer(makeConfig(), {
      ownerSignature: await testOwnerSignature(),
      serverDir: serverRoot,
      dataDir: join(serverRoot, "data"),
    });
    try {
      const write = await postLegacy(ctx, "test.scope", { hello: "windows" });
      expect(write.status).toBe(201);

      const read = await ctx.app.request("/v1/data/test.scope", {
        headers: { authorization: `Bearer ${ctx.devToken}` },
      });
      expect(read.status).toBe(200);
      expect(await read.json()).toMatchObject({ data: { hello: "windows" } });
      expect(win32SyncGuard.readOnlySyncs).toEqual([]);
    } finally {
      await ctx.cleanup();
    }
  });

  it("writes upload-attempts ledger and durable MCP state on Windows without read-only fsync", async () => {
    const store = createFileUploadAttemptStore(
      join(root, "upload-attempts.json"),
    );
    await store.write({ version: 1, records: [] });
    expect(await store.read()).toEqual({ version: 1, records: [] });

    const mcp = await openMcpDurableState({
      path: join(root, "mcp-state.enc.json"),
      key: randomBytes(32),
      requirement: McpStateRequirement.Optional,
    });
    try {
      await createMcpConnection(
        { displayName: "Test" },
        { store: mcp.connections, publicOrigin: "https://mcp.example" },
      );
      expect(win32SyncGuard.readOnlySyncs).toEqual([]);
    } finally {
      await mcp.close();
    }
  });

  it("recovers Shape A poisoned Windows state dir (sentinels created without index.db)", async () => {
    await mkdir(join(root, "data"), { recursive: true });
    await writeFile(join(root, "cas-metadata-initialized"), "initialized\n");
    await writeFile(join(root, "cas-history-unknown"), "unknown\n");
    // Real Desktop wrapper writes server.json and PID lock before createServer().
    await writeFile(join(root, "server.json"), "{}\n");

    const ctx = await createUnswitchedServer(makeConfig(), {
      ownerSignature: await testOwnerSignature(),
      serverDir: root,
      dataDir: join(root, "data"),
    });
    try {
      expect(await pathExists(join(root, "cas-history-unknown"))).toBe(false);
      expect(
        await readFile(join(root, "cas-metadata-initialized"), "utf8"),
      ).toBe("initialized\n");
      const write = await postLegacy(ctx, "test.scope", {
        recovered: "shape-a",
      });
      expect(write.status).toBe(201);
      expect(win32SyncGuard.readOnlySyncs).toEqual([]);
    } finally {
      await ctx.cleanup();
    }
  });

  it("recovers Shape B poisoned Windows state dir (legacy index.db with cas-metadata-initialized but no cas_open_marker_protocol)", async () => {
    await mkdir(join(root, "data"), { recursive: true });
    await mkdir(join(root, "cas-revisions"), { recursive: true });
    await writeFile(join(root, "cas-metadata-initialized"), "initialized\n");
    createLegacyIndexDbWithoutOpenMarkerProtocol(root, "test.scope", 1);

    const ctx = await createUnswitchedServer(makeConfig(), {
      ownerSignature: await testOwnerSignature(),
      serverDir: root,
      dataDir: join(root, "data"),
    });
    try {
      const openMarker = join(
        root,
        "cas-revisions",
        `${createHash("sha256").update("test.scope").digest("hex")}.revision.open`,
      );
      expect(await pathExists(openMarker)).toBe(true);
      const write = await postLegacy(
        ctx,
        "test.scope",
        { recovered: "shape-b" },
        { "if-match": '"1"' },
      );
      expect(write.status).toBe(201);
      expect(win32SyncGuard.readOnlySyncs).toEqual([]);
    } finally {
      await ctx.cleanup();
    }
  });

  it("does not clear history-unknown on Windows when prior boot state (state.json) already exists without index.db", async () => {
    await mkdir(join(root, "data"), { recursive: true });
    await writeFile(join(root, "cas-metadata-initialized"), "initialized\n");
    await writeFile(join(root, "state.json"), JSON.stringify({ version: 1 }));

    const ctx = await createUnswitchedServer(makeConfig(), {
      ownerSignature: await testOwnerSignature(),
      serverDir: root,
      dataDir: join(root, "data"),
    });
    try {
      expect(await pathExists(join(root, "cas-history-unknown"))).toBe(true);
      const write = await postLegacy(
        ctx,
        "test.scope",
        { mustFail: true },
        { "if-none-match": "*" },
      );
      expect(write.status).toBe(412);
    } finally {
      await ctx.cleanup();
    }
  });

  it("does not remigrate missing open marker on Windows once cas_open_marker_protocol is initialized", async () => {
    mkdirSync(join(root, "data"), { recursive: true });
    mkdirSync(join(root, "cas-revisions"), { recursive: true });
    writeFileSync(join(root, "cas-metadata-initialized"), "initialized\n");
    createLegacyIndexDbWithoutOpenMarkerProtocol(root, "test.scope", 1);
    const db = new Database(join(root, "index.db"));
    try {
      db.exec(
        "CREATE TABLE IF NOT EXISTS cas_open_marker_protocol (id INTEGER PRIMARY KEY)",
      );
    } finally {
      db.close();
    }

    const ctx = await createUnswitchedServer(makeConfig(), {
      ownerSignature: await testOwnerSignature(),
      serverDir: root,
      dataDir: join(root, "data"),
    });
    try {
      const write = await postLegacy(
        ctx,
        "test.scope",
        { mustFail: true },
        { "if-match": '"1"' },
      );
      expect(write.status).toBe(412);
      expect(win32SyncGuard.readOnlySyncs).toEqual([]);
    } finally {
      await ctx.cleanup();
    }
  });

  it("does not remigrate missing open marker on Windows when sentinel is unknown", async () => {
    await mkdir(join(root, "data"), { recursive: true });
    await mkdir(join(root, "cas-revisions"), { recursive: true });
    await writeFile(join(root, "cas-metadata-initialized"), "unknown\n");
    createLegacyIndexDbWithoutOpenMarkerProtocol(root, "test.scope", 1);

    const ctx = await createUnswitchedServer(makeConfig(), {
      ownerSignature: await testOwnerSignature(),
      serverDir: root,
      dataDir: join(root, "data"),
    });
    try {
      const write = await postLegacy(
        ctx,
        "test.scope",
        { mustFail: true },
        { "if-match": '"1"' },
      );
      expect(write.status).toBe(412);
      expect(win32SyncGuard.readOnlySyncs).toEqual([]);
    } finally {
      await ctx.cleanup();
    }
  });

  it("does not mask non-EPERM failures on writeFileDurably", async () => {
    const dirPath = join(root, "dir-blocker");
    await mkdir(dirPath, { recursive: true });
    await expect(
      writeFileDurably(dirPath, "initialized\n"),
    ).rejects.toMatchObject({ code: "EISDIR" });
  });
});
