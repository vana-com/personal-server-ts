import { createHash } from "node:crypto";
import {
  access,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createUnswitchedServer } from "./account-mode/unswitched-server.test-utils.js";
import type { ServerContext } from "./bootstrap.js";
import { initializeDatabase } from "./storage/index-schema.js";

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

describe.runIf(process.platform === "win32")(
  "Windows native Personal Server boot and write proof",
  () => {
    let root: string;

    beforeEach(async () => {
      root = await mkdtemp(join(tmpdir(), "ps-windows-native-"));
    });

    afterEach(async () => {
      await rm(root, { recursive: true, force: true });
    });

    it("boots a fresh state dir on real Windows NTFS and writes/reads a scope record", async () => {
      const serverDir = join(root, "fresh", "personal-server");
      const ctx = await createUnswitchedServer(makeConfig(), {
        ownerSignature: await testOwnerSignature(),
        serverDir,
        dataDir: join(serverDir, "data"),
      });
      try {
        const write = await postLegacy(ctx, "test.scope", {
          hello: "ntfs",
        });
        expect(write.status).toBe(201);

        const read = await ctx.app.request("/v1/data/test.scope", {
          headers: { authorization: `Bearer ${ctx.devToken}` },
        });
        expect(read.status).toBe(200);
        expect(await read.json()).toMatchObject({ data: { hello: "ntfs" } });
      } finally {
        await ctx.cleanup();
      }
    });

    it("recovers Shape A poisoned fresh dir on real Windows NTFS", async () => {
      await mkdir(join(root, "data"), { recursive: true });
      await writeFile(join(root, "cas-metadata-initialized"), "initialized\n");
      await writeFile(join(root, "cas-history-unknown"), "unknown\n");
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
        const write = await postLegacy(ctx, "test.scope", { recovered: true });
        expect(write.status).toBe(201);
      } finally {
        await ctx.cleanup();
      }
    });

    it("recovers Shape B poisoned upgrade dir on real Windows NTFS", async () => {
      await mkdir(join(root, "data"), { recursive: true });
      await mkdir(join(root, "cas-revisions"), { recursive: true });
      await writeFile(join(root, "cas-metadata-initialized"), "initialized\n");
      const db = initializeDatabase(join(root, "index.db"));
      try {
        db.prepare(
          "INSERT INTO scope_revisions (scope, cas_revision, closed_for_writes) VALUES (?, 1, 0)",
        ).run("test.scope");
        db.prepare(
          `INSERT INTO data_files (path, scope, collected_at, size_bytes, version, cas_revision)
           VALUES ('test/scope/2026-10-15T10-00-00Z.json', 'test.scope', '2026-10-15T10:00:00Z', 16, 1, 1)`,
        ).run();
      } finally {
        db.close();
      }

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
          { recovered: "upgrade" },
          { "if-match": '"1"' },
        );
        expect(write.status).toBe(201);
      } finally {
        await ctx.cleanup();
      }
    });
  },
);
