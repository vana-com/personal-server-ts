import { HOLD_FOR_TESTS } from "@opendatalabs/personal-server-ts-core/test-utils";
import { afterEach, expect, it, vi } from "vitest";
import {
  mkdtempSync,
  mkdirSync,
  rmSync,
  writeFileSync,
  existsSync,
} from "node:fs";
import { join } from "node:path";
import type Database from "better-sqlite3";
import type { SqlDriver } from "../../../core/src/localdb/driver.js";
import type { LegacyWriteSeal } from "../../../core/src/storage/legacy-write-seal.js";
import type { LegacyCopy } from "../../../core/src/localdb/legacy-import-types.js";
import { openLocalDb } from "../../../core/src/localdb/open.js";
import { createLegacyEraseLedger } from "../../../core/src/localdb/import-ledger.js";
import { fixtureProjections } from "./import-projection.test-utils.js";
import { initializeDatabase } from "../storage/index-schema.js";
import { createIndexManager } from "../storage/index-manager.js";
import { openLegacyAccess } from "./legacy-access.js";
import { openBetterSqlite3 } from "./better-sqlite3-driver.js";

const trace: string[] = [];
vi.mock("@opendatalabs/personal-server-ts-core/additions", () => ({
  withScopeLock: async (_scope: string, work: () => unknown) => {
    trace.push("scope-enter");
    try {
      return await work();
    } finally {
      trace.push("scope-exit");
    }
  },
}));

const dirs: string[] = [];
const natives: Database.Database[] = [];
const drivers: SqlDriver[] = [];
afterEach(async () => {
  for (const db of drivers.splice(0)) await db.close();
  for (const db of natives.splice(0)) if (db.open) db.close();
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
  trace.length = 0;
});

const body = {
  id: "account",
  display_name: "Name",
  uri: "uri",
  followers: 1,
  following: 2,
  images: [],
};

async function fixture() {
  const root = mkdtempSync(join(process.cwd(), ".legacy-access-lock-test-"));
  dirs.push(root);
  mkdirSync(join(root, "data"));
  const db = initializeDatabase(join(root, "index.db"));
  natives.push(db);
  const store = createIndexManager(db);
  const file = join(root, "data", "copy.json");
  writeFileSync(
    file,
    JSON.stringify({
      scope: "fixture.profile",
      collectedAt: "2026-01-01T00:00:00.000Z",
      data: body,
    }),
  );
  store.insert(HOLD_FOR_TESTS, {
    fileId: null,
    path: "copy.json",
    scope: "fixture.profile",
    collectedAt: "2026-01-01T00:00:00.000Z",
    sizeBytes: 100,
  });
  const local = await openLocalDb(
    openBetterSqlite3(join(root, "local.sqlite")),
    { owner: "0xabc", network: "test", deviceId: "device" },
  );
  drivers.push(local);
  const eraseLedger = createLegacyEraseLedger(local, () => 1);
  const seal: LegacyWriteSeal = {
    commit: async () => {
      throw new Error("unexpected legacy write");
    },
    remove: vi.fn(async (work) => {
      trace.push("seal-enter");
      try {
        return await work();
      } finally {
        trace.push("seal-exit");
      }
    }),
    admit: () => null,
    verdict: () => "switched",
  };
  const options = {
    importProjection: fixtureProjections,
    db,
    owner: "0xabc",
    network: "test",
    root,
    declarations: [],
    eraseLedger,
    legacyWriteSeal: seal,
    isSwitched: async () => true,
    isQuiescent: async () => true,
    verifyBinding: async () => true,
    resolveTarget: async () => null,
  };
  const access = await openLegacyAccess(options);
  return { access, eraseLedger, file, seal };
}

async function collect<T>(source: AsyncIterable<T>): Promise<T[]> {
  const items: T[] = [];
  for await (const item of source) items.push(item);
  return items;
}

it.each([
  { name: "normal scratch copy", intent: false },
  { name: "absent copy with stored intent", intent: true },
])(
  "takes seal before scope for erase and finishErase: $name",
  async ({ intent }) => {
    const f = await fixture();
    const [copy] = await collect<LegacyCopy>(f.access.copies());
    expect(copy).toBeDefined();
    if (intent) {
      expect(await f.access.erase(copy!)).toBe(true);
      trace.length = 0;
      expect(await f.eraseLedger.has(copy!)).toBe(true);
      await f.access.finishErase(copy!);
      expect(trace).toEqual([
        "seal-enter",
        "scope-enter",
        "scope-exit",
        "seal-exit",
      ]);
      expect(existsSync(f.file)).toBe(false);
      expect(await f.eraseLedger.has(copy!)).toBe(false);
    } else {
      trace.length = 0;
      expect(await f.access.erase(copy!)).toBe(true);
      expect(trace).toEqual([
        "seal-enter",
        "scope-enter",
        "scope-exit",
        "seal-exit",
      ]);
      expect(existsSync(f.file)).toBe(false);
    }
  },
);
