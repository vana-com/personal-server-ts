import {
  backfillPreviewAcceptance,
  OWNER_RECORD_ACCEPTANCE_SCHEMA,
} from "./log-preview.js";
import type { SqlDriver } from "./driver.js";
import { LEGACY_READER_VERSION, readSchemaExtension } from "./reader-floor.js";
import { MIGRATIONS } from "./schema.js";

/** The file was written by a newer build. The host shows its generic update message. */
export class LocalDbTooNew extends Error {
  constructor(
    readonly found: number,
    readonly supported: number,
  ) {
    super(
      `local database version ${found} is newer than supported ${supported}`,
    );
    this.name = "LocalDbTooNew";
  }
}

/** Track additive replication migrations separately while legacy can write. */
export async function migrate(
  driver: SqlDriver,
  beforeUpgrade?: (currentVersion: number) => Promise<void>,
): Promise<void> {
  const [row] = await driver.query<{ user_version: number }>(
    "PRAGMA user_version",
  );
  const current = Number(row?.user_version ?? 0);
  if (current > MIGRATIONS.length) {
    throw new LocalDbTooNew(current, MIGRATIONS.length);
  }
  const legacyCompatible = current <= LEGACY_READER_VERSION;
  const readerVersion = legacyCompatible
    ? LEGACY_READER_VERSION
    : MIGRATIONS.length;
  // A rollback may lower `user_version` below the floor and leave the
  // additive tables. Their own marker says which of them are there.
  const extension = legacyCompatible
    ? await readSchemaExtension(driver)
    : undefined;
  const applied =
    current < LEGACY_READER_VERSION ? current : (extension ?? current);
  if (extension !== undefined && extension > MIGRATIONS.length) {
    throw new LocalDbTooNew(extension, MIGRATIONS.length);
  }
  if (applied < MIGRATIONS.length) await beforeUpgrade?.(applied);
  const statements = async (index: number) => {
    const migration = MIGRATIONS[index]!;
    const schema = migration.map((sql) => ({ sql }));
    return migration === OWNER_RECORD_ACCEPTANCE_SCHEMA
      ? [...schema, ...(await backfillPreviewAcceptance(driver))]
      : schema;
  };
  for (let n = current; n < readerVersion; n += 1) {
    await driver.batch([
      ...(await statements(n)),
      { sql: `PRAGMA user_version = ${n + 1}` },
    ]);
  }
  if (!legacyCompatible) return;
  for (
    let n = Math.max(extension ?? 0, readerVersion);
    n < MIGRATIONS.length;
    n += 1
  ) {
    await driver.batch([
      ...(await statements(n)),
      {
        sql: `CREATE TABLE IF NOT EXISTS localdb_schema_extension (
          id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)`,
      },
      {
        sql: "INSERT OR REPLACE INTO localdb_schema_extension VALUES (1, ?)",
        params: [n + 1],
      },
    ]);
  }
}
