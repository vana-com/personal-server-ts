import { logApplyWriter, recoverLogApply } from "./log-apply-journal.js";
import { verifyRecoveredAttempts } from "./log-attempt.js";
import type { SqlDriver } from "./driver.js";
import { abandonedScratch, ensureScratch } from "./log-scratch.js";
import { migrate } from "./migrate.js";
import { LOG_APPLY_JOURNAL_VERSION } from "./schema.js";
import { TEMP_TABLES } from "./merge.js";
import type { ViewChangeRecorder, ViewLogger } from "./view-changes.js";

export interface LocalDbIdentity {
  readonly owner: string;
  readonly network: string;
  /** Written once, when the file is created. */
  readonly deviceId: string;
}

export interface OpenLocalDbOptions {
  readonly durableReplication?: boolean;
  /**
   * The host's view-change recorder. Every host that serves a reader attaches
   * it here, so each commit through the returned driver reaches the
   * recorder's subscribers. A host with no reader passes nothing.
   */
  readonly viewChanges?: {
    readonly recorder: ViewChangeRecorder;
    readonly logger: ViewLogger;
  };
  /**
   * Copies an existing database before its first migration of this open
   * (never a new, empty one), after an interrupted apply was rolled back, so
   * the copy is a settled database of version `from`. The host decides what a
   * failed copy means: if this throws, nothing is migrated and the open fails.
   */
  readonly backUpBeforeUpgrade?: (
    driver: SqlDriver,
    from: number,
  ) => Promise<void>;
}

/** The file belongs to another owner or network. */
export class LocalDbIdentityMismatch extends Error {
  constructor(what: string) {
    super(`local database belongs to another ${what}`);
    this.name = "LocalDbIdentityMismatch";
  }
}

/**
 * Sets the connection pragmas, migrates, creates the TEMP tables and the
 * scratch tables of the log (`log-scratch.ts`), checks (or, on a new file,
 * records) the owner and network, and only then deletes the scratch rows
 * another process left. Web uses TRUNCATE
 * journaling; the other hosts use WAL.
 *
 * With `options.viewChanges` the returned driver is the recorder's: the host
 * uses it for every write, and the recorder starts a new baseline per open.
 */
export async function openLocalDb(
  driver: SqlDriver,
  identity: LocalDbIdentity,
  options: OpenLocalDbOptions = {},
): Promise<SqlDriver> {
  const journal = driver.info.host === "web" ? "TRUNCATE" : "WAL";
  await driver.query("PRAGMA recursive_triggers = OFF");
  await driver.query(
    options.durableReplication
      ? "PRAGMA synchronous = FULL"
      : "PRAGMA synchronous = NORMAL",
  );
  await driver.query(`PRAGMA journal_mode = ${journal}`);
  let recoveredBeforeUpgrade = false;
  await migrate(driver, async (current) => {
    if (current >= LOG_APPLY_JOURNAL_VERSION) {
      // Restore using the schema that wrote the before-images.
      await assertIdentity(driver, identity);
      await recoverLogApply(driver);
      recoveredBeforeUpgrade = true;
    }
    if (current > 0) await options.backUpBeforeUpgrade?.(driver, current);
  });
  await driver.batch([
    ...TEMP_TABLES.map((sql) => ({ sql })),
    ...ensureScratch(),
    {
      sql: "INSERT OR IGNORE INTO db_meta (id, owner, network, device_id, created_at) VALUES (1, ?, ?, ?, ?)",
      params: [
        identity.owner.toLowerCase(),
        identity.network,
        identity.deviceId,
        Date.now(),
      ],
    },
  ]);
  await assertIdentity(driver, identity);
  if (!recoveredBeforeUpgrade) await recoverLogApply(driver);
  await verifyRecoveredAttempts(driver, identity.owner);
  await driver.batch(abandonedScratch());
  const writer = logApplyWriter(driver);
  const views = options.viewChanges;
  return views ? views.recorder.attach(writer, views.logger) : writer;
}

async function assertIdentity(
  driver: SqlDriver,
  identity: LocalDbIdentity,
): Promise<void> {
  const [meta] = await driver.query<{ owner: string; network: string }>(
    "SELECT owner, network FROM db_meta WHERE id = 1",
  );
  if (meta?.owner !== identity.owner.toLowerCase()) {
    throw new LocalDbIdentityMismatch("owner");
  }
  if (meta.network !== identity.network) {
    throw new LocalDbIdentityMismatch("network");
  }
}
