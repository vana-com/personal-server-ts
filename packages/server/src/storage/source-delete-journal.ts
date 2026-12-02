import type { Database } from "better-sqlite3";
import {
  bumpDeleteEpoch,
  createSourceDeleteAdmission,
  SourceWriteFencedError,
  type SourceDeleteIntent,
  type SourceDeleteJournal,
} from "@opendatalabs/personal-server-ts-core/localdb";

const journals = new WeakMap<Database, SourceDeleteJournal>();

/** A standalone record store can use an existing journal without creating one. */
export function existingSourceDeleteJournal(
  db: Database,
): SourceDeleteJournal | undefined {
  const opened = journals.get(db);
  if (opened) return opened;
  const present = db
    .prepare(
      "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'source_delete_intents'",
    )
    .get();
  return present ? attachJournal(db) : undefined;
}

/** Source deletion is available before the stream-sync database may open.
 * Keep its intent with the canonical bindings, so the admission check and
 * final reset can share that database's write reservation. */
export function sourceDeleteJournal(db: Database): SourceDeleteJournal {
  const opened = journals.get(db);
  if (opened) return opened;
  db.exec(`
    CREATE TABLE IF NOT EXISTS source_delete_intents (
      source_id TEXT PRIMARY KEY,
      delete_id TEXT NOT NULL,
      intent TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pending_source_delete ON source_delete_intents(delete_id);
    CREATE TABLE IF NOT EXISTS source_delete_epochs (
      source_id TEXT PRIMARY KEY,
      epoch INTEGER NOT NULL,
      delete_id TEXT NOT NULL
    );
  `);
  return attachJournal(db);
}

function attachJournal(db: Database): SourceDeleteJournal {
  const read = db.prepare(
    "SELECT DISTINCT intent FROM source_delete_intents ORDER BY delete_id",
  );
  const pending = () =>
    (read.all() as { intent: string }[]).map(
      ({ intent }) => JSON.parse(intent) as SourceDeleteIntent,
    );

  const exists = db.prepare(
    "SELECT 1 FROM source_delete_intents WHERE delete_id = ?",
  );
  const running = new Set<string>();
  const journal: SourceDeleteJournal = {
    pending,
    admission: createSourceDeleteAdmission(pending),
    prepare: (plan) =>
      db
        .transaction(() => {
          const intent = plan();
          if (!intent) return null;
          const save = db.prepare(
            "INSERT INTO source_delete_intents VALUES (?, ?, ?)",
          );
          const body = JSON.stringify(intent);
          for (const sourceId of intent.sourceIds) {
            const bump = bumpDeleteEpoch("source", sourceId, intent.id);
            db.prepare(bump.sql).run(...(bump.params ?? []));
            save.run(sourceId, intent.id, body);
          }
          return intent;
        })
        .immediate(),
    complete: (intent, reset) =>
      db
        .transaction(() => {
          if (!exists.get(intent.id)) return;
          reset();
          db.prepare(
            "DELETE FROM source_delete_intents WHERE delete_id = ?",
          ).run(intent.id);
        })
        .immediate(),
    async run(intent, work) {
      if (running.has(intent.id)) throw new SourceWriteFencedError(intent.id);
      // Recovery can list several intents before another request completes
      // one of them. A stale listing grants no authority to erase new data.
      if (!exists.get(intent.id)) return null;
      running.add(intent.id);
      try {
        await journal.admission.drain(intent);
        return await work();
      } finally {
        running.delete(intent.id);
      }
    },
  };
  journals.set(db, journal);
  return journal;
}
