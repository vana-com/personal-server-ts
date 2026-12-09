import Database from "better-sqlite3";
import { initializePdppAuthStore, type PdppAuthStore } from "./auth-state.js";
import type { AnchorIo, PendingJournalIo } from "./history.js";
import { defaultAnchorIo, defaultPendingJournalIo } from "./history-node.js";

export * from "./auth-state.js";

export interface OpenPdppAuthStoreOptions {
  now?: () => Date;
  /**
   * The lifecycle-durability anchor file (history.ts). Defaults to
   * `<dbPath>.history-anchor.json`; null disables restore detection. An
   * in-memory database has no anchor.
   */
  anchorPath?: string | null;
  /** Owner actions accepted while the history is unavailable (L1827). */
  pendingJournalPath?: string | null;
  anchorIo?: AnchorIo;
  pendingJournalIo?: PendingJournalIo;
}

export function openPdppAuthStore(
  dbPath: string,
  options: OpenPdppAuthStoreOptions = {},
): PdppAuthStore {
  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  // Transactions here express atomicity guarantees; a torn write would defeat
  // exactly the single-use and code-consumption invariants they protect.
  db.pragma("synchronous = FULL");
  db.pragma("foreign_keys = ON");
  const inMemory = dbPath === ":memory:" || dbPath === "";
  const anchorPath =
    options.anchorPath !== undefined
      ? options.anchorPath
      : inMemory
        ? null
        : `${dbPath}.history-anchor.json`;
  const journalPath =
    options.pendingJournalPath !== undefined
      ? options.pendingJournalPath
      : inMemory
        ? null
        : `${dbPath}.pending-owner-actions.jsonl`;
  return initializePdppAuthStore(db, {
    ...(options.now && { now: options.now }),
    ...(anchorPath && {
      anchor: { path: anchorPath, io: options.anchorIo ?? defaultAnchorIo },
    }),
    ...(journalPath && {
      pendingJournal: {
        path: journalPath,
        io: options.pendingJournalIo ?? defaultPendingJournalIo,
      },
    }),
  });
}
