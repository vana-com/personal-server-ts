import { randomBytes } from "node:crypto";
import { chmodSync, readFileSync, statSync, writeFileSync } from "node:fs";
import Database from "better-sqlite3";
import { initializePdppAuthStore, type PdppAuthStore } from "./auth-state.js";
import type { AnchorIo, PendingJournalIo } from "./history.js";
import { defaultAnchorIo, defaultPendingJournalIo } from "./history-node.js";

export * from "./auth-state.js";

export interface OpenPdppAuthStoreOptions {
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
  /**
   * 32-byte key deriving pairwise identifiers, held outside the restorable
   * authorization database. Defaults to the key file at `pairwiseKeyPath`;
   * null refuses new pairwise assignments (existing ones stay readable).
   * An in-memory database, which cannot be restored, gets an ephemeral key.
   */
  pairwiseKey?: Uint8Array | null;
  /**
   * Key file holding the pairwise derivation key. Defaults to
   * `<dbPath>.pairwise-key`, beside (not inside) the database, so restoring
   * the database alone cannot change an assigned identifier. Created
   * owner-only (0600) when absent; null disables the file.
   */
  pairwiseKeyPath?: string | null;
  onUnverifiableActiveGrants?: (count: number) => void;
}

/**
 * Load the pairwise derivation key, creating it owner-only when absent.
 * A present but unreadable, wrong-length, or other-readable key is never
 * silently replaced: replacing it would change every identifier a later
 * restore re-derives. Instead no key is returned and new assignments are
 * refused until the owner supplies the retained key.
 */
function loadOrCreatePairwiseKey(path: string): Uint8Array | undefined {
  const readValid = (): Uint8Array | undefined => {
    try {
      const existing = readFileSync(path);
      return existing.byteLength === 32 ? existing : undefined;
    } catch {
      return undefined;
    }
  };
  let mode: number;
  try {
    mode = statSync(path).mode;
  } catch {
    const key = randomBytes(32);
    try {
      writeFileSync(path, key, { mode: 0o600, flag: "wx" });
      return key;
    } catch {
      // Another opener may have won the race; use its key if it is valid.
      return readValid();
    }
  }
  if ((mode & 0o077) !== 0) {
    try {
      chmodSync(path, 0o600);
    } catch {
      return undefined;
    }
  }
  return readValid();
}

/**
 * The connection settings that make a confirmed commit survive power loss.
 *
 * Transactions here express atomicity guarantees; a torn write would defeat
 * exactly the single-use and code-consumption invariants they protect, so
 * `synchronous = FULL`. SQLite's `synchronous` only decides when it asks the
 * operating system to flush. On macOS an ordinary `fsync()` does not make the
 * drive write its own cache; SQLite does that only through `F_FULLFSYNC`, which
 * it uses when the `fullfsync` flag is on, and the flag is off by default
 * (https://www.sqlite.org/pragma.html#pragma_fullfsync). better-sqlite3 does not
 * turn it on. The flag has no effect on other platforms.
 */
export function applyDurabilityPragmas(db: Database.Database): void {
  db.pragma("journal_mode = WAL");
  db.pragma("synchronous = FULL");
  db.pragma("fullfsync = ON");
}

export function openPdppAuthStore(
  dbPath: string,
  options: OpenPdppAuthStoreOptions = {},
): PdppAuthStore {
  const db = new Database(dbPath);
  applyDurabilityPragmas(db);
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
  const pairwiseKey =
    options.pairwiseKey !== undefined
      ? (options.pairwiseKey ?? undefined)
      : options.pairwiseKeyPath === null
        ? undefined
        : inMemory
          ? randomBytes(32)
          : loadOrCreatePairwiseKey(
              options.pairwiseKeyPath ?? `${dbPath}.pairwise-key`,
            );
  return initializePdppAuthStore(db, {
    ...(options.onUnverifiableActiveGrants && {
      onUnverifiableActiveGrants: options.onUnverifiableActiveGrants,
    }),
    ...(pairwiseKey && { pairwiseKey }),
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
