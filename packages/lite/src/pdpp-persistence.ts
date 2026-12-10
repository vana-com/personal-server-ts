import type {
  AuthorizationSession,
  RecoverySession,
  DeclarationSnapshot,
} from "@opendatalabs/personal-server-ts-core/pdpp";
import type { MemoryRecordSnapshot } from "@opendatalabs/personal-server-ts-core/storage/pdpp-records/memory";

export interface LitePdppBinding {
  sourceId: string;
  instanceId: string;
  method: string;
  snapshot: DeclarationSnapshot;
}

export interface LitePdppStoredState {
  version: 1;
  authorization: Uint8Array;
  sessions: AuthorizationSession[];
  recoverySessions: RecoverySession[];
  bindings: LitePdppBinding[];
  records: MemoryRecordSnapshot;
  blobClaims: [string, string[]][];
  cursorKey: Uint8Array;
  /**
   * Key deriving pairwise identifiers, stored outside the restorable
   * `authorization` blob so restoring that blob alone re-derives the same
   * identifiers. Optional only for states saved before it existed; the
   * next save records the generated key alongside any assignment it made.
   */
  pairwiseKey?: Uint8Array;
}

type LitePdppRead =
  | { kind: "unchanged" }
  | { kind: "loaded"; revision: number; state?: LitePdppStoredState };

export interface LitePdppPersistence {
  /** Read the last committed state if it differs from the caller's revision. */
  load(owner: string, revision: number): Promise<LitePdppRead>;
  /** Commit atomically only if the supplied revision is still current. */
  save(
    owner: string,
    expectedRevision: number,
    state: LitePdppStoredState,
  ): Promise<boolean>;
}

export function createIndexedDbLitePdppPersistence(
  dbName: string,
): LitePdppPersistence {
  const storeName = "pdpp";
  async function open(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(dbName, 1);
      let blocked = false;
      request.onupgradeneeded = () =>
        request.result.createObjectStore(storeName);
      request.onsuccess = () => {
        if (blocked) request.result.close();
        else resolve(request.result);
      };
      request.onerror = () => reject(request.error);
      request.onblocked = () => {
        blocked = true;
        reject(new Error("PDPP database open blocked"));
      };
    });
  }

  return {
    async load(owner, revision) {
      const db = await open();
      try {
        return await new Promise<LitePdppRead>((resolve, reject) => {
          const tx = db.transaction(storeName, "readonly");
          const store = tx.objectStore(storeName);
          const head = store.get([owner, "revision"]);
          let result: LitePdppRead;
          head.onsuccess = () => {
            const current: number = head.result ?? 0;
            if (current === revision) result = { kind: "unchanged" };
            else {
              const body = store.get([owner, "state"]);
              body.onsuccess = () => {
                result = {
                  kind: "loaded",
                  revision: current,
                  state: body.result,
                };
              };
            }
          };
          tx.oncomplete = () => resolve(result);
          tx.onabort = () =>
            reject(tx.error ?? new Error("PDPP state read aborted"));
        });
      } finally {
        db.close();
      }
    },
    async save(owner, expectedRevision, state) {
      const db = await open();
      try {
        return await new Promise<boolean>((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite", {
            durability: "strict",
          });
          const store = tx.objectStore(storeName);
          const head = store.get([owner, "revision"]);
          let saved = false;
          head.onsuccess = () => {
            if ((head.result ?? 0) !== expectedRevision) return;
            store.put(state, [owner, "state"]);
            store.put(expectedRevision + 1, [owner, "revision"]);
            saved = true;
          };
          tx.oncomplete = () => resolve(saved);
          tx.onabort = () =>
            reject(tx.error ?? new Error("PDPP state write aborted"));
        });
      } finally {
        db.close();
      }
    },
  };
}
