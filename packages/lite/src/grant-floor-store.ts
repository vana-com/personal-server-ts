/**
 * Durable grant version floors for PS-Lite (spec/grant-read/), kept in the
 * runtime's state store (IndexedDB on Web, the injected native store on
 * Desktop) so a reload or restart does not reset them. Model config 05 is
 * the rollback a process-memory floor allows.
 *
 * Raises for one key are serialized in-process: the state store has no
 * compare-and-set, and two concurrent read-modify-writes could otherwise
 * store the lower value.
 */
import type {
  GrantFloor,
  GrantFloorStore,
} from "@opendatalabs/personal-server-ts-core/grants";
import type { PsLiteStateStore } from "./state.js";

interface StoredFloor {
  revokedVersion: string;
  registeredVersion: string;
}

const UINT = /^(0|[1-9][0-9]{0,77})$/;

function parse(raw: StoredFloor | null): GrantFloor | null {
  if (
    !raw ||
    typeof raw.revokedVersion !== "string" ||
    typeof raw.registeredVersion !== "string" ||
    !UINT.test(raw.revokedVersion) ||
    !UINT.test(raw.registeredVersion)
  ) {
    return null;
  }
  return {
    revokedVersion: BigInt(raw.revokedVersion),
    registeredVersion: BigInt(raw.registeredVersion),
  };
}

export function createStateStoreGrantFloorStore(
  state: Pick<PsLiteStateStore, "get" | "set">,
): GrantFloorStore {
  const chains = new Map<string, Promise<void>>();
  const keyOf = (owner: string, granteeId: string) =>
    `grant-version-floor-v1:${owner.toLowerCase()}:${granteeId.toLowerCase()}` as const;

  return {
    async get(owner, granteeId) {
      const key = keyOf(owner, granteeId);
      await chains.get(key);
      return parse(await state.get<StoredFloor>(key));
    },
    async raise(owner, granteeId, floor) {
      const key = keyOf(owner, granteeId);
      const prev = chains.get(key) ?? Promise.resolve();
      const next = prev
        .catch(() => undefined)
        .then(async () => {
          const cur = parse(await state.get<StoredFloor>(key)) ?? {
            revokedVersion: 0n,
            registeredVersion: 0n,
          };
          const rev =
            floor.revokedVersion !== undefined &&
            floor.revokedVersion > cur.revokedVersion
              ? floor.revokedVersion
              : cur.revokedVersion;
          const reg =
            floor.registeredVersion !== undefined &&
            floor.registeredVersion > cur.registeredVersion
              ? floor.registeredVersion
              : cur.registeredVersion;
          if (rev === cur.revokedVersion && reg === cur.registeredVersion)
            return;
          await state.set<StoredFloor>(key, {
            revokedVersion: rev.toString(),
            registeredVersion: reg.toString(),
          });
        });
      chains.set(key, next);
      try {
        await next;
      } finally {
        if (chains.get(key) === next) chains.delete(key);
      }
    },
  };
}
