/**
 * Durable grant version floors for PS-Lite (spec/grant-read/), kept in the
 * runtime's state store (IndexedDB on Web, the injected native store on
 * Desktop) so a reload or restart does not reset them. Model config 05 is
 * the rollback a process-memory floor allows.
 *
 * The state store has no compare-and-set, so a read-modify-write is
 * serialized: in-process by a per-key promise chain, and across tabs and
 * workers of one origin by the Web Locks API when the host has it. Without
 * Web Locks (some native hosts), two runtimes on one store could still lose
 * an update; one runtime per store is the supported shape there.
 *
 * A stored value that does not parse refuses (GrantFloorCorruptError); it
 * never reads as "no floor", which would let the next raise lower it.
 */
import {
  createGrantAuthenticity,
  type GrantAuthenticityPort,
  decodeFloor,
  encodeFloor,
  maxFloor,
  GrantFloorCorruptError,
  type GrantFloor,
  type GrantFloorStore,
} from "@opendatalabs/personal-server-ts-core/grants";
import type { PsLiteStateStore } from "./state.js";

interface LockManagerLike {
  request<T>(name: string, cb: () => Promise<T>): Promise<T>;
}

function webLocks(): LockManagerLike | null {
  const locks = (globalThis as { navigator?: { locks?: unknown } }).navigator
    ?.locks as LockManagerLike | undefined;
  return locks && typeof locks.request === "function" ? locks : null;
}

function parse(raw: unknown): GrantFloor | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== "string") throw new GrantFloorCorruptError();
  return decodeFloor(raw);
}

export function createStateStoreGrantFloorStore(
  state: Pick<PsLiteStateStore, "get" | "set">,
  options: { locks?: LockManagerLike | null } = {},
): GrantFloorStore {
  const locks = options.locks === undefined ? webLocks() : options.locks;
  const chains = new Map<string, Promise<unknown>>();
  const keyOf = (owner: string, granteeId: string) =>
    `grant-version-floor-v2:${owner.toLowerCase()}:${granteeId.toLowerCase()}` as const;

  return {
    async get(owner, granteeId) {
      const key = keyOf(owner, granteeId);
      await chains.get(key)?.catch(() => undefined);
      return parse(await state.get<string>(key));
    },
    async raise(owner, granteeId, floor) {
      const key = keyOf(owner, granteeId);
      const rmw = async (): Promise<GrantFloor> => {
        const cur = parse(await state.get<string>(key));
        const merged = maxFloor(cur, floor);
        const encoded = encodeFloor(merged);
        if (!cur || encodeFloor(cur) !== encoded) {
          await state.set<string>(key, encoded);
        }
        return merged;
      };
      const prev = chains.get(key) ?? Promise.resolve();
      const next = prev
        .catch(() => undefined)
        .then(() => (locks ? locks.request(key, rmw) : rmw()));
      chains.set(key, next);
      try {
        return await next;
      } finally {
        if (chains.get(key) === next) chains.delete(key);
      }
    },
  };
}

/**
 * The grant authenticity port for a PS-Lite host that builds its own
 * `dataReadPolicyPorts` (Web, Mobile): durable floors in the host's state
 * store, and this server's identity key as the one accepted delegate.
 * Hosts must not use an in-memory floor store (config 05: rollback after a
 * reload) or the test double.
 */
export function createPsLiteGrantAuthenticity(options: {
  stateStore: Pick<PsLiteStateStore, "get" | "set">;
  gatewayConfig: Parameters<typeof createGrantAuthenticity>[0]["gatewayConfig"];
  serverAddress?: string;
}): GrantAuthenticityPort {
  return createGrantAuthenticity({
    gatewayConfig: options.gatewayConfig,
    delegates: options.serverAddress ? [options.serverAddress] : [],
    floors: createStateStoreGrantFloorStore(options.stateStore),
  });
}
