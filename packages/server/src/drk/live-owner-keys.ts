import type { Keyring, StreamRoot } from "@opendatalabs/vana-sdk/node";

/** What `/health` and the stanza route report about the DRK (null without one). */
export interface DrkStatus {
  drkId: string;
  active: boolean;
  streamRoot: StreamRoot;
  /**
   * The server booted with no owner key, so sync, additions, replication,
   * stream-sync and MCP state were never built: the keys are held but nothing
   * reads or writes with them until a restart.
   */
  restartRequired: boolean;
}

/**
 * The owner's keys for this process, swappable while it runs.
 *
 * `keyring` is a live view: every read of a field returns the current key, so
 * a reader handed this object at boot uses the keys of a stanza delivered
 * later. `drkActive` is the writer flag (spec 4.9: write under the DRK only
 * while the stanza says active).
 */
export interface LiveOwnerKeys {
  readonly keyring: Keyring;
  readonly drkActive: boolean;
  /** Whether bootstrap built the key-dependent services with these keys. */
  readonly servicesStarted: boolean;
  status(): DrkStatus | null;
  replace(keyring: Keyring, drkActive: boolean): void;
}

export function createLiveOwnerKeys(
  initial: Keyring,
  drkActive: boolean,
  options: { servicesStarted?: boolean } = {},
): LiveOwnerKeys {
  const servicesStarted = options.servicesStarted ?? true;
  let current = initial;
  let active = drkActive && initial.drk !== undefined;
  const keyring: Keyring = {
    get drk() {
      return current.drk;
    },
    get drkId() {
      return current.drkId;
    },
    get legacyMasterSig() {
      return current.legacyMasterSig;
    },
    get streamRoot() {
      return current.streamRoot;
    },
  };
  return {
    keyring,
    get drkActive() {
      return active;
    },
    servicesStarted,
    status() {
      if (!current.drk || !current.drkId) return null;
      return {
        drkId: current.drkId,
        active,
        streamRoot: current.streamRoot ?? "drk",
        restartRequired: !servicesStarted,
      };
    },
    replace(next, nextActive) {
      if (nextActive && !next.drk) {
        throw new Error("An active DRK writer needs a keyring with a DRK");
      }
      current = next;
      active = nextActive;
    },
  };
}
