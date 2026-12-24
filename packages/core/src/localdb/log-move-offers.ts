import type {
  SeedReplicationLifetime,
  SeedReplicationLifetimeResult,
  StreamSyncReplicationHost,
} from "./replication-host.js";

const FIRST_WAIT_MS = 60_000;
const LONGEST_WAIT_MS = 60 * 60_000;

export interface MoveOffersInput {
  /** The connected sources that may still have to move to record replication. */
  readonly unmoved: () => Promise<readonly string[]>;
  readonly offer: NonNullable<StreamSyncReplicationHost["activateConnection"]>;
  readonly seed: SeedReplicationLifetime;
  readonly now: () => number;
  readonly stopped: () => boolean;
  readonly onError: (connectionId: string, error: unknown) => void;
}

/**
 * Offers each unmoved source a move. A caller runs it at start and after each
 * full sync: a source that is offline or not final yet is offered again, after
 * a wait that doubles. A moved or refused source is done until restart.
 */
export function createMoveOffers(input: MoveOffersInput): () => Promise<void> {
  const held = new Map<string, { until: number; wait: number }>();
  let running: Promise<void> | undefined;

  const offerOne = async (connectionId: string) => {
    let result: SeedReplicationLifetimeResult | undefined;
    try {
      await input.offer({
        connectionId,
        seedReplicationLifetime: async (asked) =>
          (result = await input.seed(asked)),
      });
    } catch (error) {
      input.onError(connectionId, error);
    }
    const prior = held.get(connectionId)?.wait;
    const wait = prior ? Math.min(prior * 2, LONGEST_WAIT_MS) : FIRST_WAIT_MS;
    const answered = result?.kind === "activated" || result?.kind === "refused";
    const until = answered ? Infinity : input.now() + wait;
    held.set(connectionId, { until, wait });
  };

  const pass = async () => {
    for (const connectionId of await input.unmoved()) {
      if (input.stopped()) return;
      if (input.now() < (held.get(connectionId)?.until ?? 0)) continue;
      await offerOne(connectionId);
    }
  };

  return () =>
    (running ??= pass().finally(() => {
      running = undefined;
    }));
}
