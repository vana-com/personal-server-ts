import { RegistryUnavailableError } from "../stream-sync/ports.js";
import type { SqlDriver } from "./driver.js";
import type { HostedSourcePosition } from "./hosted-reader.js";
import { installReadSuccessor } from "./log-cutover-install.js";
import type { StreamLogSuccessor } from "./log-successor-read.js";
import { LogObservationChanged } from "./log-observation.js";
import {
  installReconnect,
  reconnectScope,
  verifiedReconnect,
} from "./log-reconnect-evidence.js";
import {
  sameHash,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";
import { connectionQueue } from "./queue.js";

/**
 * What a hosted reader needs to follow a source that moved to record
 * replication. The Gateway keeps listing the old connection beside the new one,
 * so without this both look like sources.
 */
export interface HostedMovesPort {
  /** The connection that took over, checked, or null: this one did not move. */
  successor(
    legacyScope: string,
    signal?: AbortSignal,
  ): Promise<StreamLogSuccessor | null>;
  readonly evidence: StreamLogReplicationEvidence;
}

type Reached = Pick<
  HostedSourcePosition,
  "controlVersion" | "logPosition" | "logHash"
>;

interface Move {
  readonly to: string;
  readonly attemptId: string;
  /** How far the old connection had come when the new one took over. */
  readonly end: Reached;
  /** Nothing can take it back any more, so the Gateway is not asked again. */
  isFinal: boolean;
}

/** Is `position` at `floor` or past it? A new lifetime counts its log anew. */
function reaches(position: Reached, floor: Reached): boolean {
  if (position.controlVersion !== floor.controlVersion)
    return position.controlVersion > floor.controlVersion;
  if (position.logPosition !== floor.logPosition)
    return position.logPosition > floor.logPosition;
  return (
    !position.logHash ||
    !floor.logHash ||
    sameHash(position.logHash, floor.logHash)
  );
}

export type HostedMoves = ReturnType<typeof createHostedMoves>;

export function createHostedMoves(input: {
  readonly db: SqlDriver;
  readonly owner: `0x${string}`;
  readonly port: HostedMovesPort;
  readonly signal: AbortSignal;
  /** Run `change` while nothing loads these connections and no copy is held. */
  readonly replace: (
    ids: readonly string[],
    change: () => Promise<void>,
  ) => Promise<void>;
  /** This connection took over from another one. */
  readonly onSuccessor: (id: string) => void;
  /** The Gateway took back the only evidence that this connection exists. */
  readonly onWithdrawn: (id: string) => void;
}) {
  const { db, port, signal, replace } = input;
  /** By the connection that moved. */
  const moves = new Map<string, Move>();
  /** The connection each successor took over from. */
  const before = new Map<string, string>();
  const furthest = new Map<string, HostedSourcePosition>();
  const read = new Set<string>();
  // Answers can arrive out of order. The one asked for last counts.
  const answered = new Map<string, number>();
  const turns = connectionQueue();
  let clock = 0;

  const predecessors = (id: string): string[] => {
    const found: string[] = [];
    for (let at = before.get(id); at; at = before.get(at)) found.push(at);
    return found;
  };

  async function withdraw(id: string): Promise<void> {
    const { to } = moves.get(id)!;
    if (moves.has(to)) await withdraw(to);
    await replace([id, to], async () => {
      await db.batch([
        { sql: "DELETE FROM log_cutovers WHERE legacy_id=?", params: [id] },
        {
          sql: "DELETE FROM connections WHERE connection_id IN (?,?)",
          params: [id, to],
        },
      ]);
      moves.delete(id);
      before.delete(to);
      input.onWithdrawn(to);
    });
  }

  function record(
    connector: string,
    id: string,
    asked: number,
    next: (Omit<Move, "isFinal"> & { install(): Promise<void> }) | null,
  ): Promise<void> {
    return turns.run(connector, "end", async () => {
      const held = moves.get(id);
      if (held?.isFinal || asked < (answered.get(id) ?? 0)) return;
      answered.set(id, asked);
      if (held?.to === next?.to && held?.attemptId === next?.attemptId) return;
      if (held) await withdraw(id);
      if (!next) return;
      const { to, attemptId, end, install } = next;
      await replace([id, to], async () => {
        await install();
        moves.set(id, { to, attemptId, end, isFinal: false });
        before.set(to, id);
        input.onSuccessor(to);
      });
    });
  }

  async function askSuccessor(connector: string, id: string): Promise<void> {
    const asked = ++clock;
    const successor = await port.successor(id, signal);
    const cutover = successor?.acceptance.cutover;
    if (successor && !cutover) throw new Error("Invalid successor binding");
    await record(
      connector,
      id,
      asked,
      successor && {
        to: successor.lifetime,
        attemptId: successor.acceptance.attemptId,
        end: {
          controlVersion: cutover!.control.position,
          logPosition: cutover!.head.position,
          logHash: cutover!.head.dataHash,
        },
        install: () => installReadSuccessor(db, id, successor),
      },
    );
  }

  /** The connection that continues `id` after an erase, if the owner made one. */
  async function followReconnect(
    connector: string,
    id: string,
    controls: ReadonlyMap<string, HostedControl>,
  ): Promise<string | undefined> {
    const held = moves.get(id);
    if (held?.isFinal) return held.to;
    const control = controls.get(id);
    if (!control?.isDeleted) return undefined;
    const { ns, lifetime, log } = reconnectScope(
      connector,
      id,
      control.version,
    );
    const asked = ++clock;
    if (!controls.has(lifetime)) {
      if (held) await record(connector, id, asked, null);
      return undefined;
    }
    const slot = { owner: input.owner, scope: log, position: 1, generation: 1 };
    const evidence = await port.evidence.readSlot(slot, undefined, signal);
    if (evidence.kind === "unknown")
      throw new RegistryUnavailableError(
        "No answer about a reconnected source",
      );
    const receipt = await verifiedReconnect(
      port.evidence,
      slot,
      lifetime,
      evidence,
    );
    // It is listed, so it stood when the Gateway was asked for the list.
    if (!receipt) throw new LogObservationChanged();
    await record(connector, id, asked, {
      to: lifetime,
      attemptId: receipt.attemptId,
      end: { controlVersion: control.version, logPosition: 0 },
      install: () => installReconnect(db, connector, ns, lifetime, id, receipt),
    });
    return moves.get(id)?.to;
  }

  const successorOf = (id: string): string | undefined => moves.get(id)?.to;

  return {
    successorOf,
    isSuccessor: (id: string): boolean => before.has(id),
    /** The connection that serves what `id` once did. */
    current(id: string): string {
      let at = id;
      for (let to = successorOf(at); to; to = successorOf(at)) at = to;
      return at;
    },

    /**
     * Learn how the listed connections of one connector follow each other. It
     * asks nothing for a connector with one connection, nor about a move that
     * is final. A question that has no answer throws: the old connection looks
     * complete and is out of date, so it is no substitute.
     */
    async follow(
      connector: string,
      controls: ReadonlyMap<string, HostedControl>,
    ): Promise<void> {
      await Promise.all(
        [...controls.keys()]
          .filter(
            (id) =>
              !before.has(id) &&
              !moves.get(id)?.isFinal &&
              (controls.size > 1 || moves.has(id)),
          )
          .map((id) => askSuccessor(connector, id)),
      );
      const first = [...controls.keys()].filter((id) => {
        const from = before.get(id);
        return from !== undefined && !before.has(from);
      });
      for (const id of first)
        for (let at: string | undefined = id; at;)
          at = await followReconnect(connector, at, controls);
    },

    /** The first entry of this successor is final, so what led to it is. */
    settle(id: string): void {
      for (const from of predecessors(id)) moves.get(from)!.isFinal = true;
    },

    /** Remember how far a connection was read, for when it moves. */
    saw(id: string, position: HostedSourcePosition): void {
      const known = furthest.get(id);
      if (!known || reaches(position, known)) furthest.set(id, position);
    },
    /** What `id` took over from and whose saved position was not read yet. */
    unread: (id: string): string[] =>
      predecessors(id).filter((from) => !read.has(from)),
    markRead: (ids: readonly string[]) => ids.forEach((id) => read.add(id)),

    /** Did an earlier read see more of an old connection than what moved? */
    lostBefore: (id: string): boolean =>
      predecessors(id).some((from) => {
        const known = furthest.get(from);
        return known !== undefined && !reaches(moves.get(from)!.end, known);
      }),
    /** Does what `id` took over reach this floor on an old connection? */
    keeps(id: string, from: string, floor: HostedSourcePosition): boolean {
      return (
        !predecessors(id).includes(from) || reaches(moves.get(from)!.end, floor)
      );
    },
  };
}

export interface HostedControl {
  readonly version: number;
  readonly isDeleted: boolean;
}

/** Only the methods that read, whatever object the host passed. */
export function readingEvidence(
  evidence: StreamLogReplicationEvidence,
  until: <T>(work: Promise<T>) => Promise<T>,
): StreamLogReplicationEvidence {
  return {
    environment: evidence.environment,
    readSlot: (slot, attemptId, signal) =>
      until(evidence.readSlot(slot, attemptId, signal)),
    // Only a device that writes asks for the head, to settle its own attempt.
    readHead: async () => ({ kind: "unknown" }),
    verifyReceipt: (receipt) => evidence.verifyReceipt(receipt),
    verifyFinality: (receipt) => until(evidence.verifyFinality(receipt)),
    writerAuthority: (receipt) => until(evidence.writerAuthority(receipt)),
  };
}
