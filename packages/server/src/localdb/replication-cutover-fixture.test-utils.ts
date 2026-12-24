import { expect } from "vitest";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type {
  LegacyCutoverBasis,
  StreamLogSuccessor,
} from "../../../core/src/localdb/log-cutover-reads.js";
import type {
  StreamLogAcceptance,
  StreamLogAttempt,
} from "../../../core/src/localdb/log-replication-evidence.js";
import type { StreamLogMetadata } from "../../../core/src/stream-sync/log-metadata.js";
import { GatewayPublicationRefusedError } from "../../../core/src/localdb/log-publication-refusal.js";
import {
  AmbiguousRegistryReplyError,
  RegistryBatchLockLimitError,
} from "../../../core/src/stream-sync/ports.js";
import type { createFakeGateway } from "./fake-gateway.js";
import { OWNER, tempDbFile, world } from "./log-world.test-utils.js";

/** The moves of one owner's sources, on the rows of a fake Gateway. */
export function createFakeCutover({
  gateway,
  owner,
  writer = owner,
}: {
  readonly gateway: ReturnType<typeof createFakeGateway>;
  readonly owner: `0x${string}`;
  readonly writer?: `0x${string}`;
}) {
  const objects = new Map<string, Uint8Array>();
  const attempts: StreamLogAttempt[] = [];
  const slotKey = (scope: string, position: number) => `${scope}#${position}`;
  const receipts = new Map<string, StreamLogAcceptance>();
  /** The Gateway's one successor of a legacy control: the first genesis it accepted. */
  const successors = new Map<string, StreamLogSuccessor>();
  /** Slots (`slotKey`) the chain finalized as a conflict: another claimant won. */
  const conflicted = new Set<string>();
  /** Slots (`slotKey`) finalized as history only: the writer was not live at finality. */
  const historyOnly = new Set<string>();
  /** Positions whose submission the Gateway receives but answers only later (`land`). */
  const holds = new Set<number>();
  const held: StreamLogAttempt[] = [];
  const interrupts = new Set<number>();
  /** Positions whose submission never reaches the Gateway (a crash before send). */
  const drops = new Set<number>();
  /** Positions the Gateway refuses with 422 batch_lock_limit. */
  const lockLimited = new Set<number>();
  /** A one-shot head another device has already moved past our predecessor. */
  const movedHead: { position?: number } = {};
  const awaitingFinality = new Set<number>();
  /** Positions the Gateway refuses with a typed, permanent answer. */
  const refusals = new Set<number>();
  /** Positions the Gateway refuses with 413: the request is too large. */
  const tooLarge = new Set<number>();
  /** While `down`, the Gateway cannot be reached to name a successor. */
  const outage = { down: false };
  /** Positions the Gateway answers with an ordinary conflict: no write, no throw. */
  const conflicts = new Set<number>();
  /**
   * Positions whose first submission the Gateway accepts and then marks
   * `failed`: its slot stays empty and its own receipt reads as retryable,
   * though the reply is lost.
   */
  const failed = new Set<number>();
  const failedReceipts = new Map<number, StreamLogAcceptance>();
  /** The seed writer's authority: `revoked` withdraws its unfinalized genesis. */
  const authority = { revoked: false };
  /** Every call of `submit`, whatever came of it. */
  const sends: StreamLogAttempt[] = [];
  /** The Gateway accepts an attempt: it writes the rows and signs the receipt. */
  function accept(attempt: StreamLogAttempt) {
    attempts.push(attempt);
    expect(receipts.has(slotKey(attempt.scope, attempt.position))).toBe(false);
    for (const row of attempt.request.rows) gateway.write(row.scope, row);
    const acceptance: StreamLogAcceptance = {
      ...attempt,
      environment: "test",
      acceptedAt: 1000,
      writer,
      signature: "0xface",
      disposition: {
        kind: "finalized",
        block: { number: attempt.position, hash: "0xface" },
        signature: "0xface",
      },
      members: attempt.request.rows.map((row) => ({
        scope: row.scope,
        position: Number(row.expectedVersion),
        dataHash: row.dataHash,
        metadataHash: row.metadataHash,
      })),
    };
    receipts.set(slotKey(attempt.scope, attempt.position), acceptance);
    if (attempt.cutover && !successors.has(attempt.cutover.control.scope))
      successors.set(attempt.cutover.control.scope, {
        lifetime: attempt.control.scope,
        acceptance,
      });
    return acceptance;
  }
  /**
   * The chain finalizes `loser`'s slot as a conflict: another claimant holds
   * it, so the loser's rows never become canonical and are no longer listed.
   */
  function lose(loser: StreamLogAttempt) {
    conflicted.add(slotKey(loser.scope, loser.position));
    for (const row of loser.request.rows) {
      // The legacy control stays as the winner's claim advanced it.
      if (row.scope === loser.cutover?.control.scope) continue;
      const rows = gateway.versions.get(row.scope);
      const at = rows?.findIndex((v) => v.signature === row.signature) ?? -1;
      if (rows && at >= 0) rows.splice(at, 1);
      if (rows && !rows.length) gateway.versions.delete(row.scope);
    }
  }
  const cutover: NonNullable<LocalSyncDeps["cutover"]> = {
    replication: {
      environment: "test",
      custody: (lifetime) => ({
        async create(ref, bytes) {
          const key = `${lifetime}/${ref.cipherSha256}`;
          const old = objects.get(key);
          if (old) expect(old).toEqual(bytes);
          else objects.set(key, bytes);
        },
        async get(ref) {
          return objects.get(`${lifetime}/${ref.cipherSha256}`) ?? null;
        },
      }),
      async readSlot({ scope, position }, attemptId) {
        const lost = failedReceipts.get(position);
        // The Gateway names the failed row only to its own attempt.
        if (lost?.scope === scope && lost.attemptId === attemptId)
          return {
            kind: "receipt",
            receipt: lost,
            retryable: true,
            metadata: attempts
              .find((a) => a.attemptId === lost.attemptId)
              ?.request.rows.find((row) => row.scope === scope)?.metadata,
          };
        const stored = receipts.get(slotKey(scope, position));
        if (stored?.scope !== scope) return { kind: "absent" };
        const settled = conflicted.has(slotKey(scope, position))
          ? "conflict"
          : historyOnly.has(slotKey(scope, position))
            ? "history_only"
            : undefined;
        const receipt: StreamLogAcceptance = settled
          ? {
              ...stored,
              disposition: {
                kind: settled,
                block: { number: position, hash: "0xface" },
                signature: "0xface",
              },
            }
          : stored;
        return {
          kind: "receipt",
          receipt,
          metadata: attempts
            .find((a) => a.attemptId === receipt.attemptId)
            ?.request.rows.find((row) => row.scope === scope)?.metadata,
        };
      },
      async readHead(scope) {
        const top = [...receipts.values()]
          .filter((receipt) => receipt.scope === scope)
          .sort((a, b) => b.position - a.position)[0];
        const moved = movedHead.position;
        delete movedHead.position;
        const member = top?.members.find((row) => row.scope === scope);
        const zero = `0x${"00".repeat(32)}`;
        return {
          kind: "head",
          head: {
            owner,
            scope,
            position: moved ?? top?.position ?? 0,
            dataHash: member?.dataHash ?? zero,
            metadataHash: member?.metadataHash ?? zero,
            attemptId:
              moved === undefined
                ? (top?.attemptId ?? null)
                : `0x${"77".repeat(32)}`,
            state: top ? "finalized" : "absent",
            issuedAt: Date.now(),
          },
        };
      },
      async verifyReceipt(receipt) {
        return receipt.signature === "0xface";
      },
      async verifyFinality(receipt) {
        return (
          !awaitingFinality.has(receipt.position) &&
          receipt.disposition?.block.number === receipt.position
        );
      },
      async writerAuthority() {
        return authority.revoked ? "revoked" : "current";
      },
      writer: {
        async canSubmit() {
          return true;
        },
        async submit(attempt) {
          sends.push(attempt);
          if (refusals.delete(attempt.position))
            throw new GatewayPublicationRefusedError(
              403,
              "writer-unauthorised",
            );
          if (tooLarge.delete(attempt.position))
            throw new GatewayPublicationRefusedError(413, "request-too-large");
          if (conflicts.delete(attempt.position)) return;
          failedReceipts.delete(attempt.position);
          if (failed.delete(attempt.position)) {
            attempts.push(attempt);
            failedReceipts.set(attempt.position, {
              ...attempt,
              environment: "test",
              acceptedAt: 1000,
              writer,
              signature: "0xface",
              members: attempt.request.rows.map((row) => ({
                scope: row.scope,
                position: Number(row.expectedVersion),
                dataHash: row.dataHash,
                metadataHash: row.metadataHash,
              })),
            });
            throw new AmbiguousRegistryReplyError("reply lost, row failed");
          }
          if (lockLimited.delete(attempt.position))
            throw new RegistryBatchLockLimitError(30, 24);
          if (drops.delete(attempt.position))
            throw new AmbiguousRegistryReplyError("lost before the Gateway");
          if (holds.delete(attempt.position)) {
            held.push(attempt);
            throw new AmbiguousRegistryReplyError("answered later");
          }
          accept(attempt);
          if (interrupts.delete(attempt.position))
            throw new AmbiguousRegistryReplyError(
              "reply lost after acceptance",
            );
        },
      },
    },
    reads: {
      async legacyBasis(scope) {
        const row = gateway.versions.get(scope)?.at(-1);
        return row
          ? {
              scope,
              position: gateway.rowsOf(scope),
              dataHash: row.dataHash,
              metadataHash: row.metadataHash,
              metadata: null,
              finalized: true,
              blockNumber: 42,
              observedAt: "2026-12-08T00:00:00.000Z",
            }
          : null;
      },
      async repairLegacyBasis(
        head: LegacyCutoverBasis,
        metadata: StreamLogMetadata,
      ) {
        return { ...head, metadata };
      },
      async successor(scope) {
        if (outage.down) throw new Error("Gateway unreachable");
        return successors.get(scope) ?? null;
      },
    },
  };
  return {
    cutover,
    attempts,
    sends,
    refusals,
    tooLarge,
    outage,
    conflicts,
    failed,
    authority,
    awaitingFinality,
    interrupts,
    drops,
    lockLimited,
    movedHead,
    /** Another claimant's genesis won: `lose(loser)` and `successors.set(...)`. */
    successors,
    conflicted,
    historyOnly,
    lose,
    holds,
    held,
    accept,
    slotKey,
    objects,
  };
}

// A cutover host over one fake Gateway, shared by the replication tests that
// need a retained attempt, a lost reply, a head another device moved, or a
// finality that has not arrived.
export async function cutoverFixture(
  writerOptions: Omit<
    Parameters<Awaited<ReturnType<typeof world>>["device"]>[1] & {},
    "dbFile" | "cutover"
  > = {},
  worldOptions: {
    readonly partTargetBytes?: number;
    readonly streams?: number;
  } = {},
) {
  const w = await world({ streams: 1, ...worldOptions });
  const { cutover, ...moves } = createFakeCutover({
    gateway: w.gateway,
    owner: OWNER,
  });
  const dbFile = tempDbFile();
  const writer = await w.device("writer", {
    ...writerOptions,
    dbFile,
    cutover,
  });
  const peer = (options?: Parameters<typeof w.device>[1]) =>
    w.device("peer", { ...options, cutover });
  return { w, writer, peer, dbFile, ...moves };
}
