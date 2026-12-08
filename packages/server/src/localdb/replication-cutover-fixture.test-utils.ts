import { expect } from "vitest";
import type { LocalSyncDeps } from "../../../core/src/localdb/deps.js";
import type { LegacyCutoverBasis } from "../../../core/src/localdb/log-cutover-reads.js";
import type {
  StreamLogAcceptance,
  StreamLogAttempt,
} from "../../../core/src/localdb/log-replication-evidence.js";
import type { StreamLogMetadata } from "../../../core/src/stream-sync/log-metadata.js";
import { GatewayPublicationRefusedError } from "../../../core/src/localdb/log-gateway-writer.js";
import {
  AmbiguousRegistryReplyError,
  RegistryBatchLockLimitError,
} from "../../../core/src/stream-sync/ports.js";
import { OWNER, CONTROL, tempDbFile, world } from "./log-world.test-utils.js";

// A cutover host over one fake Gateway, shared by the replication tests that
// need a retained attempt, a lost reply, a head another device moved, or a
// finality that has not arrived.
export async function cutoverFixture(
  writerOptions: Omit<
    Parameters<Awaited<ReturnType<typeof world>>["device"]>[1] & {},
    "dbFile" | "cutover"
  > = {},
) {
  const w = await world({ streams: 1 });
  const objects = new Map<string, Uint8Array>();
  const attempts: StreamLogAttempt[] = [];
  const receipts = new Map<number, StreamLogAcceptance>();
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
        const receipt = receipts.get(position);
        if (receipt?.scope !== scope) return { kind: "absent" };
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
            owner: OWNER,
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
          if (conflicts.delete(attempt.position)) return;
          failedReceipts.delete(attempt.position);
          if (failed.delete(attempt.position)) {
            attempts.push(attempt);
            failedReceipts.set(attempt.position, {
              ...attempt,
              environment: "test",
              acceptedAt: 1000,
              writer: OWNER,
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
          attempts.push(attempt);
          expect(receipts.has(attempt.position)).toBe(false);
          for (const row of attempt.request.rows)
            w.gateway.write(row.scope, row);
          receipts.set(attempt.position, {
            ...attempt,
            environment: "test",
            acceptedAt: 1000,
            writer: OWNER,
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
          });
          if (interrupts.delete(attempt.position))
            throw new AmbiguousRegistryReplyError(
              "reply lost after acceptance",
            );
        },
      },
    },
    reads: {
      async legacyBasis(scope) {
        const row = w.gateway.versions.get(scope)?.at(-1);
        return row
          ? {
              scope,
              position: w.gateway.rowsOf(scope),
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
        const acceptance = receipts.get(1);
        const lifetime = attempts[0]?.control.scope;
        return scope === CONTROL && acceptance && lifetime
          ? { lifetime, acceptance }
          : null;
      },
    },
  };
  const dbFile = tempDbFile();
  const writer = await w.device("writer", {
    ...writerOptions,
    dbFile,
    cutover,
  });
  const peer = (options?: Parameters<typeof w.device>[1]) =>
    w.device("peer", { ...options, cutover });
  return {
    w,
    writer,
    peer,
    attempts,
    sends,
    refusals,
    conflicts,
    failed,
    authority,
    awaitingFinality,
    interrupts,
    drops,
    lockLimited,
    movedHead,
    objects,
    dbFile,
  };
}
