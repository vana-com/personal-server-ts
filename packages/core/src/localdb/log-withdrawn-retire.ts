import type { LocalSyncDeps } from "./deps.js";
import {
  sameHash,
  type StreamLogAcceptance,
} from "./log-replication-evidence.js";

/**
 * The owner deleted the control of a cutover successor whose genesis the
 * Gateway finalized as history only. Nothing stands behind that lifetime, so
 * no Storage erase will ever confirm it: the delete is the end state. Record
 * the control version as the point it ended, so the successor reads as
 * retired and the owner's delete answers not found, not a switch still
 * pending (`isRetired`), and a reconnect starts from it (`log-reconnect.ts`).
 *
 * A genesis the Gateway finalized in full is not touched: its erase is
 * confirmed by the Storage erase (`confirmErased`).
 */
export async function retireWithdrawnSuccessor(
  deps: Pick<LocalSyncDeps, "db" | "replication">,
  lifetime: string,
  version: number,
): Promise<void> {
  const replication = deps.replication;
  if (!replication) return;
  const [cutover] = await deps.db.query<{ acceptance: string }>(
    "SELECT acceptance FROM log_cutovers WHERE lifetime=? AND erased_at_version IS NULL",
    [lifetime],
  );
  if (!cutover) return;
  const genesis = JSON.parse(cutover.acceptance) as StreamLogAcceptance;
  const result = await replication.readSlot({
    scope: genesis.scope,
    position: genesis.position,
    generation: genesis.generation,
    owner: genesis.owner,
  });
  if (
    result.kind !== "receipt" ||
    result.receipt.disposition?.kind !== "history_only" ||
    !sameHash(result.receipt.attemptId, genesis.attemptId) ||
    !(await replication.verifyReceipt(result.receipt)) ||
    !(await replication.verifyFinality(result.receipt))
  )
    return;
  await deps.db.batch([
    {
      // Published too: until it is, the legacy view of a deleted connection
      // would stay readable on a device that never published the successor.
      sql: "UPDATE log_cutovers SET erased_at_version=?, published=1 WHERE lifetime=? AND erased_at_version IS NULL",
      params: [version, lifetime],
    },
  ]);
}
