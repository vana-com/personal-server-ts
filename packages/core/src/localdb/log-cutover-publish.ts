import type { SqlReader, SqlStatement } from "./driver.js";
import { pinGenesisCursorHorizon } from "./log-cutover-cursors.js";
import type { StreamLogAcceptance } from "./log-replication-evidence.js";

/**
 * Publish a staged successor in the transaction that installs its verified
 * genesis view, so a read never lands on an empty successor. Until then every
 * read keeps the write-fenced legacy view. A provisionally accepted genesis
 * publishes the successor; a finalized one also pins the genesis cursor
 * horizon in the same transaction, because only a finalized change clock can
 * carry a legacy cursor across the switch.
 */
export async function publishSuccessor(
  db: SqlReader,
  successor: string,
  receipt: StreamLogAcceptance,
  view: "accepted" | "finalized",
): Promise<SqlStatement[]> {
  return [
    ...(view === "finalized"
      ? await pinGenesisCursorHorizon(db, successor, receipt)
      : []),
    {
      sql: "UPDATE log_cutovers SET published=1 WHERE lifetime=? AND published=0",
      params: [successor],
    },
  ];
}
