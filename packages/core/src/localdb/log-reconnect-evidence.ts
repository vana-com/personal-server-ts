import {
  controlScope,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { ciphertextSha256 } from "../stream-sync/log-metadata.js";
import type { SqlDriver } from "./driver.js";
import {
  logMember,
  type StreamLogAcceptance,
  type StreamLogReplicationEvidence,
  type StreamLogSlot,
  type StreamLogSlotEvidence,
} from "./log-replication-evidence.js";
import { replicationReaderFloor } from "./reader-floor.js";

/** Where a source that was erased after it moved is connected again. */
export function reconnectScope(
  connector: string,
  previous: string,
  version: number,
) {
  const ns = ciphertextSha256(
    new TextEncoder().encode(
      `vana.stream-sync.reconnect.v1:${previous}:${version}`,
    ),
  ).slice(2, 18);
  const lifetime = controlScope(connector, ns);
  return { ns, lifetime, log: logScope(connector, ns) };
}

export function freshConnection(
  connector: string,
  ns: string,
  lifetime: string,
) {
  return {
    sql: `INSERT OR IGNORE INTO connections
      (connection_id,connector,ns,generation,control_state,control_version)
      VALUES (?,?,?,1,'absent',0)`,
    params: [lifetime, connector, ns],
  };
}

/** The first entry of a reconnected source, if it stands. */
export async function verifiedReconnect(
  replication: Pick<
    StreamLogReplicationEvidence,
    "environment" | "verifyReceipt" | "verifyFinality" | "writerAuthority"
  >,
  slot: StreamLogSlot,
  lifetime: string,
  evidence: StreamLogSlotEvidence,
) {
  if (evidence.kind !== "receipt" || evidence.retryable) return null;
  const { receipt } = evidence;
  if (
    !logMember(receipt, slot, replication.environment) ||
    receipt.cutover ||
    receipt.predecessor ||
    receipt.control.position !== 0 ||
    receipt.members.length !== 2 ||
    !receipt.members.some(
      (member) => member.scope === lifetime && member.position === 1,
    ) ||
    (receipt.disposition && receipt.disposition.kind !== "finalized") ||
    !(await replication.verifyReceipt(receipt))
  )
    return null;
  // A final entry stands whoever wrote it. Before that, a writer the owner
  // removed no longer speaks for the source.
  const isFinal =
    receipt.disposition !== undefined &&
    (await replication.verifyFinality(receipt));
  if (!isFinal && (await replication.writerAuthority(receipt)) !== "current")
    return null;
  return receipt;
}

export async function installReconnect(
  db: SqlDriver,
  connector: string,
  ns: string,
  lifetime: string,
  previous: string,
  receipt: StreamLogAcceptance,
) {
  await db.batch(await replicationReaderFloor(db));
  await db.batch([
    freshConnection(connector, ns, lifetime),
    {
      sql: "INSERT INTO log_cutovers (legacy_id,lifetime,acceptance,published) VALUES (?,?,?,1)",
      params: [previous, lifetime, JSON.stringify(receipt)],
    },
    {
      // Erased before this database read it, the previous one was never
      // published, and a read would stop at what came before it.
      sql: "UPDATE log_cutovers SET published=1 WHERE lifetime=?",
      params: [previous],
    },
  ]);
}
