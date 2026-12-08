import {
  canonicalJson,
  controlHashes,
  deriveKeyCheck,
  logScope,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { keccakOf } from "../stream-sync/crypto-port.js";
import type { LocalSyncDeps } from "./deps.js";
import { readLogState } from "./log-state.js";
import { fetchWireSegment } from "./log-apply.js";
import type { createGatewayCutoverReads } from "./log-cutover-reads.js";
import {
  sameHash,
  type StreamLogCommitment,
  type StreamLogCutover,
} from "./log-replication-evidence.js";

type BasisReads = Pick<
  ReturnType<typeof createGatewayCutoverReads>,
  "legacyBasis" | "repairLegacyBasis"
>;

type CutoverBasisResult =
  | { readonly kind: "verified"; readonly cutover: StreamLogCutover }
  | { readonly kind: "refused"; readonly code: "connection-not-found" }
  | {
      readonly kind: "retry";
      readonly code:
        | "legacy-basis-unavailable"
        | "legacy-head-moved"
        | "legacy-head-not-finalized"
        | "gateway-unavailable";
    };

const unavailable = {
  kind: "retry",
  code: "legacy-basis-unavailable",
} as const;
const commitment = ({
  scope,
  position,
  dataHash,
  metadataHash,
}: StreamLogCommitment): StreamLogCommitment => ({
  scope,
  position,
  dataHash,
  metadataHash,
});

/**
 * Check the applied legacy prefix against the exact cutover basis. Local
 * pending rows remain in SQLite. The Gateway rechecks these commitments at
 * genesis admission, after the writer has prepared the object closure.
 */
export async function verifyLegacyCutoverBasis(
  deps: LocalSyncDeps,
  connectionId: string,
  reads: BasisReads,
  signal?: AbortSignal,
): Promise<CutoverBasisResult> {
  const connection = parseScope(connectionId);
  if (connection?.kind !== "control")
    return { kind: "refused", code: "connection-not-found" };
  const [known] = await deps.db.query(
    "SELECT 1 FROM connections WHERE connection_id=?",
    [connectionId],
  );
  if (!known) return { kind: "refused", code: "connection-not-found" };

  const scope = logScope(connection.connector, connection.ns);
  const basis = await Promise.all([
    reads.legacyBasis(connectionId, signal),
    reads.legacyBasis(scope, signal),
  ]).catch(() => null);
  signal?.throwIfAborted();
  if (!basis) return { kind: "retry", code: "gateway-unavailable" };
  const [control, head] = basis;
  if (
    !control ||
    !head ||
    control.scope !== connectionId ||
    head.scope !== scope
  )
    return unavailable;
  if (!control.finalized || !head.finalized)
    return { kind: "retry", code: "legacy-head-not-finalized" };
  const keyCheck = await deriveKeyCheck(deps.keys.namespaceHmac);
  const hashes = await controlHashes(keccakOf(deps.streamCrypto), keyCheck);
  if (
    !sameHash(control.dataHash, hashes.activeData) ||
    !sameHash(control.metadataHash, hashes.activeMetadata)
  )
    return unavailable;

  const fetched = await fetchWireSegment(
    deps,
    scope,
    { ...connection, keyCheck },
    head.dataHash,
    head.position,
    head.metadataHash,
    signal,
    false,
    head.metadata ?? undefined,
  ).catch(() => null);
  signal?.throwIfAborted();
  if (
    !fetched?.segment.metadata ||
    fetched.segment.generation !== control.position
  )
    return unavailable;
  const segment = fetched.segment;
  const local = await readLogState(deps, connectionId);
  const heldHead = local.refs.at(-1);
  if (
    local.position !== head.position ||
    local.base !== segment.base ||
    heldHead?.position !== head.position ||
    !sameHash(heldHead.dataHash, head.dataHash) ||
    local.refs.length !== segment.refs.length + 1 ||
    !segment.refs.every((ref, index) => {
      const known = local.refs[index];
      return (
        known?.position === ref.position &&
        sameHash(known.dataHash, ref.dataHash)
      );
    }) ||
    canonicalJson(local.snapshot) !== canonicalJson(segment.snapshot)
  )
    return unavailable;
  if (!head.metadata) {
    const repaired = await reads
      .repairLegacyBasis(
        head,
        {
          ...fetched.segment.metadata,
          sizeBytes: fetched.cipherBytes,
        },
        signal,
      )
      .catch(() => undefined);
    signal?.throwIfAborted();
    if (repaired === undefined)
      return { kind: "retry", code: "gateway-unavailable" };
    if (
      !repaired ||
      repaired.scope !== scope ||
      repaired.position !== head.position ||
      !sameHash(repaired.dataHash, head.dataHash) ||
      !sameHash(repaired.metadataHash, head.metadataHash)
    )
      return { kind: "retry", code: "legacy-head-moved" };
    if (!repaired.metadata) return unavailable;
    if (!repaired.finalized)
      return { kind: "retry", code: "legacy-head-not-finalized" };
  }

  const [applied] = await deps.db.query<{ verified: number }>(
    `SELECT 1 AS verified FROM connections c
     JOIN log_state l USING (connection_id)
     JOIN log_declaration_boundaries b ON b.connection_id=c.connection_id AND b.generation=c.generation
     WHERE c.connection_id=? AND c.control_state='active' AND c.apply_partial=0
       AND c.generation=? AND c.control_version=c.generation
       AND l.position=? AND b.checked_position=l.position
       AND b.checked_hash=? AND b.checked_metadata_hash=?
       AND NOT EXISTS (SELECT 1 FROM delete_intents d WHERE d.connector=c.connector)
       AND NOT EXISTS (SELECT 1 FROM log_keyed_pending k WHERE k.connection_id=c.connection_id)
       AND NOT EXISTS (SELECT 1 FROM log_apply_journal)`,
    [
      connectionId,
      control.position,
      head.position,
      head.dataHash.toLowerCase(),
      head.metadataHash.toLowerCase(),
    ],
  );
  if (!applied) return unavailable;
  return {
    kind: "verified",
    cutover: { control: commitment(control), head: commitment(head) },
  };
}
