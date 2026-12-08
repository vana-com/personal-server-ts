import {
  sameHash,
  type StreamLogAttempt,
  type StreamLogHead,
  type StreamLogReplicationEvidence,
} from "./log-replication-evidence.js";

/**
 * What a signed head proves about a retained attempt whose slot the Gateway
 * reports empty. The Gateway admits an attempt only while its predecessor is
 * still the head, so a head past the predecessor means the attempt can never
 * be admitted; a head at the predecessor means it still can be.
 */
export type AttemptFate =
  | { readonly kind: "moved" }
  | { readonly kind: "unmoved" }
  | { readonly kind: "unknown" };

/** True when the head is no longer the attempt's predecessor slot. */
function movedPast(attempt: StreamLogAttempt, head: StreamLogHead) {
  const predecessor = attempt.predecessor;
  if (predecessor === null) return head.position > 0;
  return (
    head.position > predecessor.position ||
    (head.position === predecessor.position &&
      (!sameHash(head.dataHash, predecessor.dataHash) ||
        !sameHash(head.metadataHash, predecessor.metadataHash)))
  );
}

export async function readAttemptFate(
  replication: StreamLogReplicationEvidence,
  attempt: StreamLogAttempt,
  signal?: AbortSignal,
): Promise<AttemptFate> {
  const result = await replication.readHead(attempt.scope, signal);
  if (result.kind !== "head") return { kind: "unknown" };
  const { head } = result;
  // The attempt's own acceptance is the head: it landed, so its slot read is
  // behind and the attempt is neither dead nor revivable.
  if (
    !sameHash(head.owner, attempt.owner) ||
    head.scope !== attempt.scope ||
    (head.attemptId !== null && sameHash(head.attemptId, attempt.attemptId))
  )
    return { kind: "unknown" };
  return { kind: movedPast(attempt, head) ? "moved" : "unmoved" };
}
