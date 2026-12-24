import type { ExactRunEvidencePort } from "../stream-sync/intake.js";
import type { LifetimeCustodyPort } from "../stream-sync/lifetime-custody.js";
import type { SignedRegistryBatch } from "../stream-sync/ports.js";

/** The exact Stream Sync slot whose evidence is requested. Registry heads
 * and feed entries only tell the receiver which slots to look up. */
export interface StreamLogSlot {
  readonly owner: `0x${string}`;
  readonly scope: string;
  readonly generation: number;
  readonly position: number;
}

export interface StreamLogCommitment {
  readonly scope: string;
  readonly position: number;
  readonly dataHash: string;
  readonly metadataHash: string;
}

export interface StreamLogAcceptance extends StreamLogSlot {
  readonly environment: string;
  readonly attemptId: string;
  readonly writer: string;
  readonly acceptedAt: number;
  readonly predecessor: Omit<StreamLogCommitment, "scope"> | null;
  readonly control: Omit<StreamLogCommitment, "scope">;
  readonly members: readonly StreamLogCommitment[];
  readonly cutover?: StreamLogCutover;
  readonly signature: string;
  readonly wire?: {
    readonly acceptance: unknown;
    readonly disposition: unknown;
  };
  readonly disposition?: {
    readonly kind: "finalized" | "history_only" | "conflict";
    readonly block: { readonly number: number; readonly hash: string };
    readonly signature: string;
  };
}

export type StreamLogSlotEvidence =
  | { readonly kind: "unknown" }
  | { readonly kind: "absent" | "retryable" }
  | {
      readonly kind: "receipt";
      readonly receipt: StreamLogAcceptance;
      /** Metadata preimage from exact-version inventory. Verify before use. */
      readonly metadata?: unknown;
      readonly retryable?: true;
    };

/**
 * A Gateway-signed statement of a scope's head, true as of `issuedAt`. A head
 * is evidence only at that moment: a failed-head rollback can lower it.
 */
export interface StreamLogHead {
  readonly owner: string;
  readonly scope: string;
  readonly position: number;
  readonly dataHash: string;
  readonly metadataHash: string;
  /** The attempt that wrote the head slot; null when no receipt covers it. */
  readonly attemptId: string | null;
  readonly state:
    | "absent"
    | "unreplicated"
    | "accepted"
    | "finalized"
    | "history-only"
    | "conflict";
  /** Gateway clock, Unix milliseconds. */
  readonly issuedAt: number;
  readonly wire?: unknown;
}

export type StreamLogHeadEvidence =
  | { readonly kind: "unknown" }
  | { readonly kind: "head"; readonly head: StreamLogHead };

export interface StreamLogReplicationEvidence {
  readonly environment: string;
  readonly writer?: StreamLogReplicationWriter;
  /** Immutable storage, scoped to the Gateway control row for the lifetime. */
  readonly custody?: (lifetime: string) => LifetimeCustodyPort;
  readonly exactRunEvidence?: ExactRunEvidencePort;
  readSlot(
    slot: StreamLogSlot,
    attemptId?: string,
    signal?: AbortSignal,
  ): Promise<StreamLogSlotEvidence>;
  /** The signed current head of a scope, verified and no older than this
   * request. Anything unverifiable or stale answers `unknown`. */
  readHead(scope: string, signal?: AbortSignal): Promise<StreamLogHeadEvidence>;
  /** Authenticate the complete ordered acceptance and any final disposition
   * using the Gateway key for this environment. */
  verifyReceipt(receipt: StreamLogAcceptance): Promise<boolean>;
  /** Whether the receipt is final. A device verifies all members at the cited
   * block itself and rechecks the finalized block hash; a lagging or
   * unavailable chain answers false. A hosted reader, which cannot reach the
   * chain, takes the final decision signed by the Gateway key. */
  verifyFinality(receipt: StreamLogAcceptance): Promise<boolean>;
  /** Check this writer's current authority for the receipt's exact lifetime. */
  writerAuthority(
    receipt: StreamLogAcceptance,
  ): Promise<"current" | "revoked" | "unknown">;
}

export const sameHash = (a: string, b: string) =>
  a.toLowerCase() === b.toLowerCase();

export function logMember(
  receipt: StreamLogAcceptance,
  slot: StreamLogSlot,
  environment: string,
): StreamLogCommitment | undefined {
  if (
    receipt.environment !== environment ||
    !sameHash(receipt.owner, slot.owner) ||
    receipt.generation !== slot.generation ||
    receipt.scope !== slot.scope ||
    receipt.position !== slot.position ||
    !receipt.writer ||
    !receipt.attemptId
  )
    return undefined;
  const members = receipt.members.filter((row) => row.scope === slot.scope);
  if (members.length !== 1 || members[0]!.position !== slot.position)
    return undefined;
  return members[0];
}

export interface StreamLogCutover {
  readonly control: StreamLogCommitment;
  readonly head: StreamLogCommitment;
}

export interface StreamLogAttempt extends StreamLogSlot {
  readonly attemptId: `0x${string}`;
  readonly predecessor: StreamLogAcceptance["predecessor"];
  readonly control: StreamLogCommitment;
  readonly suppressionCount: number;
  readonly cutover?: StreamLogCutover;
  readonly request: SignedRegistryBatch;
  /** Prepared transport body when the writer has a wire protocol. */
  readonly wireBody?: string;
}

export interface StreamLogReplicationWriter {
  /** The authenticated submitting device must still be authorized for this
   * lifetime. It may be different from the device that created the attempt. */
  canSubmit(attempt: StreamLogAttempt): Promise<boolean>;
  cutover?(slot: StreamLogSlot): Promise<StreamLogAttempt["cutover"]>;
  /** Assemble the request before custody. An adopter may sign the same
   * commitments as its own writer once, before retaining its new body. */
  prepareBody?(attempt: StreamLogAttempt, adopted?: true): Promise<string>;
  /** Submit the exact group with replication protocol authorization. The
   * adapter may renew request authentication for the device doing the send.
   * An ambiguous response leaves the durable attempt unresolved. */
  submit(attempt: StreamLogAttempt, signal?: AbortSignal): Promise<void>;
  recoverHeldGroup?(
    receipt: StreamLogAcceptance,
  ): Promise<HeldStreamLogGroup | null>;
}

export interface HeldStreamLogGroup {
  readonly attempt: StreamLogAttempt;
  /** Exact sealed objects from verified custody. A host supplies these from an
   * existing encrypted spool or custody repair. It must verify length,
   * ciphertext digest and segment/part commitments before yielding bytes. */
  readonly objects: AsyncIterable<{
    readonly name: string;
    readonly sealed: Uint8Array;
  }>;
}
