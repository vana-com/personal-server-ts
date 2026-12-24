/**
 * PDPP record persistence types (spec-core.md Section 4 "Record Model").
 *
 * This is a NEW, separate index for PDPP-shaped records. It is deliberately
 * not the legacy `packages/core/src/storage/index/` DPP fileId/scope model —
 * that module serves existing non-PDPP callers and is left untouched.
 */

import type { ReplicaReader } from "../../replication/visibility-policy.js";
import type { CanonicalStreamCompletion } from "../canonical-legacy-projection.js";
import type { BlobReference } from "./interface.js";
import type { ReferenceAuthorizer } from "./references.js";

export type StreamSemantics = "append_only" | "mutable_state";

export type EnvelopeKey = string | string[];

/** The RECORD envelope, spec §4 "The RECORD envelope". */
export interface PdppRecordEnvelopeInput {
  instance: string;
  stream: string;
  key: EnvelopeKey;
  data: Record<string, unknown> | null;
  emitted_at: string;
  /** Absent or `null` means upsert. */
  op?: "upsert" | "delete" | null;
}

/** Confirmation of the exact record version in the owner's Stream Sync view. */
export interface OwnerRecordConfirmation {
  readonly confirmation: "finalized" | "provisional" | "local";
  /** UTC time from the verified Gateway receipt, when available. */
  readonly acceptedAt: string | null;
}

export interface PdppStoredRecord {
  ownerConfirmation?: OwnerRecordConfirmation;
  /** Present only on an explicitly permitted provisional replica read. */
  confirmation?: "not yet confirmed";
  visibility?: "pending" | "conflicted";
  status?: "account conflict";
  instance: string;
  stream: string;
  recordKey: string;
  data: Record<string, unknown>;
  version: number;
  emittedAt: string;
  deleted: false;
  /**
   * Change-session rows read with `ChangesSinceOptions.references` only: the
   * stored instance of each reference target that resolves on this page, by
   * `referenceIdentity`. A reference with no entry is served redacted.
   */
  references?: ReadonlyMap<string, string>;
}

export interface PdppTombstoneRecord {
  confirmation?: "not yet confirmed";
  visibility?: "pending" | "conflicted";
  status?: "account conflict";
  instance: string;
  stream: string;
  recordKey: string;
  version: number;
  deletedAt: string;
  emittedAt: string;
  deleted: true;
  /**
   * Set when the record still exists but left the query's visible set
   * (spec-core §4 "Tombstones": `left_query`). Absent means a deletion.
   */
  removal?: "left_query";
}

export type PdppRecordRow = PdppStoredRecord | PdppTombstoneRecord;

export interface IngestRejection {
  index: number;
  reason: string;
}

/**
 * What ingest did with one envelope.
 *
 * - `accepted`: a new version was written.
 * - `unchanged`: the stored content already equals the envelope, so nothing
 *   was written (no version, history row, or write-clock tick). For an
 *   `append_only` key whose stored data differs, the first write stands and
 *   the outcome carries `flag: "append_only_conflict"`.
 * - `rejected`: the envelope is invalid; nothing was written for it.
 */
export type IngestOutcome =
  | { index: number; outcome: "accepted" }
  | { index: number; outcome: "unchanged"; flag?: "append_only_conflict" }
  | { index: number; outcome: "rejected"; reason: string };

export interface IngestResult {
  accepted: number;
  unchanged: number;
  rejected: IngestRejection[];
  /** One entry per input envelope, in input order. */
  results: IngestOutcome[];
}

/**
 * List order (spec-core §8 "Stable sort"). `key` is `(instance_id, canonical
 * key)`; `field` orders by the RFC 3339 instant or date a top-level field
 * holds, absent/null/invalid values last, then `(instance_id, key)`. Absent:
 * emitted time, then `(instance_id, key)`.
 */
export type ListSort = { by: "key" } | { by: "field"; field: string };

export interface ListRecordsOptions {
  /** Grant eligibility, evaluated on raw snapshot rows before pagination/projection. */
  isVisible?: (row: PdppVisibleRecord) => boolean;
  instanceIds: string[];
  limit: number;
  cursor?: string;
  order: "asc" | "desc";
  sort?: ListSort;
  /** undefined = no projection restriction (owner reads / unrestricted). */
  fields?: string[];
}

export interface ListRecordsPage {
  data: PdppStoredRecord[];
  hasMore: boolean;
  nextCursor?: string;
  /** Write clock this listing is fenced at; a re-encoded cursor must carry it. */
  horizon?: string;
}

export interface ChangesSinceOptions {
  /** Database snapshot cursors cannot cross listing/change-feed endpoints. */
  purpose?: "listing" | "changes";
  /** Candidate visibility policy, evaluated at BOTH historical horizons. */
  isVisible?: (row: PdppStoredRecord) => boolean;
  /**
   * Candidate: a page that reaches a record deleted after the session horizon
   * fails with `CursorExpiredError` instead of serving that record. Withholding
   * it could lose it: the next session compares against this horizon, so a
   * record deleted and recreated unchanged would never reach the client.
   * The current contract serves every page at the session horizon.
   */
  expireOnErasure?: boolean;
  instanceIds: string[];
  /** Absent = start a new session anchored at "now". */
  changesSince?: string;
  /** Page cursor within an already-anchored session. */
  cursor?: string;
  limit: number;
  fields?: string[];
  /**
   * The direction of the order: the list order for `listing`, and
   * `(instance_id, key)` for a change session (spec-core §8 "Stable sort").
   */
  order?: "asc" | "desc";
  /** `listing` purpose only: the list order. */
  sort?: ListSort;
  /**
   * Owner change sessions: a record removed between the horizons is served
   * as a tombstone (when it was visible at h0) instead of expiring.
   */
  removals?: boolean;
  /**
   * Resolve `resource_ref` targets for this reader (spec-core §4
   * "Cross-stream references"). Eligibility then compares each reference as
   * resolved or redacted at each horizon; every page resolves against the
   * session horizon and redacts a target deleted after it; and the session
   * records each row so redacted, which the next session under its
   * checkpoint returns again. Absent: every reference is redacted.
   */
  references?: { authorizes: ReferenceAuthorizer };
}

export interface ChangesSincePage {
  data: PdppRecordRow[];
  hasMore: boolean;
  nextCursor?: string;
  /** Present only on the terminal page. */
  nextChangesSince?: string;
  /** `listing` only, where a backend counts it: every visible record. */
  total?: number;
}

export interface StreamListing {
  confirmation?: "not yet confirmed";
  visibility?: "pending" | "conflicted";
  status?: "account conflict";
  stream: string;
  recordCount: number;
  lastUpdated: string | null;
}

export interface PdppBlobMeta {
  blobId: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
}

/**
 * A blob_id whose bytes are already stored under a DIFFERENT mime type than
 * requested, or whose previously-stored bytes no longer hash/size-match
 * their own recorded metadata. blob_id is content-derived from the bytes'
 * SHA-256 as an IMPLEMENTATION convention of this store (spec-core.md §4
 * "Binary data (blob_ref)" does not itself mandate content-derived ids), so
 * a same-blob_id conflict can only happen when the same bytes are re-stored
 * with a different declared mimeType, or when the existing stored bytes are
 * corrupt relative to their own metadata — refusing beats guessing which
 * caller's intent should win, and refusing beats silently reporting success
 * over corrupt content.
 */
export class BlobConflictError extends Error {
  constructor(
    public readonly blobId: string,
    public readonly existing: PdppBlobMeta,
  ) {
    super(
      `blob ${blobId} conflicts with its stored metadata (mimeType '${existing.mimeType}', sizeBytes ${existing.sizeBytes}, sha256 ${existing.sha256})`,
    );
  }
}

export class CursorExpiredError extends Error {
  constructor(public readonly reason?: "lifetime-switched") {
    super("changes_since cursor has expired");
  }
}

export class InvalidCursorError extends Error {}

export class RecordIdentityMismatchError extends Error {}

/** A read-time removal is explicit and contains no withdrawn record fields. */
export interface PdppPendingRemoval extends Omit<PdppStoredRecord, "deleted"> {
  deleted: true;
  deletedAt: string;
  confirmation: "not yet confirmed";
  visibility: "pending";
  /** Empty on removals; never expose the withdrawn value as current data. */
  data: Record<string, never>;
}
export type PdppVisibleRecord = PdppStoredRecord | PdppPendingRemoval;
export interface ListVisibleRecordsPage extends Omit<ListRecordsPage, "data"> {
  data: PdppVisibleRecord[];
}
/**
 * Every canonical-derived read one reader class may make. The trusted host
 * selects the reader from the authenticated token, never from request input.
 * Without a replica receiver the canonical store itself is this port for
 * every reader; with one, the receiver's reader-specific view is. All methods
 * are required, so a host cannot leave one surface on the raw store.
 */
export interface PdppReplicaReadStore {
  /** Confirmed history only; an identity conflict cannot establish row provenance. */
  changesSince(stream: string, options: ChangesSinceOptions): ChangesSincePage;
  getRecord(
    instance: string,
    stream: string,
    key: string,
  ): PdppVisibleRecord | undefined;
  listRecords(
    stream: string,
    options: ListRecordsOptions,
  ): ListVisibleRecordsPage;
  listStreams(instanceIds: string[]): StreamListing[];
  getBlobMeta(blobId: string): PdppBlobMeta | undefined;
  /** Verified bytes of a blob this reader can reach through a visible reference. */
  getBlobBytes(blobId: string): Uint8Array | undefined;

  /**
   * Bytes `start..endInclusive` of a blob this reader can reach, size-checked
   * but NOT re-hashed (see PdppRecordStore.getBlobRange). It applies the same
   * reference gate as `getBlobBytes`. Optional: a reader without it is read
   * whole.
   */
  getBlobRange?(
    blobId: string,
    start: number,
    endInclusive: number,
  ): Uint8Array | undefined;
  findBlobReferences(blobId: string): BlobReference[];
  /**
   * Completion receipts of one connection. A receipt describes canonical
   * rows, so a reader that does not see that connection's canonical rows
   * as stored gets none.
   */
  listStreamCompletions(instance: string): CanonicalStreamCompletion[];
}

/** The host's reader capability: one complete read port per reader class. */
export type PdppReplicaReads = (reader: ReplicaReader) => PdppReplicaReadStore;
