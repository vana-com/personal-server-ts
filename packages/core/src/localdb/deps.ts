import type { LocalReplicationCutover } from "./log-cutover-state.js";
import type { StreamLogReplicationEvidence } from "./log-replication-evidence.js";
import type { SourceDeleteAdmission } from "./source-delete-admission.js";
import type { StampClock } from "../stream-sync/stamp-clock.js";
import type { KeyPieceBudget } from "./log-key-pieces.js";
import type { AttemptFailures } from "./partial-load.js";
import type { SqlDriver } from "./driver.js";
import type { SaveWorkAdmission } from "./save-work-admission.js";
import type { connectionQueue } from "./queue.js";
import type {
  StreamSyncBlobReader,
  StreamSyncBlobs,
  StreamSyncKeyPorts,
  StreamSyncKeyReader,
  StreamSyncRegistry,
  StreamSyncRegistryReader,
  StreamSyncSigner,
} from "../stream-sync/ports.js";
import type { StreamCryptoPort } from "../stream-sync/crypto-port.js";

/** The queue every multi-batch operation of one database runs through (B.1). */
export type ConnectionQueue = ReturnType<typeof connectionQueue>;

/**
 * What every PS-2 module needs. One `LocalSyncDeps` belongs to one open
 * database (one owner, one network). Modules take it, never build it.
 * Spec: B.1, C.0-C.4.
 */
export interface LocalSyncDeps {
  /** Connector epochs captured before this sync plan's remote reads. */
  readonly deleteEpochs?: ReadonlyMap<string, number>;
  /** Disk-backed first loads; defaults on for progressive hosts. False keeps the ordinary reference path. */
  readonly bootstrapFirstLoad?: boolean;
  /** Force the shared-table finish for a measured shadow comparison. */
  readonly bootstrapFirstLoadFinish?: "copy";
  readonly db: SqlDriver;
  /**
   * Set by the caller of one apply attempt: the streams that attempt marks
   * failed are added here, for the attempt's own report (`syncConnection`).
   */
  readonly attemptFailures?: AttemptFailures;
  readonly queue: ConnectionQueue;
  /** Only account passes get this gate. Admit each new phase before any
   * connection slot, and let its own queue turns and recovery finish. */
  readonly admitBackgroundPhase?: SaveWorkAdmission["background"];
  /**
   * Removes the copy the host made of this database before an upgrade. Called
   * by everything that deletes an owner's data, as the copy still holds it. A
   * host that makes no such copy passes nothing.
   */
  readonly dropUpgradeBackup?: () => Promise<void>;
  /** The full server can have a source delete owed across the switch to stream sync. */
  readonly sourceAdmission?: SourceDeleteAdmission;
  readonly resumeSourceDeletes?: () => Promise<void>;
  readonly ownerAddress: `0x${string}`;
  readonly registry: StreamSyncRegistry;
  readonly replication?: StreamLogReplicationEvidence;
  readonly cutover?: LocalReplicationCutover;
  /** A scoped publisher's authority to settle on this open host. */
  readonly replicationApplyFence?: () => Promise<unknown>;
  readonly blobs: StreamSyncBlobs;
  readonly keys: StreamSyncKeyPorts;
  readonly signer: StreamSyncSigner;
  readonly logger: {
    info(obj: Record<string, unknown>, msg?: string): void;
    warn(obj: Record<string, unknown>, msg?: string): void;
  };
  /** Trusted run/outbox time; distinct from lifecycle and diagnostics time. */
  readonly stampClock: StampClock;
  readonly now: () => number;
  /** A fresh random id for one operation (`op` in the TEMP tables). */
  readonly newOp: () => string;
  /**
   * SHA-256 of a part, from the host. Default: noble (pure JS). A host with a
   * native one passes it here and to `createStreamSyncKeyPorts`; part hashes and
   * blobs are the same bytes either way.
   */
  readonly streamCrypto?: StreamCryptoPort;
  /** Part target in bytes; default 4 MiB (C.2). */
  readonly partTargetBytes?: number;
  /** Enable format-4 key pieces on a host that admits this memory and I/O budget. */
  readonly keyPieceBudget?: KeyPieceBudget;
  /**
   * The host's wake for publish. Called after rows of a run or an import
   * commit, so a publish starts soon after them and not at the next poll.
   * Fire and forget: the poll is the recovery sweep, so a missed call only
   * costs latency, and a throw here never fails the commit.
   */
  readonly recordsCommitted?: () => void;
  /**
   * Publish while collecting, default off. A run that begins with it on has each
   * batch admitted into `records` as it arrives (same fences as run end), so
   * the publisher relays rows during the run; run end keeps only omission
   * deletes, explicit deletes and the checkpoint. A run keeps the mode it began
   * in (`runs.admitting`), and every later step reads that persisted mode, not
   * this flag: a run that was admitting stays so if the flag goes off. Off:
   * batches stay staged until run end, exactly as before.
   */
  readonly publishWhileCollecting?: boolean;
  /**
   * Default off. On: a stream whose first load is not complete is readable by
   * its owner from its first applied batch, in an explicit partial state, and
   * fills in as batches apply (`stream_partial`). Off: a stream is readable
   * only when its load is complete, as before. A first load that loads the
   * log key by key (`keyedFirstLoad`) does so with this on too, and its
   * streams are readable when its last key range commits (see
   * `planKeyedLoad`).
   */
  readonly progressiveFirstLoad?: boolean;
  /**
   * Default on. A first load of a log that does not fit one commit's memory
   * budget loads key by key (`log-keyed.ts`). Off: it applies segment by
   * segment in position order, as it does for every other pass. A test that
   * wants the segment-by-segment result to compare against turns it off. A
   * device that holds the rows of a key-ordered load that stopped, and has the
   * flag off, drops those rows and loads again (`rebaselineKeyedLoad`).
   */
  readonly keyedFirstLoad?: boolean;
}

/**
 * What loading and reading need: `LocalSyncDeps` without the signer and with
 * ports that cannot write to the gateway or storage. The modules that only
 * load or read take this type, so a write added to one does not compile.
 */
export type LocalReadDeps = Omit<
  LocalSyncDeps,
  | "cutover"
  | "registry"
  | "blobs"
  | "keys"
  | "signer"
  | "stampClock"
  | "recordsCommitted"
  | "publishWhileCollecting"
  | "partTargetBytes"
> & {
  readonly registry: StreamSyncRegistryReader;
  readonly blobs: StreamSyncBlobReader;
  readonly keys: StreamSyncKeyReader;
  readonly cutover?: Pick<LocalReplicationCutover, "replication">;
};

/** The one call every commit of local rows makes (run end, import). */
export function announceRecordsCommitted(deps: LocalSyncDeps): void {
  try {
    deps.recordsCommitted?.();
  } catch (error) {
    deps.logger.warn(
      { error: String(error) },
      "stream sync: the publish wake threw; the poll will publish",
    );
  }
}

/** One `connections` row, as the modules pass it around. */
export interface ConnectionRow {
  readonly connectionId: string;
  readonly connector: string;
  readonly ns: string;
  readonly generation: number;
  readonly controlState: "absent" | "active" | "deleted" | "foreign";
  readonly controlVersion: number;
}
